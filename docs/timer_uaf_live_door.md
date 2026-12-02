# 新固件上的活门：POSIX CPU timer UAF（CVE-2026-64560 + CVE-2026-98260）

日期：2026-11-24（设备已被用户主动断开，本文全部结论为**离线**证据，未新增上机轮次）

## 0. 结论先行

1. **旧链 GhostLock（CVE-2026-43499）在新固件上已被厂商提前修掉**——不是调参问题，是结构性死路。
   11-14 的 8/8 B 轮 MISS 由此解释闭环。
2. 新固件上仍有**两条活门**：
   - **D1 POSIX CPU timer UAF**：`CVE-2026-64560`（修复 `920f893`）+ `CVE-2026-98260`（修复 `acb03d388181`）**两条都不在本机内核**，指令级可证。
   - **D2 DirtyFrag**：`CVE-2026-43284`，社区修版地板 6.1.171，本机 6.1.145；`CONFIG_INET_ESP=y` ✓；本机**无 `vr.ko`**。**判死（可达性层面）**：本机 `# CONFIG_USER_NS is not set` ⇒ 无法取得 `CAP_NET_ADMIN`（shell `CapBnd=0x8000c0`）；而 DFReroot 自述为**二阶段** root（先有临时 root → `android.uid.system` → 跳 `network_stack` 取 `CAP_NET_ADMIN`）⇒ **不能作为第一入口**。
3. D1 直接回答"slide 搞不到"：公开利用**自带两条泄漏**——`kmem_cache_alloc` 事件的 `call_site`（内核 text 地址 ⇒ slide）与 `ptr`↔`pfn` 相关（linear-map base）——**写入目标就是泄漏到的 `cred` 地址**，不需要 gadget 链、不需要 fake fops 表、不需要先拿 Permissive。

## 1. 为什么旧链死、新链活：两条指令级判据

固件事实（来源：`analysis/2026-08-26/images/boot/`、`analysis/2026-11-24/images/`、`getprop ro.build.*` 记录）：

| 项 | 旧固件 | 新固件（当前设备） |
|---|---|---|
| 构建 | `compiler260609184934`（≈2026-06-09） | `compiler260908202554`（2026-09-08） |
| 内核 | 6.1.145-android14-11 | 6.1.145-android14-11-maybe-dirty |
| 安全补丁 | —— | `2026-08-01` |

### 1.1 GhostLock（CVE-2026-43499）：已修

- 上游修复把 `remove_waiter(waiters...)` 改成用 `waiter->task`（而非 `current`），并把 `rt_mutex_start_proxy_lock()` 的 `ret==0` 路径改为 `if (ret < 0) remove_waiter(...)`。
- 本机新旧内核 `remove_waiter` **DIFFERS**（旧 616B/154 指令 → 新 624B/156 指令，新增 `ldr x20,[x20,#0x30]` = `waiter->task` 载入，以及签名判断后的跳过分支），`rt_mutex_start_proxy_lock` 亦 **DIFFERS**（+8B，`ret<0` 门）。
- ⇒ 新固件**已含**该修复，`futex_lock_pi` 的 `remove_waiter` 清理路径不再走 `current`，walk 的 erase 写入不存在。与 11-14 的 8/8 B 轮 MISS 完全一致。

### 1.2 POSIX CPU timer UAF：**未修（两条都不在）**

修复 A（`920f893`，Gleixner，2026-07，**CVE-2026-64560**，Android 11-2026 公告才修）：

- 引入 helper **`timer_lock_sighand()`**（"查任务 + 锁 sighand，遇 `sighand==NULL` 重试"），并改 `posix_cpu_timer_del/_set/_rearm`；`__exit_signal()` 的 `p->sighand = NULL` 改 `smp_store_release`。
- 本机判据（`analysis/2026-11-24/images/kallsyms_new.txt`）：
  ```
  grep -c timer_lock_sighand  -> 0
  ffffffc0080c6ae8 T __lock_task_sighand   (只有旧接口)
  ```
  且 `posix_cpu_timer_del` / `_set` / `posix_cpu_timers_exit` / `release_task` 新旧内核**逐指令相同**。

修复 B（`acb03d388181`，Hyunwoo Kim，**2026-09-11**，**CVE-2026-98260**）：把 `posix_cpu_timers_exit()+exit_itimers()+flush_itimer_signals()` 从 `begin_new_exec()` 尾部**整体挪到 `de_thread()` 之后**（新增 `posixtimer_exec()`），从而在 `unshare_files()/set_mm_exe_file()/exec_mmap()` 失败触发 `do_exit()` 之前清空队列。

本机 `begin_new_exec` 实测调用序（`new_vmlinux.elf` 反汇编）：

```
+0x348  bl unshare_files
+0x36c  bl set_mm_exe_file
+0x3a8  bl exec_mmap
+0x3c0  bl get_dmabuf_info        <- 厂商唯一改动（dmabuf，与本漏洞无关）
+0x3e8  bl posix_cpu_timers_exit  <- 清理仍在"最尾部"
+0x3f8  bl exit_itimers
```

⇒ 清理点位于**所有可失败操作之后** = 补丁删除的那段原文位置。另外 `exit_itimers` 的调用者集合（`do_exit`、`begin_new_exec`）新旧一致，说明 exec 侧未改。

**结论：本机同时缺少 A、B 两条修复 ⇒ CVE-2026-64560 / CVE-2026-98260 成立。**

> 版本地板只作参考（本机 `remove_waiter` 就是"版本号未变、厂商提前打补丁"的反例），所有判据以 **kallsyms 符号 + 反汇编序列** 为准。

## 2. 公开利用的形态（来源：`anyagew/CVE-2026-98260-amg-an00`，同 KMI）

参照机：`6.1.157-android14-11`（SM8650，Android 16），与本机 **同 KMI `android14-11`** ⇒ GKI 冻结结构布局，**结构偏移零改动，只换地址常量**。

### 2.1 两步泄漏（这正是本项目的 slide 堵点）

1. **text slide**：`kmem_cache_alloc` 事件记录 `call_site`（调用者返回地址）。在 `do_timer_create()` 里触发一次分配 ⇒ `slide = call_site - STATIC_TIMER_SITE`；`TIMER_SITE_LOW21` 用于 2MB 对齐后按低 21 位识别站点（slide 不影响低 21 位）。
2. **linear-map base**：把 `kmem_cache_alloc` 的**对象 `ptr`** 与本次分配的 `mm_page_alloc` **`pfn`** 做相关：`base = ptr - (pfn << 12)`（`plant_base()`，≥8 票取模/哈希众数）。
3. **cred 地址**：`prepare_creds()` 的 `kmem_cache_alloc` 返回对象即 child 的 `struct cred`；`dup_task_struct()` 的 `kmem_cache_alloc_node` 给出 `task_struct`。两者都由 trace 事件直接带出。

### 2.2 触发与写入

- `CLOCK_PROCESS_CPUTIME_ID`（TGID 目标）armed 后挂在 `signal->posix_cputimers`，exec 后被继承——`CLOCK_THREAD_CPUTIME_ID` 不行。
- 非 leader 线程 `execve()` → `de_thread()` 换 leader → `pid_task(TGID)` 取到旧 leader、`sighand==NULL` → `posix_cpu_timer_del()` 提前返回 ⇒ `sys_timer_delete()` 释放 `k_itimer`，**timerqueue node 仍留在队列**。
- 随后回收该 slab 整页（order-1，31×264B），用 pipe/socket 页灌入伪造 node；内核后续 `cleanup_timerqueue()/timerqueue_del()` 的 `rb_erase` 即写原语。
- 终结：对泄漏到的 `cred` 做**一次 8B 零写**（`uid/gid`），子进程 `setuid(0)` + `execve(sh)` ⇒ `uid=0` 的 `u:r:shell:s0` shell（能力上限仍为 shell 的 bounding set）。

### 2.3 失败模式

概率性竞态；失败即 **park（不 reap）**，parked 进程**不能 kill**（会 panic），只能重启清理。与项目既有的 panic 纪律/ramoops 取证流程兼容。

## 3. 本机 13 个移植常量（已离线算出）

来源：`analysis/2026-11-24/images/kallsyms_new.txt` + `new_vmlinux.elf`（基址 `0xffffffc008000000`，与 `kallsyms` 一致）。

| 宏 | 本机值（link-time） | 依据 |
|---|---|---|
| `STATIC_TIMER_SITE` | `0xffffffc0081a1214` | `do_timer_create+0xa4` 的 `bl kmem_cache_alloc` 返回址 |
| `TIMER_SITE_LOW21` | `0x1a1214` | 同上低 21 位 |
| `CRED_SITE_STATIC` | `0xffffffc0080e9508` | `prepare_creds+0x20` 的 `bl` 返回址 |
| `TASK_SITE_STATIC` | `0xffffffc0080ad8d4` | `dup_task_struct+0x54` 的 `bl kmem_cache_alloc_node` 返回址（`copy_process` 链） |
| `TASK_ALLOC_LOW21` | `0xad8d4` | 同上低 21 位 |
| `SELINUX_STATE_STATIC` | `0xffffffc00a47f298` | kallsyms |
| `PANIC_ON_WARN_STATIC` | `0xffffffc00a0fae08` | kallsyms |
| `SYSTEM_UNBOUND_WQ_STATIC` | `0xffffffc00a0fae60` | kallsyms（与上一项相距 `0x58`，与参照机完全一致） |
| `UMH_EXEC_WORK_STATIC` | `0xffffffc0080d7630` | kallsyms `call_usermodehelper_exec_work` |
| `ROOT_USER_STATIC` | `0xffffffc00a121108` | kallsyms `root_user` |
| `INIT_USER_NS_STATIC` | `0xffffffc00a120e70` | kallsyms `init_user_ns` |
| `INIT_UCOUNTS_STATIC` | `0xffffffc00a1229b8` | kallsyms `init_ucounts` |
| `INIT_GROUPS_STATIC` | `0xffffffc00a122428` | kallsyms `init_groups` |

结构偏移（KMI 冻结，且与项目 8 月自研 `exploit-64560/PORTING.md` 的独立推导一致）：

```
CRED_UID_OFF=0x4  CRED_SECUREBITS_OFF=0x24  DP_CRED_SIZE=0xb0
OFF_TASK_CRED=0x838  TASK_ALLOC_BYTES=0x12c0  TIMER_ALLOC=0x108
DP_TASK_SIGNAL_OFF=0x890  DP_TASK_GROUP_LEADER_OFF=0x670
FAKE_CPU_TIMER_FIRST_OFF=0x120  FAKE_CPU_TIMER_STRIDE=0x18
```

## 4. 门禁表（离线可判 / 需上机一次复验）

| 门 | 状态 | 证据 |
|---|---|---|
| shell ∈ `readtracefs`(3012) | ✅ | `analysis/2026-07-15/device/id.txt`：`groups=...,3011(uhid),3012(readtracefs)` |
| tracefs `per_cpu/`、`events/` 可进入 | ✅（7 月） | `mounts.txt`：`tracefs ... seclabel,relatime,gid=3012` + 目录 `drwxr-x--- root readtracefs` |
| tracefs 当前 boot 是否仍 `gid=3012` | ⚠️ **待验** | 8-26 探针 `probe_host-harness-validation.out`：挂载点变成无 `gid=3012`，`per_cpu/cpu0/{stats,trace}` **EACCES** ⇒ 同一镜像不同挂载会决定生死 |
| `tracing_on` / `trace` / `trace_marker` 可写 | ✅（7 月） | 均 `-rw-rw-rw-` / `--w--w--w-` |
| `events/kmem/rss_stat/trigger` 可写（开启事件的入口） | ⚠️ **待验** | 利用不用 `set_event`，改用该 trigger 文件写 `enable_event:...` |
| `/proc/slabinfo` | ❌（root-only，非阻塞） | `KASLR_PROBE_MATRIX.md` C14；利用侧仅作日志 |
| `CONFIG_POSIX_TIMERS` / `POSIX_CPU_TIMERS_TASK_WORK` | ✅ | `config.new` |
| `CONFIG_INIT_ON_ALLOC_DEFAULT_ON` | ⚠️ 与参照机不同（参照机关） | 不阻断内容控制：页先清零、随后 pipe 写入覆盖；仅影响"读未初始化"类手法 |
| `CFI_CLANG` / `ARM64_PTR_AUTH` | ✅ 不影响本法 | 本法不伪造函数指针 |
| vivo 反 root `vr.ko` | ✅ 不存在 | `VULN_RECON_2026-08-27.md` §7.3：vendor/vendor_dlkm 均 0 处 |
| `security` LSM blob 偏移 `SELINUX_BLOB_OFF` | ⚠️ 仅 `fake` 模式需要 | `verify/shell` 模式只用零写 + `setuid(0)` |

## 5. 与 8 月自研 64560 的关系（避免重复踩坑）

- 8 月那份是 **CyberMeowfia 6.6 变体**（physRW/misc 桥终结），**完全不用 tracefs**；卡点是"受害者的继承定时器钉住整页 ⇒ 页永不归还伙伴系统 ⇒ `changed_nodes=0`"（`exploit-64560/PORTING.md` run6/run7）。
- 11 月这份用 **trace `mm_page_free`/`mm_page_alloc` 的 pfn+pid 精确校验**回收是否命中自己的 spray 线程（`scan_page_alloc_ours`），并先 `prefill_timers/drain_timers/prepare_fragmented_range` 制造可回收碎片。**命中率仍需实测**，但"回收侧失明"这个死点在本版是**可观测**的。

## 6. 设备回来后的最小动作序（每步可停）

1. **只读门（≈1 分钟，零风险）**
   ```sh
   adb shell 'id; cat /proc/mounts | grep tracefs; ls -ld /sys/kernel/tracing/per_cpu /sys/kernel/tracing/per_cpu/cpu0 2>&1; \
              ls -l /sys/kernel/tracing/per_cpu/cpu0/trace_pipe_raw /sys/kernel/tracing/events/kmem/rss_stat/trigger 2>&1; \
              uname -r; getprop ro.build.version.security_patch; getprop ro.build.fingerprint; cat /proc/sys/kernel/panic_on_warn'
   adb shell 'head -3 /sys/kernel/tracing/per_cpu/cpu0/trace_pipe_raw | wc -c'   # 只读探测
   ```
2. 若 tracefs 可读 → 移植 `timer_honor.c`（替换第 3 节 13 常量），先跑 **`ids`**（只探测事件 id，零写内核）→ 再 **`leak`**（触发 + 泄漏，低风险，不写内核）。
3. `leak` 能稳定给出 `base` 与 `cred` ⇒ 再跑 `verify`（写 cred、`setuid(0)` 验证，不起 shell）。
4. 全程按项目纪律：每次上机前 `boot_id`/`uptime`/`enforce` 快照，失败 park 即停、不 kill，panic 立即抓 `console-ramoops-0` 并写 `RUN_LOG`。

## 7. 未决项（明确标注，不臆断）

- **tracefs 当前固件的挂载参数**（唯一能一票否决 D1 泄漏通道的门）。
- **D2 DirtyFrag = 已判死**（`CONFIG_USER_NS` 未开 ⇒ 拿不到 `CAP_NET_ADMIN`；DFReroot 为二阶段）。修复 `f4c50a4034e6`（`SKBFL_SHARED_FRAG` + `esp_input()` 回退 `skb_cow_data()`）的二进制状态因此**不必再查**，仅留档。
- **`posix_timers_cache` 已离线核实**（阶段 0）：`kmem_cache_create(..., 0x108, 0, SLAB_ACCOUNT|SLAB_PANIC)` ⇒ 264B/对象、无 HWCACHE_ALIGN；`SLAB_MERGE_DEFAULT` 未开 ⇒ 不与其他缓存合并。
- **`security` blob 偏移**：仅 `fake`/KernelSU late-load 分支需要；`verify/shell` 不需要。
- **`INIT_ON_ALLOC_DEFAULT_ON=y` 实测**：理论不影响，未有本机数据。

## 8. 参考件（本地留存）

- `analysis/2026-11-24/ref/timer_honor.c`（同 KMI 移植版源码，2860 行）
- `analysis/2026-11-24/ref/PORTING.md`（13 常量替换表 + 模式/风险）
- `analysis/2026-11-24/ref/DFReroot_README.md`（D2：DirtyFrag 预编译模块 `dirtyfrag-android14-6.1.ko` + 持久化栈）
