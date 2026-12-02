# v2 分支计划：D1（POSIX CPU timer UAF）为主线，D2 判死

日期：2026-11-24 · 分支：`v2`（基于 `r600-blind-b-round` 的 `13b42fbfcc`）
约束：**以静态分析为主**；设备只在门禁探针与探路轮次短暂使用；不做空转。

## 1. 战略结论（本轮静态分析定案）

| 路 | 结论 | 依据 |
|---|---|---|
| 旧链 GhostLock 全链 | **死**（厂商提前 backport） | `remove_waiter`/`rt_mutex_start_proxy_lock` 指令 diff |
| **D2 DirtyFrag** | **不能作为第一入口（死）** | 本机 `# CONFIG_USER_NS is not set`；shell `CapBnd=0x8000c0` 无 `CAP_NET_ADMIN`；DFReroot 自述为二阶段（须先有临时 root → `android.uid.system` → 跳 `network_stack` 取 `CAP_NET_ADMIN`）；`INET_ESPINTCP=n` |
| **D1 timer UAF** | **主线**（两条修复均不在） | 无 `timer_lock_sighand`；`begin_new_exec` 清理点仍在尾部 |
| 兜底 | **不是 DirtyFrag**，而是 Nov-2026 公告里 **shell 可达**的内核 EoP（HID/`uhid` 组、Bluetooth `net_bt` 组） | `id` 显示 shell ∈ `3011(uhid)`、`3001/3002/3003(net_bt*)` |

## 2. 阶段 0（已完成，纯离线）

1. **D1 源码移植**：`work/timer_pd2339/timer.c`
   - 13 个地址常量 + 7 个结构偏移**全部机器校验通过**（ALL-OK）；
   - `posix_timers_cache` 离线核实：`kmem_cache_create(name, 0x108, 0, 0x4040000(SLAB_ACCOUNT|SLAB_PANIC))` ⇒ 无 HWCACHE_ALIGN、264B/对象；`posix_timers_cache` 变量地址 `0xffffffc00a370120` 与 kallsyms 一致；
   - 本机 `SLAB_MERGE_DEFAULT` 未开 ⇒ 缓存不合并；`SLUB_CPU_PARTIAL=y`（回收需 `drain/prefill`）；
   - **硬偏移已在实现内核反汇编坐实**：`posix_cpu_timer_del+0x50` = `add x21,x19,#0x78`（`k_itimer.it@0x78`）、`+0xa8` = `add x9,x10,#0x120`（`signal.posix_cputimers@0x120`）、`posix_cpu_timer_set+0xa8` 亦为 `#0x78`；与 8 月独立推导一致；
   - 无 SysV IPC 依赖（`CONFIG_SYSVIPC=n` 无碍：喷雾用 `socketpair`+`pipe`）；
   - 三星 DEFEX / `fake`·`umh` 分支保持禁用（本机无 `creds_fast_hash`）。
2. **构建**：`aarch64-linux-android21-clang -O2` → `timer_pd2339`（ELF64 aarch64 PIE，动态链接 libc/libdl，49 000 B）。
3. **门禁脚本**：`work/timer_pd2339/probe_gates.sh`（默认只读；事件写测试自动还原 `tracing_on`/`disable_event`）。
4. **trace 子系统 config 全绿**：`TRACEPOINTS/EVENT_TRACING/RING_BUFFER/FTRACE/KPROBE_EVENTS`。

## 3. 阶段 1：门禁（设备在场，≤10 分钟，零写内核）

跑 `probe_gates.sh`，按此表判读：

| 门 | 通过条件 | 不通过则 |
|---|---|---|
| **执行上下文** | `id` = `uid=2000(shell)`，属组含 3012 `readtracefs` | **app 终端（`u0_aXXX`）/ `untrusted_app` 一律不可用**：DAC 缺组 + SELinux 双拒；换 `adb shell` 或 Shizuku（均以 shell 身份执行） |
| tracefs 挂载 | `/proc/mounts` 含 `gid=3012`（或 `per_cpu/cpu0` 可进入） | **D1 泄漏通道死** → 转 §6 兜底 |
| `trace_pipe_raw` 可读 | `open trace_pipe_raw` 返回 `rc=124`（已打开、阻塞等事件）或 `rc=0`（打开成功且 EOF） | 同上 |
| `tracing_on`/`trace` 可写 | WRITABLE | 同上 |
| 事件开关 | `rss_stat/trigger` 写 `enable_event:...` = OK | 同上（若 `set_event` 可写则改用它） |
| `posix_timers` slab | 能在 slabinfo 看到且 `order=1`（8 核默认 min_objects=20 ⇒ order-1） | order 非 1 → 需换算页偏移，暂停 |
| `panic_on_warn` | 记录值（1 ⇒ 任何 WARN 直接 panic，需更保守） | —— |

## 4. 阶段 2：探路（按轮计，每轮 = 一次 `boot_id` 记录）

顺序不可颠倒：**`ids`（零风险）→ `leak`（触发+泄漏，不写内核）→ `verify`（写 cred）→ `shell`**。

**每轮前置（实测必需）**：`echo 1024 > /sys/kernel/tracing/buffer_size_kb`。本机默认 **7 KB/CPU**，而 `discover_page_types()` 的 burst ≈82 KB，会溢出 12 倍、窗口内只剩 `free` 记录 ⇒ `ids` 静默失败（`records=12288 / pairs` 无 alloc/free 对）。置 1024 KB 后实测 `[ids] page_alloc=273 page_free=271 pairs=1029` 通过（2026-11-24 R2）。

停损规则（硬性）：
1. `ids` 失败 → 停，回 §3 排查，**不进入触发**。
2. `leak` 连续 **5 次**不给出稳定 `base`/`cred`（或每次 park）→ 停，转为"换事件/换 CPU 参数"或改走兜底。
3. 任一轮 park：**不 kill**，直接重启；记 `RUN_LOG`（命令、日志、panic 与否、boot_id、commit）。
4. panic：抓 `/sys/fs/pstore/console-ramoops-0`（或 bugreport 的 `last_kmsg`），计入 panic 账本，**不连续重试**。
5. 单次上机等待上限 120 s；设备端一切阻塞测试必须 `timeout` 包裹。

## 5. 阶段 3：成功后的价值放大（这也是"解 slide"的真正一步）

`verify` 成功 = `uid=0`（`u:r:shell:s0`，`CapBnd=0x8000c0`）。随后**只做三件只读/低危事**：

1. `echo 0 > /proc/sys/kernel/kptr_restrict`（uid 0 是属主，DAC 可写）→ `cat /proc/kallsyms` ⇒ **全符号真地址 = slide + 所有常量自证**；
2. 读 `/sys/kernel/btf/vmlinux` ⇒ 全部结构偏移（校验 `task_struct.cred=0x838`、`cred.uid=4`、`SELINUX_BLOB_OFF`）；
3. 读 `/proc/slabinfo`、`/sys/kernel/slab/posix_timers_cache/{order,objects,cpu_partial}` ⇒ 为 `fake` 端局（full-cap cred → `insmod` KernelSU）做参数标定。

## 6. 兜底清单（D1 门禁失败时，按可达性排序）

1. ~~**HID（shell ∈ `uhid` 组）**~~：**已判死**——CVE-2026-64427 实际在 `hid-logitech-dj`（Logitech DJ 接收器 OOB 写），需要**物理接收器**，`uhid` 虚拟设备不可达。
2. ~~**Binder**~~：**已判死**——CVE-2026-23184 是 `binder_netlink_report()` 的 UAF，而本机 `binder_netlink` 符号 **0 个**（该 netlink 报告特性未编入；`ANDROID_BINDER_IPC/BINDERFS` 本身在）。
3. **Bluetooth（shell ∈ `net_bt*` 组）**：Nov-2026 的 BT 内核 EoP（如 CVE-2026-53256）；需 BT 控制器参与，可达性取决于 HCI 权限。
4. **NFC**（CVE-2026-64011）/ **MM·FUSE**（CVE-2026-58845/58942/58829）：入口未确认，最后考虑。

**结论**：公开可用的"第一入口"候选已很薄。若 D1 门禁失败，正确动作不是继续在已知 CVE 里挑，而是**以本机 `.config` + 可达性矩阵为纲做静态狩猎**（新增攻击面：`/dev/uhid`、HCI、`/dev/dma_heap`、`msm/mediatek` 厂商节点、`binder` 非 netlink 路径）。

每一条都按同一套判据走：`kallsyms` 新符号 → 受影响函数调用序/指令 diff → 可达性（`id`/组/权限/硬件）→ 才谈利用。

## 7. 未决项

- `SELINUX_BLOB_OFF`（仅 `fake` 需要）：上机后由 BTF 定；
- `CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y`：理论不阻断（页先清零、后 pipe 写入覆盖），需实测；
- `posix_timers_cache` 的 `cpu_partial` 值：影响整页回收，上机读 sysfs；
- 本机 `num_present_cpus` 是否为 8（决定 slab order=1）。

## 8. 产物索引

- `analysis/2026-11-24/timer_uaf_live_door.md` —— 判据/常量/门禁/风险
- `analysis/2026-11-24/work/timer_pd2339/timer.c` —— 已移植源码
- `analysis/2026-11-24/work/timer_pd2339/timer_pd2339` —— 构建产物
- `analysis/2026-11-24/work/timer_pd2339/probe_gates.sh` —— 阶段 1 门禁探针
- `analysis/2026-11-24/ref/*` —— 上游参考件
