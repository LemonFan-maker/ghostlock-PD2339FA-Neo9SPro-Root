#!/usr/bin/env bash
# PD2339FA v2 —— 阶段 1 门禁探针（默认只读；唯一的写测试在最后且自动还原）
# 用法：./probe_gates.sh            （adb 已在 PATH，设备唯一）
#       ADB="adb -s <serial>" ./probe_gates.sh
set -u
ADB=${ADB:-adb}
S() { $ADB shell "$@" 2>&1; }
line() { printf '%-46s %s\n' "$1" "$2"; }
TR=/sys/kernel/tracing

echo "==================== 前置：上下文自检 ===================="
IDN=$(S id)
line "id" "$IDN"
case "$IDN" in
  *"uid=2000(shell)"*) echo "  -> 上下文正确（shell 属组含 3012 readtracefs）" ;;
  *) echo "  !! 当前不是 uid=2000(shell)（app 终端 u0_aXXX / 其它域）"
     echo "  !! tracefs 的 readtracefs(3012) 组只对 shell 生效；此上下文必然 EACCES"
     echo "  !! 请改用：adb shell ...（或 Shizuku 以 shell 身份执行）——脚本中止"
     exit 2 ;;
esac

echo "==================== 0. 身份/固件 ===================="
line "id"            "$(S id)"
line "uname -r"      "$(S uname -r)"
line "fingerprint"   "$(S getprop ro.build.fingerprint)"
line "security_patch" "$(S getprop ro.build.version.security_patch)"
line "boot_id"       "$(S cat /proc/sys/kernel/random/boot_id)"
line "uptime"        "$(S cat /proc/uptime)"
line "verifiedboot"  "$(S getprop ro.boot.verifiedbootstate)"
line "flash.locked"  "$(S getprop ro.boot.flash.locked)"
line "selinux"       "$(S getenforce)"

echo "==================== 1. 能力/沙箱 ===================="
for k in CapInh CapPrm CapEff CapBnd NoNewPrivs Seccomp; do
  line "$k" "$(S grep -m1 "^$k:" /proc/self/status)"
done

echo "==================== 2. tracefs 挂载与权限 ===================="
line "mount"          "$(S grep tracefs /proc/mounts)"
for p in $TR $TR/per_cpu $TR/per_cpu/cpu0 $TR/events $TR/events/kmem \
         $TR/per_cpu/cpu0/trace_pipe_raw $TR/tracing_on $TR/trace \
         $TR/set_event $TR/events/kmem/rss_stat/trigger; do
  line "stat $p" "$(S ls -ldn "$p" | head -1)"
done
# rc=124 -> 已打开并阻塞等待事件（GOOD）；rc=0 -> 打开成功且 EOF；rc=1/2 -> 无权限/不存在（BAD）
line "open trace_pipe_raw" "$(S "timeout 2 cat $TR/per_cpu/cpu0/trace_pipe_raw >/dev/null 2>&1; echo rc=\$?")"
line "write tracing_on"    "$(S "echo 0 > $TR/tracing_on && echo WRITABLE || echo DENIED")"
line "write set_event"     "$(S "echo > $TR/set_event 2>/dev/null && echo WRITABLE || echo DENIED")"

echo "==================== 3. 侦察面（只读） ===================="
line "panic_on_warn"       "$(S cat /proc/sys/kernel/panic_on_warn)"
line "kptr_restrict"       "$(S cat /proc/sys/kernel/kptr_restrict)"
line "perf_event_paranoid" "$(S cat /proc/sys/kernel/perf_event_paranoid)"
line "slabinfo readable"   "$(S "head -1 /proc/slabinfo >/dev/null 2>&1 && grep -m1 posix_timers /proc/slabinfo || echo DENIED")"
line "btf readable"        "$(S "head -c4 /sys/kernel/btf/vmlinux 2>/dev/null | od -An -tx1 | tr -d ' \n' || echo DENIED")"
line "slub_cpu_partial"    "$(S cat /sys/kernel/slab/posix_timers_cache/cpu_partial 2>/dev/null)"
line "objects/order"       "$(S cat /sys/kernel/slab/posix_timers_cache/objects /sys/kernel/slab/posix_timers_cache/order 2>/dev/null | tr '\n' ' ')"
line "vhook vr.ko"         "$(S "grep -c '^vr_ko' /proc/modules 2>/dev/null || echo 0")"

echo "==================== 4. 事件开关写测试（会还原） ===================="
TO0=$(S cat $TR/tracing_on | tr -d '\r')
echo "tracing_on(initial)=$TO0"
S "echo 0 > $TR/tracing_on"
R1=$(S "printf 'enable_event:kmem:mm_page_alloc\n' > $TR/events/kmem/rss_stat/trigger 2>/dev/null && echo OK || echo DENIED")
line "enable_event via rss_stat/trigger" "$R1"
if [ "$R1" = "OK" ]; then
  line "mm_page_alloc enable" "$(S cat $TR/events/kmem/mm_page_alloc/enable 2>/dev/null || echo UNREADABLE)"
  S "printf 'disable_event:kmem:mm_page_alloc\n' > $TR/events/kmem/rss_stat/trigger 2>/dev/null"
  line "mm_page_alloc enable(after)" "$(S cat $TR/events/kmem/mm_page_alloc/enable 2>/dev/null || echo UNREADABLE)"
fi
S "echo ${TO0:-0} > $TR/tracing_on"
line "tracing_on(restored)" "$(S cat $TR/tracing_on | tr -d '\r')"
echo "==================== done ===================="
