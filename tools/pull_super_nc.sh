#!/usr/bin/env bash
# 拉取 super 全量镜像（设备侧 read → 宿主侧文件，双端 sha256 校验）
#
# 背景：`adb pull /dev/block/by-name/super` 在 ~1.3 GB 处会把宿主 adb server 卡死
#       （设备未重启、非 panic）；`adb exec-out 'dd ...'` 只能到 ~13 MB/s。
#       本机实测最优通道 = adb forward + 设备端 nc，吃满 USB2 上限 ~41.7 MB/s。
#
# 前置（每个 boot 都要重做）：
#   1) 设备 Permissive（冷启动后 `./timer_pd2339 shell tp_off` 即可）
#   2) root 会话内 `chmod 666 /dev/block/by-name/super`
#
# 用法：./pull_super_nc.sh [输出路径] [端口]
set -euo pipefail
OUT=${1:-/mnt/c9484bc0-c4b3-443c-8378-d72c9f78d3d8/Working/Rootless/PD2339FA/analysis/2026-11-24/extract/super.img}
PORT=${2:-17777}
DEV=/dev/block/by-name/super

timeout 20 adb forward --remove "tcp:$PORT" >/dev/null 2>&1 || true
timeout 20 adb forward "tcp:$PORT" "tcp:$PORT"

# 设备端监听；dd 读到 EOF 即分区末尾，nc 随连接关闭退出
( timeout 900 adb shell "dd if=$DEV bs=1M 2>/dev/null | nc -l -p $PORT" >/dev/null 2>&1 & )
sleep 2

python3 - "$OUT" "$PORT" <<'PY'
import hashlib, os, socket, sys, time
out, port = sys.argv[1], int(sys.argv[2])
h = hashlib.sha256(); n = 0; t0 = time.time()
s = socket.create_connection(("127.0.0.1", port), timeout=30)
tmp = out + ".part"
with open(tmp, "wb") as f:
    while True:
        b = s.recv(1 << 20)
        if not b:
            break
        f.write(b); h.update(b); n += len(b)
        if n % (1 << 30) < len(b):
            dt = time.time() - t0
            print(f"{n/2**20:.0f} MiB  {n/dt/1e6:.1f} MB/s", flush=True)
dt = time.time() - t0
print(f"got {n} bytes in {dt:.1f}s = {n/dt/1e6:.1f} MB/s")
os.replace(tmp, out)
print("host_sha256", h.hexdigest())
PY

echo "=== device sha256 ==="
timeout 400 adb shell "sha256sum $DEV"
timeout 20 adb forward --remove "tcp:$PORT" >/dev/null 2>&1 || true
