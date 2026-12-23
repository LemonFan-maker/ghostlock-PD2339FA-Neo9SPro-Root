# GhostLock v3 — PD2339FA (Android 17 / 6.1.172)

面向 **vivo PD2339FA / V2339FA（iQOO Neo9S Pro）** Android 17 的临时 root 方案：

- `xprobe/xprobe32.c`：CVE-2026-143466（Use-After-Rebirth）利用链。用 tracefs kmem 事件泄漏本 boot 的 KASLR slide 与 cred 地址，order-3 UDS dgram 回收 TCPv6 slab 页，fake-skb 任意写完成提权、绕过 `vr.ko` sys_exit killer 与 `hooks_defend`，随后将基础 KernelSU 模块绑定到当前 slide 并加载。
- `oneclick/`：Shizuku 前端 APK。通过 Shizuku 以 shell 身份推送并运行 `xprobe32`，完成提权、KernelSU 加载与 root 验证；界面显示完整 console 日志。
- `sukisu/`：最新 SukiSU-Nova 源码（上游 `4d2be920` + PD2339FA 修改 `40c32727`：移除 `kernel/core/init.c` 中的 late-load 自动 `setenforce(true)`），及其 manager/ksud 构建源。
- `ksu/`：`kernelsu-6172-raw.ko`（来自上述 SukiSU 源码，已去除 debug 段）、`kallsyms_6172.txt`、`make_device_ko.py` 与 `bake_base_ko.sh`。

## 目标环境

| 项 | 值 |
| :--- | :--- |
| 机型 | vivo PD2339FA / V2339FA（iQOO Neo9S Pro） |
| 系统 | Android 17，`PD2339I_A_17.3.7.1.W10.V000L1` |
| 内核 | `6.1.172-android14-11-maybe-dirty` |
| 安全补丁 | `2026-11-01` |
| 旧版本 | 6.1.145 / Android 16 的 A-B futex 路线保留在 `v2` 分支 |

## GitHub Actions 构建

推送 `v3` 分支（或 `workflow_dispatch`）会触发 `.github/workflows/apk.yml`，产出两个 APK artifact：

1. `oneclick-apk`：CI 用 NDK r30 从 `xprobe/xprobe32.c` 编译 `xprobe32`；用 `ksu/bake_base_ko.sh` 从 `ksu/kernelsu-6172-raw.ko` + `ksu/kallsyms_6172.txt` 生成基础 `kernelsu-base-6172.ko`（base runtime `_text = 0xffffffdbb6a00000`，slide `0x1baea00000`，md5 `a97a93642a8483556aade5cad6a8d6f9`），再打包进 APK。
2. `manager-apk`：CI 编译 `libksud.so` 并构建 `sukisu/manager`（`managerVersionCode=35200`，`managerVersionName=v3.0.0`），对应 KernelSU manager UAPI 7。

两个 APK 均使用仓库 secret `ANDROID_DEBUG_KEYSTORE_B64` 的调试签名；CI 会校验 APK 证书 SHA-256 必须等于 `9e4c8b5595b8339c528e632600b08a8b26ff69bce6ab61fbdf28b2fff3dfbb60`（与 ko 内烘焙的 `KSU_EXPECTED_HASH` 一致）。该 secret 缺失时 CI 直接失败，不在仓库保存签名材料。

Tag 推送（`v*`）会把两个 APK 上传到对应 GitHub Release。

## 设备使用

前置：设备已安装并运行 Shizuku，已通过 adb 授权 shell。

1. 安装 CI 产出的 `manager-apk`（若已安装旧的 `com.sukisu.nova`，用 `adb install -r` 覆盖；本版本 `versionCode=35200`）。
2. 安装 CI 产出的 `oneclick-apk`（`com.pd2339.oneclick`）。
3. 打开 **PD2339 OneClick**：
   - 状态显示“Shizuku 已授权，可以开始一键提权”后点击 **一键提权 + 加载 KernelSU**（若未授权先点“请求 Shizuku 权限”并在弹窗允许）。
   - App 会通过 Shizuku 推送 `xprobe32` 与 `kernelsu-base-6172.ko` 到 `/data/local/tmp`，执行 `./xprobe32 0 x6 300 24 128`，然后验证 `/system/bin/su -c id` 与 `/proc/modules` 中的 `kernelsu`。
4. 成功标志：console 显示 `[app] SUCCESS: 提权成功且 KernelSU 已加载`；`su -c id` 为 `uid=0(root) ... context=u:r:ksu:s0`，`getenforce` 为 `Permissive`。

> 注意：`xprobe32` 退出后会留下 holder 进程持有未命中 trigger 的 socket fd。**禁止 kill holder，也禁止在 holder 存活时直接关闭其 fd**；否则会触发 sock_diag 延迟销毁 UAF 导致 kernel panic。提权为 per-boot 临时 root，设备重启后需重新运行。

## 本地构建（可选）

```sh
# 1) 生成基础 ko（需要 python3 + pyelftools）
./ksu/bake_base_ko.sh
md5sum oneclick/app/src/main/assets/kernelsu-base-6172.ko
# 期望 a97a93642a8483556aade5cad6a8d6f9

# 2) 编译 xprobe32（NDK r30）
CLANG=$ANDROID_HOME/ndk/30.0.16248370/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android31-clang
"$CLANG" -static -O2 -g -std=gnu11 -ldl \
  -o oneclick/app/src/main/assets/xprobe32 xprobe/xprobe32.c

# 3) oneclick APK（需要 $HOME/.android/debug.keystore 与 ko 的 expected hash 匹配）
cd oneclick && ./gradlew --no-daemon :app:assembleDebug

# 4) manager APK
cd sukisu
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/29.0.14206865"
export LIBCLANG_PATH="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/lib"
source .github/scripts/setup-rust-build.sh aarch64-linux-android 26
cargo build --target aarch64-linux-android --release --manifest-path ./userspace/ksud/Cargo.toml
mkdir -p manager/app/src/main/jniLibs/arm64-v8a
cp target/aarch64-linux-android/release/ksud manager/app/src/main/jniLibs/arm64-v8a/libksud.so
cd manager && ./gradlew --no-daemon assembleDebug \
  -PmanagerVersionCode=35200 -PmanagerVersionName=v3.0.0
```

## 备注

- 仅在文中目标固件/内核上验证；其他版本的内核符号、结构偏移和模块 vermagic 都需要重新核对。
- 不修改 `/system`、`/vendor` 或任何分区；运行时只向 `/data/local/tmp` 写入测试二进制与 ko。
