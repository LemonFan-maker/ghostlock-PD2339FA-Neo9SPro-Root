#!/usr/bin/env bash
# dump_partitions.sh - stream device partitions to the HOST.
#
# Why not `adb pull`: pull writes a device-side temp copy first (F2FS rule
# forbids that). Here the data goes block-device -> adb exec-out -> host file,
# with no device-side writes. Root (timer_pd2339 shell tp_off) is used only to
# chmod the *selected* devtmpfs nodes to 0666 so the unprivileged shell can
# stream them; devtmpfs permissions reset on reboot, nothing goes to /data.
#
# Usage:
#   ./dump_partitions.sh --list                # table of by-name + mapper sizes (no root)
#   ./dump_partitions.sh OUTDIR [name...]      # dump selected partitions
#   ./dump_partitions.sh OUTDIR --set core     # boot chain + logical partitions
#   ./dump_partitions.sh OUTDIR --set mtk      # MTK firmware partitions
#   ./dump_partitions.sh OUTDIR --set logs     # pstore/expdb/logdata/...
#   ./dump_partitions.sh OUTDIR --set calib    # nvram/nvdata/proinfo/...
#
# Notes:
#  * userdata (FBE, multi-GB) and metadata are refused unless --force.
#  * Every dumped file gets size + sha256 in manifest.tsv (host-computed).
#  * Logical partitions live under /dev/block/mapper/<name>; select as mapper/<name>.
set -uo pipefail

BIN=/data/local/tmp/timer_pd2339
ADB=${ADB:-adb}
ROOT_TIMEOUT=${ROOT_TIMEOUT:-300}

CORE="boot_a init_boot_a vendor_boot_a dtbo_a lk_a vbmeta_a vbmeta_system_a vbmeta_vendor_a"
MAPPER="system vendor system_ext product odm vendor_dlkm system_dlkm"
MTK="preloader_raw_a mcupm_a sspm_a scp_a spmfw_a gz_a tee_a md1dsp_a ccu_a dpm_a apusys_a mvpu_algo_a gpueb_a vcp_a audio_dsp_a connsys_bt_a connsys_gnss_a connsys_wifi_a modem_a"
LOGS="pstore expdb logdata logdump logsys mrdump"
CALIB="nvram nvdata nvcfg proinfo persist protect1 protect2 seccfg otp efuse flashinfo para pi_img_a dram_para"

die() { echo "error: $*" >&2; exit 1; }

dev_path() { # name -> device path
  case "$1" in
    mapper/*) echo "/dev/block/mapper/${1#mapper/}";;
    *)        echo "/dev/block/by-name/$1";;
  esac
}

need_bin() {
  $ADB shell "test -x $BIN" >/dev/null 2>&1 || die "missing $BIN on device"
}

# One-shot root session; its stdout is forwarded to the caller.
root_do() { # $1 = shell command sequence
  printf '%s\nexit\n' "$1" | timeout "$ROOT_TIMEOUT" $ADB shell \
    "cd /data/local/tmp && timeout $((ROOT_TIMEOUT - 60)) $BIN shell tp_off nopermissive" 2>/dev/null
}

open_nodes() { # $@ = device paths, chmod them 0666 for the duration of this boot
  local cmds="" p
  for p in "$@"; do cmds+="chmod 666 $p 2>/dev/null; "; done
  root_do "${cmds}echo NODES_OPEN" | grep -q NODES_OPEN || die "root session failed (need device + exploit)"
}

size_of() { # $1 = device path -> bytes; sysfs first (no root needed)
  local real s
  real=$($ADB shell "readlink -f $1" 2>/dev/null | tr -d '\r' | sed 's#.*/##')
  if [[ -n "$real" ]]; then
    s=$($ADB shell "cat /sys/class/block/$real/size 2>/dev/null" 2>/dev/null | tr -d '\r')
    if [[ "$s" =~ ^[0-9]+$ ]]; then echo $((s * 512)); return 0; fi
  fi
  s=$($ADB shell "blockdev --getsize64 $1 2>/dev/null" 2>/dev/null | tr -d '\r')
  [[ "$s" =~ ^[0-9]+$ ]] && { echo "$s"; return 0; }
  return 1
}

list_mode() {
  echo -e "partition\tbytes\tGiB"
  local p n
  for p in $($ADB shell 'ls /dev/block/by-name' 2>/dev/null | tr -d '\r'); do
    n=$(size_of "/dev/block/by-name/$p") || n="?"
    printf '%s\t%s\t%s\n' "$p" "$n" "$(awk -v b="$n" 'BEGIN{if(b=="?")print "?";else printf "%.2f", b/1073741824}')"
  done
  for p in $($ADB shell 'ls /dev/block/mapper' 2>/dev/null | tr -d '\r'); do
    n=$(size_of "/dev/block/mapper/$p") || n="?"
    printf 'mapper/%s\t%s\t%s\n' "$p" "$n" "$(awk -v b="$n" 'BEGIN{if(b=="?")print "?";else printf "%.2f", b/1073741824}')"
  done
}

dump_one() { # $1 = selector; $2 = outdir
  local name=$1 out=$2 path bytes target got sum
  path=$(dev_path "$name")
  bytes=$(size_of "$path") || { echo "skip  $name (no size)"; return 1; }
  target="$out/${name//\//_}.img"
  if [[ -f "$target" ]] && [[ "$(stat -c%s "$target")" == "$bytes" ]]; then
    echo "have  $name ($bytes bytes)"; return 0
  fi
  echo "dump  $name ($bytes bytes, $(awk -v b="$bytes" 'BEGIN{printf "%.2f",b/1073741824}') GiB)"
  if ! $ADB exec-out "dd if=$path bs=4M 2>/dev/null" > "$target"; then
    echo "FAIL  $name"; rm -f "$target"; return 1
  fi
  got=$(stat -c%s "$target")
  [[ "$got" == "$bytes" ]] || { echo "FAIL  $name size $got != $bytes"; return 1; }
  sum=$(sha256sum "$target" | cut -d' ' -f1)
  printf '%s\t%s\t%s\t%s\n' "$name" "$bytes" "$sum" "$(date -Is)" >> "$out/manifest.tsv"
  echo "done  $name sha256=$sum"
}

main() {
  [[ $# -ge 1 ]] || die "usage: $0 --list | $0 OUTDIR [name...] [--set core|mtk|logs|calib] [--force]"
  if [[ "$1" == "--list" ]]; then list_mode; exit 0; fi
  local out=$1; shift
  mkdir -p "$out"
  local want=() set="" force=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --set) set=$2; shift 2;;
      --force) force=1; shift;;
      *) want+=("$1"); shift;;
    esac
  done
  case "$set" in
    core) want+=($CORE); local m; for m in $MAPPER; do want+=("mapper/$m"); done;;
    mtk)  want+=($MTK);;
    logs) want+=($LOGS);;
    calib) want+=($CALIB);;
    "") :;;
    *) die "unknown set: $set";;
  esac
  [[ ${#want[@]} -gt 0 ]] || die "nothing selected"

  need_bin
  local sel=() n p
  for n in "${want[@]}"; do
    case "$n" in
      userdata|metadata) (( force )) || { echo "skip  $n (encrypted/huge; use --force)"; continue; };;
    esac
    sel+=("$n")
  done
  [[ ${#sel[@]} -gt 0 ]] || die "nothing to dump"

  # least privilege: open only the selected nodes, for this boot only
  local paths=()
  for n in "${sel[@]}"; do paths+=("$(dev_path "$n")"); done
  open_nodes "${paths[@]}"

  for n in "${sel[@]}"; do dump_one "$n" "$out" || true; done
  echo "manifest: $out/manifest.tsv"
}

main "$@"
