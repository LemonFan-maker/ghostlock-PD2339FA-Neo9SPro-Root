#!/bin/sh
set -e
DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
KO=${KO:-$DIR/kernelsu-6172-raw.ko}
KALLSYMS=${KALLSYMS:-$DIR/kallsyms_6172.txt}
OUT=${OUT:-$DIR/../oneclick/app/src/main/assets/kernelsu-base-6172.ko}
TEXT=${KO_TEXT_BASE:-0xffffffdbb6a00000}
RELEASE=${KO_RELEASE:-6.1.172-android14-11-maybe-dirty}

[ -f "$KO" ]       || { echo "ERROR: base ko not found: $KO" >&2; exit 1; }
[ -f "$KALLSYMS" ] || { echo "ERROR: kallsyms not found: $KALLSYMS" >&2; exit 1; }
mkdir -p "$(dirname -- "$OUT")"
exec python3 "$DIR/make_device_ko.py" \
    --ko "$KO" --kallsyms "$KALLSYMS" \
    --text "$TEXT" --release "$RELEASE" --out "$OUT" --no-strip
