#!/bin/sh
# Offline-only component qualification, no GitHub Actions or live capture.
set -eu
if [ "$#" -ne 2 ]; then echo "usage: sh $0 NDR_EXPERIMENT NEW_OUTPUT_DIRECTORY" >&2; exit 2; fi
root=$(cd "$1" && pwd)
mkdir "$2"
out=$(cd "$2" && pwd)
PYTHONDONTWRITEBYTECODE=1 python3 "$root/tools/materialize_engine_vlan3b.py" "$root" "$out/source"
PYTHONDONTWRITEBYTECODE=1 python3 - "$root" "$out/source" <<'PY'
import hashlib
from pathlib import Path
import sys
src,dst=map(Path,sys.argv[1:])
rel='tests/vlan_scope_unit.c'
data=(src/rel).read_bytes()
want='d5853f6a74d4930763dd8788c7ca211a69e4ad4b'
if hashlib.sha1(f'blob {len(data)}\0'.encode()+data).hexdigest()!=want:
    raise SystemExit('HOLD: scope unit source blob mismatch')
(dst/rel).write_bytes(data)
PY
cd "$out/source"
for mode in native ubsan asan; do
    case "$mode" in
        native) flags='-O2';;
        ubsan) flags='-O1 -fsanitize=undefined -fno-sanitize-recover=all';;
        asan) flags='-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie';;
    esac
    "${CC:-cc}" -std=c11 -Wall -Wextra -Werror -pedantic $flags tests/vlan_scope_unit.c -o "$out/vlan_scope_$mode"
    "$out/vlan_scope_$mode"
done
