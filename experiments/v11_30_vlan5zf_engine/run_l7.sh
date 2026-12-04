#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
baseline="../v11_30_vlan5zc_engine"
python3 - <<'PY'
import pathlib,hashlib
for root in (pathlib.Path('.'),pathlib.Path('../v11_30_vlan5zc_engine')):
 for line in (root/'CANDIDATE_BLOBS').read_text().splitlines():
  sha,name=line.split(); b=(root/'src'/name).read_bytes()
  assert hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==sha,name
print('PASS both complete candidate inventories')
PY
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
common=(-std=c11 -Wall -Wextra -Werror -pedantic)
gcc "${common[@]}" -O2 -I "$baseline/src" test_l7_meta.c -o "$work/meta-original"
"$work/meta-original" --probe
gcc "${common[@]}" -O2 -I "$baseline/src" test_l7_runtime.c -o "$work/runtime-original"
"$work/runtime-original" --baseline
for cc in gcc clang; do
  for mode in native ubsan asan; do
    flags=(-O2)
    if [[ $mode == ubsan ]]; then flags=(-O1 -g -fsanitize=undefined -fno-sanitize-recover=all); fi
    if [[ $mode == asan ]]; then flags=(-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-pie -no-pie); fi
    echo "=== $cc $mode ==="
    "$cc" "${common[@]}" "${flags[@]}" -I src test_l7_meta.c -o "$work/meta"
    ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 timeout 60 "$work/meta"
    "$cc" "${common[@]}" "${flags[@]}" -I src test_l7_runtime.c -o "$work/runtime"
    ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 timeout 60 "$work/runtime"
  done
done
