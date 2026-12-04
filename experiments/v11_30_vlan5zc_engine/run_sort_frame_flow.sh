#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
python3 - <<'PY'
import pathlib,hashlib
p=pathlib.Path('src'); n=0
for line in pathlib.Path('CANDIDATE_BLOBS').read_text().splitlines():
 sha,name=line.split(); f=p/name
 if f.exists():
  b=f.read_bytes(); assert hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==sha,name;n+=1
for name in ['ndr_sort_key.h','ndr_frame_pool.h','ndr_flow_pool.h','ndr_udp_checksum.h','ndr_udp_fragment.h','ndr_slot_lease.h','ndr_vlan.h']:
 assert (p/name).is_file(),name
print('PASS verified',n,'/ 46 pinned source files available')
PY
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
for cc in gcc clang; do
  for mode in native ubsan asan; do
    flags=(-O2)
    if [[ $mode == ubsan ]]; then flags=(-O1 -g -fsanitize=undefined -fno-sanitize-recover=all); fi
    if [[ $mode == asan ]]; then flags=(-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-pie -no-pie); fi
    echo "=== $cc $mode ==="
    "$cc" -std=c11 -Wall -Wextra -Werror -pedantic -pthread -I src "${flags[@]}" test_sort_frame_flow.c -o "$work/test"
    ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 timeout 60 "$work/test"
  done
done
