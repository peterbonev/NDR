#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
python3 - <<'PY'
import hashlib,pathlib
def blob(p):
    b=p.read_bytes()
    return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
m=pathlib.Path('CANDIDATE_BLOBS')
assert blob(m)=='9772441e25a755f1b240d465afdeda0c6e62ee9c'
for line in m.read_text().splitlines():
    sha,name=line.split()
    assert blob(pathlib.Path('src')/name)==sha,name
assert blob(pathlib.Path('test_incident_5zd.c'))=='eb6d944bf0ccae1541fcbee18da60995e5e9c969'
print('PASS: full candidate source and native incident test blob integrity')
PY
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
for cc in gcc clang; do
  for mode in native ubsan asan; do
    flags=(-O2)
    if [[ $mode == ubsan ]]; then flags=(-O1 -g -fsanitize=undefined -fno-sanitize-recover=all); fi
    if [[ $mode == asan ]]; then flags=(-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-pie -no-pie); fi
    echo "=== $cc $mode ==="
    "$cc" -std=c11 -Wall -Wextra -Werror -pedantic -pthread -I src "${flags[@]}" test_incident_5zd.c -o "$work/incident"
    ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 timeout 60 "$work/incident"
  done
done
gcc -std=c11 -Wall -Wextra -Werror -pedantic -pthread -I src -O1 -g -fsanitize=thread -fno-pie -no-pie test_incident_5zd.c -o "$work/tsan"
TSAN_OPTIONS=halt_on_error=1 timeout 60 "$work/tsan"
