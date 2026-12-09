#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
D=$(mktemp -d); trap 'rm -rf "$D"' EXIT HUP INT TERM
python3 - "$D/deliver_patched.h" <<'PY'
import json,sys
from pathlib import Path
s=Path('tests/i40o_native_deliver_baseline.txt').read_text(); count=0
for e in json.loads(Path('tools/i40o_native_edits.json').read_text())['ndr_tcp_http.h']:
    if e['old'] in s:
        assert s.count(e['old'])==1
        s=s.replace(e['old'],e['new'],1);count+=1
assert count==3,count
Path(sys.argv[1]).write_text(s)
PY
for mode in normal san; do
 if [ "$mode" = normal ]; then CC=cc; FLAGS='-O2'; else CC=clang; FLAGS='-O1 -g -fsanitize=address,undefined'; fi
 echo "--- $mode ---"
 $CC -std=c11 $FLAGS -Wall -Wextra -Werror -pedantic -I native -I "$D" tests/i40o_owner.c -o "$D/test-$mode"
 "$D/test-$mode"
done
