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
for mode in ${MODES:-normal san}; do
 case $mode in normal) CC=cc; FLAGS='-O2';; san) CC=clang; FLAGS='-O1 -g -fsanitize=address,undefined';; tsan) CC=cc; FLAGS='-O1 -g -fsanitize=thread -fno-pie -no-pie';; esac
 $CC -std=c11 $FLAGS -Wall -Wextra -Werror -pedantic -Iinclude -Inative -I"$D" src/ioc_root.c src/ndr_ioc.c src/ndr_ioc_l7.c src/ndr_ioc_provenance.c src/ndr_ioc_wire_keys.c src/ndr_ioc_history.c src/ndr_ioc_journal_identity.c src/ndr_ioc_commit.c src/ndr_ioc_native_resolver.c src/ndr_ioc_span_select.c native/ndr_persistent_slab.c tests/offline_chain.c src/ndr_ioc_catalog.c src/ndr_ioc_catalog_index.c src/ndr_ioc_admission.c -pthread -lcrypto -o "$D/test-$mode"
 mkdir "$D/$mode"; (cd "$D/$mode"; ../test-$mode)
done
