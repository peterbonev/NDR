#!/bin/sh
# LOCAL execution only. No GitHub Actions. No network capture or live traffic.
set -eu
[ "$#" = 2 ] || { echo 'usage: build_native_i40r.sh NDR_CHECKOUT OUTPUT_DIR' >&2; exit 2; }
ROOT=$(cd "$1" && pwd); mkdir -p "$2"; OUT=$(cd "$2" && pwd)
NATIVE="$ROOT/experiments/v11_30_vlan5zs_engine/src"
REF="$ROOT/experiments/v11_31_ioc_reference"
[ -f "$NATIVE/ndr_ioc_offline_worker.h" ] || { echo 'I40R native source absent' >&2; exit 2; }
# Candidate must compile in both default and optional build modes. Preserve compiler output.
CC=${CC:-cc}
"$CC" -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I"$NATIVE" "$NATIVE/ndr_live_pools.c" -pthread -lcrypto -o "$OUT/ndr-baseline"
"$CC" -std=c11 -O2 -Wall -Wextra -Werror -pedantic -DHFX_IOC_OFFLINE_ENABLED -I"$NATIVE" -I"$REF/include" "$NATIVE/ndr_live_pools.c" "$REF/src/ioc_root.c" "$REF/src/ndr_ioc.c" -pthread -lcrypto -o "$OUT/ndr-ioc-screen"
python3 "$REF/tools/make_ioc_pcap.py" "$OUT"
"$CC" -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I"$REF/include" "$REF/src/ioc_root.c" "$REF/tests/native_ioc_fixture_journal.c" -pthread -o "$OUT/fixture-journal"
"$OUT/fixture-journal" "$OUT/ioc.bin"
"$OUT/ndr-baseline" --mode fast --pcap "$OUT/mixed.pcap" --slots 1024 --shards 1 --sort-clock capture --pace-us 1000 > "$OUT/baseline.json"
"$OUT/ndr-ioc-screen" --mode fast --pcap "$OUT/mixed.pcap" --slots 1024 --shards 1 --sort-clock capture --pace-us 1000 --ioc-journal "$OUT/ioc.bin" --ioc-generation 1 --ioc-capacity 64 --ioc-arena-bytes 1048576 > "$OUT/screen.json"
python3 - "$OUT/screen.json" <<'PY'
import json,sys
s=json.load(open(sys.argv[1]))['ioc_screen']
assert not s['failed'] and not s['authority'] and s['historical_generation']==1
assert sum(s[k] for k in ('skip','miss','candidate','hold'))==s['screened']
assert s['screened']>0 and s['candidate']>0
print('PASS native offline candidate screen smoke; NOT forensic or P1 qualification',s)
PY
