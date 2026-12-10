#!/bin/sh
# Local only; synthetic, no network/traffic emission and no GitHub Actions.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
[ "$#" = 1 ] || { echo 'usage: run_i40t_bench.sh OUTPUT_DIRECTORY' >&2; exit 2; }
mkdir -p "$1"; E=$(cd "$1" && pwd); D=$(mktemp -d); trap 'rm -rf "$D"' EXIT HUP INT TERM
cd "$ROOT"; CC=${CC:-cc}; FLAGS='-std=c11 -O3 -Wall -Wextra -Werror -pedantic'
"$CC" $FLAGS -Iinclude src/ioc_root.c src/ndr_ioc.c tools/i40t_screen.c -pthread -o "$D/screen"
"$CC" $FLAGS -Iinclude src/ioc_root.c tests/native_ioc_fixture_journal.c -pthread -o "$D/journal"
for variant in simd scalar; do F=''; [ "$variant" = simd ] || F=-DHR_SCALAR; "$CC" $FLAGS -march=native $F -Iinclude src/ioc_root.c src/ndr_ioc.c tests/i40t_worker_bench.c -pthread -o "$D/worker-$variant"; done
for i in 1 2 3; do for m in linear index; do python3 tools/i40t_index_bench.py "$m"; done; done > "$E/index-bench.jsonl"
python3 - "$D/repeated.pcap" <<'PY'
from pathlib import Path
import sys
p=Path('evidence-I40I/fixture/mixed.pcap').read_bytes();Path(sys.argv[1]).write_bytes(p[:24]+p[24:]*100000)
PY
"$D/journal" "$D/fixture.bin"; sha256sum "$D/repeated.pcap" "$D/fixture.bin" > "$E/replay-inputs.sha256"
for rep in 1 2 3; do for width in $( [ "$rep" = 2 ] && echo '16 8 4 1' || echo '1 4 8 16'); do echo "run=$rep width=$width"; /usr/bin/time -f 'elapsed_s=%e rss_kib=%M' "$D/screen" "$D/repeated.pcap" "$D/fixture.bin" 1 64 1048576 "$width" > /dev/null; done; done > "$E/replay-bench.log" 2>&1
sha256sum -c "$E/replay-inputs.sha256"
cd "$D"
for profile in 0 1; do if [ "$profile" = 0 ]; then tag=scatter; else tag=concentrated; fi; /usr/bin/time -f 'elapsed_s=%e rss_kib=%M' ./worker-simd 1000000 "$profile" > "$E/worker-1m-$tag.log" 2>&1; done
for variant in simd scalar; do /usr/bin/time -f 'elapsed_s=%e rss_kib=%M' ./worker-$variant 100000 0 > "$E/worker-100k-$variant.log" 2>&1; done
