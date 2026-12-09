#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
D=$(mktemp -d); trap 'rm -rf "$D"' EXIT HUP INT TERM
ROOT=$(pwd)
python3 tools/make_ioc_pcap.py "$D"
for test in ndr_adapter replay native_bridge_contract decoder_bounds; do
 cc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/ioc_root.c src/ndr_ioc.c tests/$test.c -pthread -o "$D/$test"
 (cd "$D"; ./$test mixed.pcap labels.txt)
 if command -v clang >/dev/null; then
 clang -std=c11 -O1 -g -Wall -Wextra -Werror -pedantic -fsanitize=address,undefined -Iinclude src/ioc_root.c src/ndr_ioc.c tests/$test.c -pthread -o "$D/$test-san"
 (cd "$D"; ./$test-san mixed.pcap labels.txt)
 fi
done
