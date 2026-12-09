#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
D=$(mktemp -d); trap 'rm -rf "$D"' EXIT HUP INT TERM
ROOT=$(pwd)
CFLAGS='-std=c11 -Wall -Wextra -Werror -pedantic'
cc $CFLAGS -O2 -Iinclude src/ioc_root.c tests/test.c -pthread -o "$D/test"
(cd "$D"; ./test)
cc $CFLAGS -O2 -Iinclude src/ioc_root.c tests/radix.c -o "$D/radix"
(cd "$D"; ./radix)
cc $CFLAGS -O2 -Iinclude src/ioc_root.c tests/direct.c -o "$D/direct"
(cd "$D"; ./direct)
cc $CFLAGS -O2 -DHR_SCALAR -Iinclude src/ioc_root.c tests/direct.c -o "$D/direct-scalar"
(cd "$D"; ./direct-scalar)
cc $CFLAGS -O2 -Iinclude src/ioc_root.c tests/adaptive.c -o "$D/adaptive"
(cd "$D"; ./adaptive)
cc $CFLAGS -O2 -DHR_SCALAR -Iinclude src/ioc_root.c tests/adaptive.c -o "$D/adaptive-scalar"
(cd "$D"; ./adaptive-scalar)
cc $CFLAGS -O2 -fPIC -shared -Iinclude src/ioc_root.c -o "$D/libioc.so"
PYTHONDONTWRITEBYTECODE=1 python3 tools/bridge_test.py "$D/libioc.so"
cc $CFLAGS -O2 -Iinclude src/ioc_root.c tests/batch.c -pthread -o "$D/batch"
(cd "$D"; ./batch)
cc $CFLAGS -O2 -DHR_SCALAR -Iinclude src/ioc_root.c tests/batch.c -pthread -o "$D/batch-scalar"
(cd "$D"; ./batch-scalar)
if command -v clang >/dev/null; then
 clang $CFLAGS -O1 -g -fsanitize=address,undefined -Iinclude src/ioc_root.c tests/test.c -pthread -o "$D/san"
 (cd "$D"; ./san)
 clang $CFLAGS -O1 -g -fsanitize=address,undefined -Iinclude src/ioc_root.c tests/radix.c -o "$D/radix-san"
 (cd "$D"; ./radix-san)
 clang $CFLAGS -O1 -g -fsanitize=address,undefined -Iinclude src/ioc_root.c tests/direct.c -o "$D/direct-san"
 (cd "$D"; ./direct-san)
 clang $CFLAGS -O1 -g -fsanitize=address,undefined -Iinclude src/ioc_root.c tests/adaptive.c -o "$D/adaptive-san"
 (cd "$D"; ./adaptive-san)
 clang $CFLAGS -O1 -g -fsanitize=address,undefined -Iinclude src/ioc_root.c tests/batch.c -pthread -o "$D/batch-san"
 (cd "$D"; ./batch-san)
fi
if [ "${1:-}" = --bench ]; then
 cc $CFLAGS -O3 -Iinclude src/ioc_root.c tests/bench.c -o "$D/bench"
 (cd "$D"; for n in 100000 1000000 10000000; do ./bench "$n"; done)
fi

if [ "${1:-}" = --concurrent ]; then
 cc $CFLAGS -O2 -Iinclude src/ioc_root.c tests/concurrent.c -pthread -o "$D/concurrent"
 (cd "$D"; for mode in 0 1 2; do ./concurrent "$mode"; done)
fi
