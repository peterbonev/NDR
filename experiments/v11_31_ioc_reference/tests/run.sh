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
cc $CFLAGS -O2 -fPIC -shared -Iinclude src/ioc_root.c -o "$D/libioc.so"
PYTHONDONTWRITEBYTECODE=1 python3 tools/bridge_test.py "$D/libioc.so"
if command -v clang >/dev/null; then
 clang $CFLAGS -O1 -g -fsanitize=address,undefined -Iinclude src/ioc_root.c tests/test.c -pthread -o "$D/san"
 (cd "$D"; ./san)
 clang $CFLAGS -O1 -g -fsanitize=address,undefined -Iinclude src/ioc_root.c tests/radix.c -o "$D/radix-san"
 (cd "$D"; ./radix-san)
fi
if [ "${1:-}" = --bench ]; then
 cc $CFLAGS -O3 -Iinclude src/ioc_root.c tests/bench.c -o "$D/bench"
 (cd "$D"; for n in 100000 1000000 10000000; do ./bench "$n"; done)
fi
