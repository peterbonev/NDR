#!/bin/sh
# Usage: sh tests/compare.sh /absolute/path/to/I40D /absolute/path/to/I40E
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
DROOT=$(cd "$1" && pwd); EROOT=$(cd "$2" && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT HUP INT TERM
CFLAGS='-std=c11 -O3 -Wall -Wextra -Werror -pedantic'
for stage in D E F; do
 case $stage in D) R=$DROOT;; E) R=$EROOT;; F) R=$ROOT;; esac
 cc $CFLAGS -I"$R/include" "$R/src/ioc_root.c" "$ROOT/tests/common_bench.c" -o "$T/$stage"
 cc $CFLAGS -I"$R/include" "$R/src/ioc_root.c" "$ROOT/tests/distribution.c" -o "$T/dist-$stage"
done
cc $CFLAGS -DHR_SCALAR -I"$ROOT/include" "$ROOT/src/ioc_root.c" "$ROOT/tests/common_bench.c" -o "$T/Fscalar"
cc $CFLAGS -I"$ROOT/include" "$ROOT/src/ioc_root.c" "$ROOT/tests/bench.c" -o "$T/Fupdate"
cd "$T"
for n in 100000 1000000 10000000; do for stage in D E F Fscalar Fupdate; do printf '%s ' "$stage"; "./$stage" "$n"; done; done
for n in 100000 1000000; do for c in 0 1; do for stage in D E F; do printf '%s ' "$stage"; "./dist-$stage" "$n" "$c"; done; done; done
