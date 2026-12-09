#!/bin/sh
# Usage: sh tests/compare_batch.sh /path/to/I40D /path/to/I40G [record_count]
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
DROOT=$(cd "$1" && pwd); GROOT=$(cd "$2" && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT HUP INT TERM
CFLAGS='-std=c11 -O3 -march=native -Wall -Wextra -Werror -pedantic'
for stage in D G H; do
 extra=''; case $stage in D) R=$DROOT; extra=-DBASE_D;; G) R=$GROOT;; H) R=$ROOT;; esac
 cc $CFLAGS $extra -I"$R/include" "$R/src/ioc_root.c" "$ROOT/tests/batch_bench.c" -o "$T/bench$stage"
done
cd "$T"
for n in ${3:-100000 1000000 10000000}; do
 for mode in 0 1 2; do
  for stage in D G H; do echo "stage=$stage"; "./bench$stage" "$n" "$mode"; done
 done
done
