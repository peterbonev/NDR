#!/bin/sh
# Usage: sh tests/compare.sh /absolute/path/to/I40D /absolute/path/to/I40F
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
DROOT=$(cd "$1" && pwd); FROOT=$(cd "$2" && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT HUP INT TERM
CFLAGS='-std=c11 -O3 -march=native -Wall -Wextra -Werror -pedantic'
for stage in D F G; do
 case $stage in D) R=$DROOT;; F) R=$FROOT;; G) R=$ROOT;; esac
 for workload in common_bench distribution; do
  cc $CFLAGS -I"$R/include" "$R/src/ioc_root.c" "$ROOT/tests/$workload.c" -o "$T/$stage-$workload"
 done
done
cc $CFLAGS -I"$ROOT/include" "$ROOT/src/ioc_root.c" "$ROOT/tests/bench.c" -o "$T/G-update"
cd "$T"
for n in 100000 1000000 10000000; do
 for stage in D F G; do printf '%s ' "$stage"; "./$stage-common_bench" "$n"; done
 for c in 0 1; do
  stages='D F G'; if [ "$n" = 10000000 ]; then stages='D G'; fi
  for stage in $stages; do printf '%s ' "$stage"; "./$stage-distribution" "$n" "$c"; done
 done
 ./G-update "$n"
done
