#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
python make_candidate.py
out=$(mktemp -d); trap 'rm -rf "$out"' EXIT
for cc in gcc clang; do
 for mode in baseline candidate; do
  flags=(); [[ $mode == candidate ]] || flags+=(-DBASELINE)
  for san in native sanitizer; do
   opts=(-O2); [[ $san == native ]] || opts=(-O1 -g -fsanitize=address,undefined -fno-pie -no-pie)
   echo "$cc $mode $san"
   "$cc" -std=c11 -Wall -Wextra -Werror -pedantic -pthread "${opts[@]}" "${flags[@]}" test_wheel.c -o "$out/test"
   UBSAN_OPTIONS=halt_on_error=1 timeout 20 "$out/test"
  done
 done
done
