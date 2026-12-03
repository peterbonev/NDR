#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
python make_candidate.py
out=$(mktemp -d); trap 'rm -rf "$out"' EXIT
for cc in gcc clang; do
 for san in native sanitizer; do
  opts=(-O2); [[ $san == native ]] || opts=(-O1 -g -fsanitize=address,undefined -fno-pie -no-pie)
  echo "$cc candidate actual-frame $san"
  "$cc" -std=c11 -Wall -Wextra -Werror -pedantic -pthread "${opts[@]}" test_frame.c -o "$out/test"
  UBSAN_OPTIONS=halt_on_error=1 timeout 25 "$out/test"
 done
done
for src in test_wheel test_frame; do
 gcc -std=c11 -O1 -g -pthread -fsanitize=thread -fno-pie -no-pie "$src.c" -o "$out/tsan"
 timeout 30 "$out/tsan"
done
