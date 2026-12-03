#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
for cc in gcc clang; do
  for src in test_sort test_pipeline; do
    "$cc" -std=c11 -O2 -Wall -Wextra -Werror -pedantic -pthread "$src.c" -o "$tmp/test"
    timeout 60 "$tmp/test"
    "$cc" -std=c11 -O1 -g -Wall -Wextra -Werror -pedantic -pthread -fsanitize=address,undefined -fno-pie -no-pie "$src.c" -o "$tmp/test"
    ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 timeout 60 "$tmp/test"
  done
done
gcc -std=c11 -O1 -g -pthread -fsanitize=thread -fno-pie -no-pie test_pipeline.c -o "$tmp/tsan"
timeout 60 "$tmp/tsan"
