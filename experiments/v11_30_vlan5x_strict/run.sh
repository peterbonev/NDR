#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
for cc in gcc clang; do
  for src in test fuzz; do
    echo "$cc optimized $src"
    "$cc" -std=c11 -O2 -Wall -Wextra -Werror -pedantic "$src.c" -o "$tmp/test"; "$tmp/test"
    echo "$cc ASan/UBSan $src"
    "$cc" -std=c11 -O1 -g -Wall -Wextra -Werror -pedantic -fsanitize=address,undefined -fno-omit-frame-pointer -fno-pie -no-pie "$src.c" -o "$tmp/test"
    ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 "$tmp/test"
  done
done
