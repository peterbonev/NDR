#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
for cc in gcc clang; do
  for src in replay ownership; do
    echo "$cc optimized $src"
    "$cc" -std=c11 -O2 -Wall -Wextra -Werror -pedantic -pthread "$src.c" -o "$tmp/test"; "$tmp/test"
    echo "$cc ASan/UBSan $src"
    "$cc" -std=c11 -O1 -g -Wall -Wextra -Werror -pedantic -pthread -fsanitize=address,undefined -fno-omit-frame-pointer -fno-pie -no-pie "$src.c" -o "$tmp/test"
    ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 "$tmp/test"
  done
done
gcc -std=c11 -O1 -g -pthread -fsanitize=thread -fno-pie -no-pie ownership.c -o "$tmp/tsan"
"$tmp/tsan"
