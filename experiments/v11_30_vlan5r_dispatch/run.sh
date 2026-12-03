#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
for cc in gcc clang; do
  "$cc" -std=c11 -O2 -Wall -Wextra -Werror -pedantic test.c -o "$tmp/test"; "$tmp/test"
  "$cc" -std=c11 -O1 -g -Wall -Wextra -Werror -pedantic -fsanitize=address,undefined -fno-omit-frame-pointer -fno-pie -no-pie test.c -o "$tmp/test"
  ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 "$tmp/test"
done
gcc -std=c11 -O3 -Wall -Wextra -Werror -pedantic bench.c -o "$tmp/bench"; "$tmp/bench"
