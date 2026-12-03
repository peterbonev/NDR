#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
for cc in gcc clang; do
 echo "$cc optimized"
 "$cc" -std=c11 -O2 -Wall -Wextra -Werror -pedantic -pthread test.c -o "$tmp/test"; timeout 60 "$tmp/test"
 echo "$cc ASan/UBSan"
 "$cc" -std=c11 -O1 -g -Wall -Wextra -Werror -pedantic -pthread -fsanitize=address,undefined -fno-omit-frame-pointer -fno-pie -no-pie test.c -o "$tmp/test"; ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=halt_on_error=1 timeout 60 "$tmp/test"
done
