#!/bin/sh
set -eu
cd "$(dirname "$0")"
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT HUP INT TERM
for mode in native ubsan asan tsan; do
 case $mode in native) flags='-O2';; ubsan) flags='-O1 -fsanitize=undefined -fno-sanitize-recover=all';; asan) flags='-O1 -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie';; tsan) flags='-O1 -fsanitize=thread -no-pie';; esac
 ${CC:-cc} -std=c11 -Wall -Wextra -Werror -pedantic -pthread $flags test.c -o "$build/$mode"
 "$build/$mode"
 if [ "$mode" = native ]; then "$build/$mode" pressure; "$build/$mode" occupancy; "$build/$mode" churn; fi
 if [ "$mode" = asan ]; then "$build/$mode" churn; fi
done
