#!/bin/sh
set -eu
cd "$(dirname "$0")"
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT HUP INT TERM
for mode in native ubsan asan tsan; do
  case $mode in
    native) flags='-O2';;
    ubsan) flags='-O1 -fsanitize=undefined -fno-sanitize-recover=all';;
    asan) flags='-O1 -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie';;
    tsan) flags='-O1 -fsanitize=thread -no-pie';;
  esac
  # Deliberate word splitting for compiler flags.
  ${CC:-cc} -std=c11 -Wall -Wextra -Werror -pedantic -pthread $flags test.c -o "$build/$mode"
  if [ "$mode" = native ]; then "$build/$mode" pressure; else "$build/$mode"; fi
done
