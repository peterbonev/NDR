#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT HUP INT TERM
for mode in native ubsan asan tsan; do
 case $mode in native) flags='-O2';; ubsan) flags='-O1 -g -fsanitize=undefined -fno-sanitize-recover=all';; asan) flags='-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie';; tsan) flags='-O1 -g -fsanitize=thread -no-pie';; esac
 "${CC:-cc}" -std=c11 -Wall -Wextra -Werror -pedantic -pthread $flags "$root/tests/vlan5c_model.c" -o "$out/$mode"
 loops=500; if [ "$mode" = tsan ]; then loops=100; fi
 timeout 90 "$out/$mode" "$loops"
done
