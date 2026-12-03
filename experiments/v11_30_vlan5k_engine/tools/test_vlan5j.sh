#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT HUP INT TERM
for mode in native ubsan asan tsan; do
 case $mode in native) flags='-O2';; ubsan) flags='-O1 -g -fsanitize=undefined -fno-sanitize-recover=all';; asan) flags='-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie';; tsan) flags='-O1 -g -fsanitize=thread -no-pie';; esac
 echo "$mode"
 "${CC:-cc}" -std=c11 -DNDEBUG -DVLAN5J_EXTENDED -Wall -Wextra -Werror -pedantic -pthread $flags "$root/tests/vlan5j_cutover_unit.c" -o "$out/$mode"
 timeout 90 "$out/$mode"
done
