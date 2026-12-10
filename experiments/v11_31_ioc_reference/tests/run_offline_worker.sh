#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
D=$(mktemp -d); trap 'rm -rf "$D"' EXIT HUP INT TERM
for mode in ${MODES:-normal san}; do
 case $mode in normal) CC=cc; FLAGS='-O2';; san) CC=clang; FLAGS='-O1 -g -fsanitize=address,undefined';; tsan) CC=cc; FLAGS='-O1 -g -fsanitize=thread -fno-pie -no-pie';; esac
 $CC -std=c11 $FLAGS -Wall -Wextra -Werror -pedantic -Iinclude -Inative src/ioc_root.c src/ndr_ioc.c tests/offline_worker.c -pthread -o "$D/test-$mode"
 mkdir "$D/$mode"; (cd "$D/$mode"; ../test-$mode)
done
