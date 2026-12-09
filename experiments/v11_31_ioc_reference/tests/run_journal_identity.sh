#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
D=$(mktemp -d); trap 'rm -rf "$D"' EXIT HUP INT TERM
for mode in normal san; do
 if [ "$mode" = normal ]; then CC=cc; FLAGS='-O2'; else CC=clang; FLAGS='-O1 -g -fsanitize=address,undefined'; fi
 $CC -std=c11 $FLAGS -Wall -Wextra -Werror -pedantic -Iinclude src/ioc_root.c src/ndr_ioc_journal_identity.c tests/journal_identity.c -pthread -lcrypto -o "$D/test-$mode"
 mkdir "$D/$mode"; (cd "$D/$mode"; ../test-$mode)
done
