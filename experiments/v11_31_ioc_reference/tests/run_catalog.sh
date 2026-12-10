#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
D=$(mktemp -d); trap 'rm -rf "$D"' EXIT HUP INT TERM
for mode in normal san; do
 if [ "$mode" = normal ]; then CC=cc; FLAGS='-O2'; else CC=clang; FLAGS='-O1 -g -fsanitize=address,undefined'; fi
 $CC -std=c11 $FLAGS -Wall -Wextra -Werror -pedantic -Iinclude -Inative src/ioc_root.c src/ndr_ioc.c src/ndr_ioc_l7.c src/ndr_ioc_provenance.c src/ndr_ioc_wire_keys.c src/ndr_ioc_history.c src/ndr_ioc_journal_identity.c src/ndr_ioc_commit.c src/ndr_ioc_native_resolver.c src/ndr_ioc_span_select.c native/ndr_persistent_slab.c tests/catalog.c src/ndr_ioc_catalog.c src/ndr_ioc_catalog_index.c -pthread -lcrypto -o "$D/test-$mode"
 mkdir "$D/$mode"; (cd "$D/$mode"; ../test-$mode)
done
