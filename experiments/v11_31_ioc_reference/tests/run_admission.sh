#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
D=$(mktemp -d); trap 'rm -rf "$D"' EXIT HUP INT TERM
for mode in ${MODES:-normal san}; do
 case $mode in normal) CC=cc; FLAGS='-O2';; san) CC=clang; FLAGS='-O1 -g -fsanitize=address,undefined';; tsan) CC=cc; FLAGS='-O1 -g -fsanitize=thread -fno-pie -no-pie';; esac
 $CC -std=c11 $FLAGS -Wall -Wextra -Werror -pedantic -Iinclude -Inative src/ioc_root.c src/ndr_ioc.c src/ndr_ioc_l7.c src/ndr_ioc_provenance.c src/ndr_ioc_wire_keys.c src/ndr_ioc_history.c src/ndr_ioc_journal_identity.c src/ndr_ioc_commit.c src/ndr_ioc_native_resolver.c src/ndr_ioc_span_select.c native/ndr_persistent_slab.c tests/admission.c src/ndr_ioc_catalog.c src/ndr_ioc_catalog_index.c src/ndr_ioc_admission.c -pthread -lcrypto -o "$D/test-$mode"
 $CC -std=c11 $FLAGS -Wall -Wextra -Werror -pedantic -Iinclude -Inative tests/native_authority_contract.c -o "$D/native-$mode"
 "$D/native-$mode"
 mkdir "$D/$mode"; (cd "$D/$mode"; ../test-$mode)
done
