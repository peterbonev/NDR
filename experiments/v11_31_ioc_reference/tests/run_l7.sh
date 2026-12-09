#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
D=$(mktemp -d); trap 'rm -rf "$D"' EXIT HUP INT TERM
for t in l7_binding worker_bridge retention_gate; do
 cc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/ioc_root.c src/ndr_ioc.c src/ndr_ioc_l7.c tests/$t.c -pthread -lcrypto -o "$D/$t"
 (cd "$D"; ./$t)
 clang -std=c11 -O1 -g -Wall -Wextra -Werror -pedantic -fsanitize=address,undefined -Iinclude src/ioc_root.c src/ndr_ioc.c src/ndr_ioc_l7.c tests/$t.c -pthread -lcrypto -o "$D/$t-san"
 (cd "$D"; ./$t-san)
done
