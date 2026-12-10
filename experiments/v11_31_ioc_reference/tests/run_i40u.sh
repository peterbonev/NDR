#!/bin/sh
# Local test suite; no network, Actions, NIC or production authorization.
set -eu
cd "$(dirname "$0")/.."
D=$(mktemp -d); trap 'rm -rf "$D"' EXIT HUP INT TERM
export PYTHONDONTWRITEBYTECODE=1
for mode in normal sanitizer; do
 if [ "$mode" = normal ]; then CC=cc; FLAGS='-O2'; else CC=clang; FLAGS='-O1 -g -fsanitize=address,undefined'; fi
 "$CC" -std=c11 $FLAGS -Wall -Wextra -Werror -pedantic -Iinclude src/ioc_root.c src/ndr_ioc.c tools/i40t_screen.c -pthread -o "$D/screen"
 "$CC" -std=c11 $FLAGS -Wall -Wextra -Werror -pedantic -Iinclude src/ioc_root.c tests/native_ioc_fixture_journal.c -pthread -o "$D/journal"
 echo "MODE $mode"
 python3 tests/test_i40u.py "$D/screen" "$D/journal"
done
