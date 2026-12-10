#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
D=$(mktemp -d); trap 'rm -rf "$D"' EXIT HUP INT TERM
export PYTHONDONTWRITEBYTECODE=1
for mode in normal sanitizer; do
 if [ "$mode" = normal ]; then CC=cc; FLAGS='-O2'; else CC=clang; FLAGS='-O1 -g -fsanitize=address,undefined'; fi
 for stage in s t; do "$CC" -std=c11 $FLAGS -Wall -Wextra -Werror -pedantic -Iinclude src/ioc_root.c src/ndr_ioc.c tools/i40${stage}_screen.c -pthread -o "$D/screen-$stage"; done
 "$CC" -std=c11 $FLAGS -Wall -Wextra -Werror -pedantic -Iinclude src/ioc_root.c tests/native_ioc_fixture_journal.c -pthread -o "$D/journal"
 echo "MODE $mode"; python3 tests/test_i40t.py "$D/screen-s" "$D/journal"
 python3 tests/test_i40t_screen.py "$D/screen-s" "$D/screen-t" "$D/journal"
 python3 tests/test_i40t_publish.py "$D/screen-t" "$D/journal"
done
