#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
trap 'rm -f tests/libioc.so tests/native_san' EXIT
cc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -fPIC -shared -Iinclude src/ioc_filter.c -o tests/libioc.so
python3 tests/test_ingest.py
cc -std=c11 -O1 -g -Wall -Wextra -Werror -pedantic -fsanitize=address,undefined -fno-omit-frame-pointer -Iinclude src/ioc_filter.c tests/test_native.c -o tests/native_san
./tests/native_san
