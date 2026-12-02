#!/bin/sh
# Trusted local Linux only. New output directory; no GitHub Actions or fetching.
set -eu
if [ "$#" -ne 2 ]; then echo "usage: sh $0 NDR_EXPERIMENT NEW_OUTPUT_DIRECTORY" >&2; exit 2; fi
root=$(cd "$1" && pwd)
mkdir "$2"
out=$(cd "$2" && pwd)
python3 "$root/tools/materialize_engine_v1129r2.py" "$root" "$out/source"
cd "$out/source"
"${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror -pedantic -pthread src/ndr_live_pools.c -lm -lcrypto -o "$out/ndr_witness_native"
"${CC:-cc}" -std=c11 -O1 -Wall -Wextra -Werror -pedantic -pthread -fsanitize=undefined -fno-sanitize-recover=all src/ndr_live_pools.c -lm -lcrypto -o "$out/ndr_witness_ubsan"
"${CC:-cc}" -std=c11 -O1 -g -Wall -Wextra -Werror -pedantic -pthread -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie src/ndr_live_pools.c -lm -lcrypto -o "$out/ndr_witness_asan"
printf 'Built R.2 diagnostic-only engine variants in %s\n' "$out"
