#!/bin/sh
# Build only on a trusted local Linux checkout. No network and no GitHub Actions.
set -eu
if [ "$#" -ne 2 ]; then echo "usage: sh $0 NDR_V11_28_SOURCE OUTPUT_DIRECTORY" >&2; exit 2; fi
root=$(cd "$1" && pwd)
manifest=$(cd "$(dirname "$0")" && pwd)/ENGINE_V11_29O.blobs
while read -r expected path; do
    if [ ! -f "$root/$path" ]; then echo "HOLD: missing $path" >&2; exit 1; fi
    actual=$(git hash-object "$root/$path")
    if [ "$actual" != "$expected" ]; then echo "HOLD: engine blob mismatch: $path" >&2; exit 1; fi
done < "$manifest"
mkdir -p "$2"
out=$(cd "$2" && pwd)
cd "$root"
"${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror -pedantic -pthread src/ndr_live_pools.c -lm -o "$out/ndr_live_pools"
"${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror -pedantic -pthread -DHFX_CONTROL_ENABLED src/ndr_live_pools.c -lm -lcrypto -o "$out/ndr_live_pools_control"
"${CC:-cc}" -std=c11 -O1 -Wall -Wextra -Werror -pedantic -pthread -DHFX_CONTROL_ENABLED -fsanitize=undefined -fno-sanitize-recover=all src/ndr_live_pools.c -lm -lcrypto -o "$out/ndr_live_pools_control_ubsan"
"${CC:-cc}" -std=c11 -O1 -g -Wall -Wextra -Werror -pedantic -pthread -DHFX_CONTROL_ENABLED -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie src/ndr_live_pools.c -lm -lcrypto -o "$out/ndr_live_pools_control_asan"
printf 'Built pinned engine variants in %s\n' "$out"
