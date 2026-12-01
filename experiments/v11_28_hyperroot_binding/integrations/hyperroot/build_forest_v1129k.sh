#!/bin/sh
# Offline build of pinned upstream component. No fetch, no provisioning.
set -eu
if [ "$#" -ne 2 ]; then echo "usage: sh $0 HYPERROOT_SOURCE OUTPUT_DIRECTORY" >&2; exit 2; fi
root=$(cd "$1" && pwd)
manifest=$(cd "$(dirname "$0")" && pwd)/UPSTREAM_V11_29K.blobs
while read -r expected path; do
    actual=$(git hash-object "$root/$path")
    if [ "$actual" != "$expected" ]; then echo "HOLD: upstream blob mismatch: $path" >&2; exit 1; fi
done < "$manifest"
mkdir -p "$2"
out=$(cd "$2" && pwd)
cd "$root"
"${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror -pedantic -Iinclude -DHR_NDR_LIB_ONLY -fPIC -shared \
    src/foundation/hr_forest_authority.c src/foundation/hr_ndr_owner.c src/foundation/hr_ndr_slab_set.c \
    src/foundation/hr_ndr_registry_region.c src/foundation/hr_ndr_placement.c src/foundation/hr_ndr_binding.c \
    src/foundation/hr_ndr_evidence.c src/identity/hr_identity.c \
    -Wl,--version-script=tools/hr_forest_authority_k.map -lcrypto -o "$out/libforest.so"
"${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror -pedantic -Iinclude tools/hr_ndr_publish_closed_k.c \
    -L"$out" -lforest '-Wl,-rpath,$ORIGIN' -o "$out/hr_ndr_publish_closed"
printf 'Built pinned V11.29K authority and cold-path publisher in %s\n' "$out"
