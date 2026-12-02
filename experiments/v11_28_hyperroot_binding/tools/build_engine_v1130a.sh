#!/bin/sh
# Trusted local Linux only. New output directory; no GitHub Actions or fetching.
set -eu
if [ "$#" -ne 2 ]; then echo "usage: sh $0 NDR_EXPERIMENT NEW_OUTPUT_DIRECTORY" >&2; exit 2; fi
root=$(cd "$1" && pwd)
mkdir "$2"
out=$(cd "$2" && pwd)
PYTHONDONTWRITEBYTECODE=1 python3 "$root/tools/materialize_engine_v1130a.py" "$root" "$out/source"
cd "$out/source"
"${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror -pedantic -pthread src/ndr_live_pools.c -lm -o "$out/ndr_mode_native"
"${CC:-cc}" -std=c11 -O1 -Wall -Wextra -Werror -pedantic -pthread -fsanitize=undefined -fno-sanitize-recover=all src/ndr_live_pools.c -lm -o "$out/ndr_mode_ubsan"
"${CC:-cc}" -std=c11 -O1 -g -Wall -Wextra -Werror -pedantic -pthread -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie src/ndr_live_pools.c -lm -o "$out/ndr_mode_asan"
# Negative-only compatibility build: verify that historical authority flags
# cannot be used to circumvent OFF mode. It is not a forensic-qualified binary.
"${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror -pedantic -pthread -DHFX_CONTROL_ENABLED src/ndr_live_pools.c -lm -lcrypto -o "$out/ndr_mode_control_guard"
printf 'Built V11.30A operational variants in %s\n' "$out"
