#!/bin/sh
# Local compiler only; no fetching, GitHub Actions, live capture or traffic.
set -eu
if [ "$#" -ne 2 ]; then echo "usage: sh $0 NDR_EXPERIMENT NEW_OUTPUT_DIRECTORY" >&2; exit 2; fi
root=$(cd "$1" && pwd)
mkdir "$2"
out=$(cd "$2" && pwd)
PYTHONDONTWRITEBYTECODE=1 python3 "$root/tools/materialize_engine_vlan3b.py" "$root" "$out/source"
cd "$out/source"
for mode in native ubsan asan; do
    case "$mode" in
        native) flags='-O2';;
        ubsan) flags='-O1 -fsanitize=undefined -fno-sanitize-recover=all';;
        asan) flags='-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie';;
    esac
    for suite in vlan vlan_aux vlan_state vlan_evidence vlan_decode vlan_run_gate; do
        "${CC:-cc}" -std=c11 -Wall -Wextra -Werror -pedantic -pthread $flags "tests/${suite}_unit.c" -lm -o "$out/${suite}_$mode"
        "$out/${suite}_$mode"
    done
    "${CC:-cc}" -std=c11 -Wall -Wextra -Werror -pedantic -pthread $flags src/ndr_live_pools.c -lm -o "$out/ndr_vlan_$mode"
done
PYTHONDONTWRITEBYTECODE=1 python3 "$root/tools/test_engine_vlan.py" --build "$out"
PYTHONDONTWRITEBYTECODE=1 python3 "$root/tools/test_engine_vlan3.py" --build "$out"
PYTHONDONTWRITEBYTECODE=1 python3 "$root/tools/test_engine_vlan3b.py" --build "$out"
printf 'PASS local VLAN.3b build and replay gate in %s\n' "$out"
