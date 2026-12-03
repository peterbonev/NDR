#!/bin/bash
# Build the original and the staged engine locally, never capture or transmit.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
[[ $# == 1 ]] || { echo "usage: bash build_pair.sh NEW_BUILD_DIR" >&2; exit 2; }
mkdir "$1"; out=$(cd "$1" && pwd)
for arm in baseline candidate; do
  if [[ $arm == baseline ]]; then src="$root/experiments/v11_30_vlan5k_engine/src/ndr_live_pools.c"; else src="$root/experiments/v11_30_vlan5s_engine/src/ndr_live_pools.c"; fi
  mkdir "$out/$arm"
  for mode in native ubsan asan; do
    case "$mode" in
      native) flags=(-O2);;
      ubsan) flags=(-O1 -g -fsanitize=undefined -fno-sanitize-recover=all);;
      asan) flags=(-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie);;
    esac
    "${CC:-cc}" -std=c11 -Wall -Wextra -Werror -pedantic -pthread "${flags[@]}" "$src" -lm -o "$out/$arm/ndr_vlan_$mode"
  done
done
echo "Build only PASS. Replay and concurrency gates still separate."
