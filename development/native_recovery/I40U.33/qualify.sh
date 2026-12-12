#!/usr/bin/env bash
# Qualification runner; deliberately does not install dependencies or push.
set -euo pipefail
if [[ $# != 1 ]]; then echo "usage: $0 /path/to/hyperroot" >&2; exit 2; fi
H="$(cd "$1" && pwd)"
cd "$(git rev-parse --show-toplevel)"
B=development/native_recovery
pin=ff9d90330ed0b9941e5a4bdba36b890b8413b465
[[ "$(git -C "$H" rev-parse HEAD)" == "$pin" ]] || { echo "wrong HyperROOT revision; expected $pin" >&2; exit 2; }
[[ -z "$(git -C "$H" status --porcelain --untracked-files=no)" ]] || { echo "HyperROOT tracked files modified" >&2; exit 2; }
[[ -z "$(git status --porcelain --untracked-files=no)" ]] || { echo "NDR tracked files modified" >&2; exit 2; }
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
incs=(-Isrc/engine -Iinclude/index "-I$H/include")
for stage in 20 22 23 24 25 26 27 29 30 32; do incs+=("-I$B/I40U.$stage"); done
native=("$H/src/foundation/hr_ndr_native.c" "$H/src/foundation/hr_node_store.c" "$H/src/foundation/hr_node_backing.c" "$H/src/foundation/hr_unattached_node.c" "$H/src/foundation/hr_arena.c" "$H/src/identity/hr_identity.c" "$H/src/descriptors/hr_descriptor.c" "$H/src/realization/hr_realization.c")
ledger="$H/src/foundation/hr_ndr_ledger.c"
for cfg in gcc clang sanitize; do
    case "$cfg" in
      gcc) compiler=gcc; opt=(-O2);;
      clang) compiler=clang; opt=(-O2);;
      sanitize) compiler=clang; opt=(-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer);;
    esac
    flags=(-std=c11 -Wall -Wextra -Werror -pedantic "${opt[@]}")
    echo "=== $cfg U.33 owner guard ==="
    "$compiler" "${flags[@]}" "-I$H/include" "-I$H/src/foundation" "$H/src/foundation/hr_node_backing.c" "$H/tests/c/test_hr_backing_owner.c" -o "$out/owner-$cfg"
    "$out/owner-$cfg"
    for stage in 30 31 32 33; do
        extra=(); sources=("${native[@]}")
        case "$stage" in
          30) test="$B/I40U.30/test_provenance.c";;
          31) test="$H/tests/c/test_hr_ndr_ledger.c"; sources+=("$ledger"); extra+=(-Wl,--wrap=fdatasync);;
          32) test="$B/I40U.32/test_ledger_bridge.c"; sources+=("$ledger");;
          33) test="$B/I40U.33/test_ledger_faults.c"; sources+=("$ledger"); extra+=(-Wl,--wrap=fdatasync);;
        esac
        if [[ "$stage" != 31 ]]; then sources+=(src/engine/ndr_persistent_slab.c); extra+=(-lcrypto); fi
        echo "=== $cfg U.$stage ==="
        "$compiler" "${flags[@]}" "${incs[@]}" "$test" "${sources[@]}" "${extra[@]}" -o "$out/u$stage-$cfg"
        "$out/u$stage-$cfg"
    done
done
echo "U30-U33 compiler matrix PASS"
