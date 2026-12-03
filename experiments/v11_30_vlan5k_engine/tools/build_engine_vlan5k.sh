#!/bin/sh
# Offline candidate runner. Execute from the materialized repository tree.
# No live capture, network traffic, dependency fetch or GitHub Actions.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
[ "$#" -eq 1 ] || { echo "usage: sh $0 NEW_BUILD_DIR" >&2; exit 2; }
mkdir "$1"
out=$(cd "$1" && pwd)
cd "$root"
python3 - "$root" <<'PY'
import hashlib,pathlib,sys
root=pathlib.Path(sys.argv[1])
for line in (root/'ENGINE_VLAN5K.blobs').read_text().splitlines():
    sha,name=line.split();p=root/name;d=p.read_bytes()
    got=hashlib.sha1(f'blob {len(d)}\0'.encode()+d).hexdigest()
    if got!=sha: raise SystemExit('HOLD blob mismatch: '+name)
print('PASS exact materialized candidate source inventory')
PY
sh tools/test_vlan5i.sh
sh tools/test_vlan5i_monitor.sh
sh tools/test_vlan5j.sh
sh tools/test_vlan5k.sh
for mode in native ubsan asan; do
    case "$mode" in
        native) flags='-O2';;
        ubsan) flags='-O1 -fsanitize=undefined -fno-sanitize-recover=all';;
        asan) flags='-O1 -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie';;
    esac
    "${CC:-cc}" -std=c11 -Wall -Wextra -Werror -pedantic -pthread $flags src/ndr_live_pools.c -lm -o "$out/ndr_vlan_$mode"
done
for suite in test_engine_vlan test_engine_vlan3 test_engine_vlan3b test_engine_vlan4 test_engine_vlan4b test_engine_vlan5k; do
    PYTHONDONTWRITEBYTECODE=1 python3 "tools/$suite.py" --build "$out"
done
printf 'PASS local VLAN.5k candidate historical replay gate in %s\n' "$out"
