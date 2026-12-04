# V11.30-VLAN.5x follow-up — fragment classification

Baseline commit 1c8cb82d8207733ce41714a1ed95459cc4170241. All five baseline header blobs and SHA-256 digests matched that commit's manifest. Candidate blob 77f6311530416f54380815df60ae2d69aa71fb6e; regression blob 196267fe14f327bd70e8766f722b9d62a0415f2e. Candidate handles IPv4 AH-to-UDP header splitting and validates the recognized ICMP minimum prefix for IPv6 offset-zero fragments before quarantine. This is structural validation, not authentication, checksums, ICMP message semantics or reassembly.

Executed offline: 280 cases per configuration, spanning Ethernet/SLL/SLL2/raw IP, supported VLAN depths and auxiliary outer tags, inspected prefix vs snaplen, malformed and held fragments. Each of four GCC/Clang optimized and ASan+UBSan configurations reproduced 140 classification mismatches in baseline and zero in candidate. All checks assert immutable frame bytes, cleared normal endpoint fields and retained sequence. Repeated checks across builds, not unique packet count. No network traffic, GitHub Actions, production cutover or full-engine execution. Original full 5x suite has not been rerun on this follow-up. Direct clone fails DNS.

Local reproduction from repository root (copy regression to temporary directory to prevent quoted-include shadowing):

```bash
set -euo pipefail
b="$PWD/experiments/v11_30_vlan5x_strict"
c="$PWD/experiments/v11_30_vlan5x_followup"
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
cp "$c/regression.c" "$t/"
for cc in gcc clang; do
  for mode in native sanitized; do
    flags=(-O2)
    if [[ $mode == sanitized ]]; then
      flags=(-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-pie -no-pie)
    fi
    "$cc" -std=c11 -Wall -Wextra -Werror "${flags[@]}" -I"$b" "$t/regression.c" -o "$t/test"
    rc=0; "$t/test" || rc=$?
    [[ $rc == 1 ]]
    "$cc" -std=c11 -Wall -Wextra -Werror "${flags[@]}" -I"$c" -I"$b" "$t/regression.c" -o "$t/test"
    "$t/test"
  done
done
```

Next: 5y route/extent persistence and admission gating across actual engine workers. Full-engine qualification remains HOLD.
