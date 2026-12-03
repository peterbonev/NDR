# VLAN.5 — attack-index and monitoring-scope component qualification

Baseline 3e1e599eefce00a9e49086fde039496cc8065cf2. Status: COMPONENT PASS / FULL ENGINE HOLD.
No production runtime change; no live capture, packet transmission or GitHub Actions.

Actual strict C11 component test against reconstructed repository functions:
native -O2, UBSan and ASan/UBSan all PASS. The local VLAN header Git blob
matches 91aba73c08d6a36a3b91136eb0ff1588bb585bb3. The two transformed
headers were recovered through the GitHub connector, stripped of block
comments and blank lines, trimmed per line; the attack-index report-only
function was omitted, with a final #endif. No behavior changes or stubs.
Independently recalculated Git blob hashes of the normalized connector
source and verified the local C files:

* attack index: 9facfed7e40f9d644baa7eb4524a6a027551ce06
* scope monitor: 29803bfbaecd5fb071a6379a5dc15df6fe0e5469
* unit test: d5853f6a74d4930763dd8788c7ca211a69e4ad4b

The unit harness supplies minimal PacketRecord fields; it does not compile
or exercise the capture/analysis engine, nor does it test report formatting.
Its 48 lifecycle cases per build are 2 IP versions x 3 existing monitor
vectors x 4 different-domain comparisons x 2 gate modes. Each executes
14 synthetic PacketRecord observations, checking independent alarm opening,
header-only decisions, recovery of A while B remains active, reopening A
with its next incident epoch, per-domain source and packet accounting,
byte-fetch/skip accounting, PCP/DEI continuity, and no promotion to proof.
Domain comparisons: reversed ordered tag stack, different inner VID,
priority-tagged inner VID 0 versus nonzero, and separate capture namespace.
Actual target set saturation, recycling after TTL and generation-scoped
source history checks plus same-initial-slot monitor collision run once
per build. 144 lifecycle cases, 2016 metadata observations total across
three builds; three collision/recycle suites. These are deterministic
single-threaded component checks; no general concurrency or detection
accuracy qualification. No new claims of actual malicious source identity.

Reproduce with complete materialized headers on local Linux:
```sh
cd experiments/v11_28_hyperroot_binding
sh tools/test_vlan_scope.sh . /tmp/ndr-vlan5-scope
```
Driver prepared but not executed end-to-end due to unavailable full tree.
The normalized local component builds are the executed evidence above.

VLAN.3d full engine and VLAN.4/4b 144 replay runs remain HOLD.
VLAN.5 full engine capture/read-path wiring and multithreaded recovery,
VLAN.6 forensic persistence and VLAN.7 offline end-to-end qualification
remain unqualified. Source observations are not a proven attackers list.
