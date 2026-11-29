# HF-X NDR V11.12 — Local qualification report

## Evidence and scope

- Baseline: V11.11 C11 lock-free capture/sort/analyze reference, `experiments/v11_11_attack_index`.
- Change: generation-pinned attack-target pool, eight-way safe reuse and target-generation-aware source associations; fix a concurrent duplicate source-creation race.
- Test basis: the same 15 user-uploaded PCAPs; source names and publisher descriptions are **not independently verified packet-aligned labels**.
- Exclusions: physical NIC, DDoS detection recall/FPR, real 10s/15s ingestion delays, persistent HyperROOT publication, and trained schema-9 weights.

## Tested behavior

| Condition | Result |
|---|---|
| `make test`: native attack-index unit | PASS |
| `make test`: UBSan attack-index unit | PASS |
| `make test`: native generation/recycle unit | PASS |
| `make test`: UBSan generation/recycle unit | PASS |
| Python regression suite | **56/56 PASS** |
| Repeated native index and recycling unit executions | **100 PASS** |
| All 15 real PCAPs reconciled in two analysis tracks | **615,437/615,437 PASS** |
| Pool drops in diagnostic runs | **0** |
| Candidate episodes | **11**, same as V11.11 |
| Target attribution misses in corpus | **0** |
| Source attribution misses in corpus | **19,705** (memory capacity/associativity, not dropped packets) |
| Header-only packet records | **89,114** |
| Offline captured bytes skipped | **27,907,690** |
| Qualified/proven attacker entries | **0** |

Tests exercise a reader pin held across a retirement attempt; 617-second exact-boundary exclusion; 618-second successful recycling; active-target retention; safe lookup of other colliding keys; generation wrap denial; stale source `target_generation` preservation; and concurrent source/target registration.

The historical capture readout shows **no target recycling** in these 15 files. Recycling itself is qualified by deterministic C11 concurrency tests, not by a demonstrated 24/7 NIC run. Real throughput, ABA freedom under every possible interleaving, and service restoration remain open engineering gates. UBSan is not a substitute for a complete formal concurrency proof or ThreadSanitizer qualification.

## Engineering contract

- Target keys are stable only under a pin. No consumer may cache a `HfxTarget *` across an asynchronous boundary; use generation-tagged handles and reacquire a pin.
- Source evidence carries both target slot and generation and may be discarded without suppressing a detector candidate.
- **Fixed-size target pools are not globally exhaustive**. A full eight-way collision set may reject a new target even if other sets are not full; this is a bounded complexity tradeoff.
- No authoritative attacker blacklist, automatic mitigation, packet replay or neural network training has been enabled.

## Next gate

Introduce an external, independent verified-label admission flow for G01/G02/G04 and a service-impact observation contract. Only promote an evidence candidate to a proven attack when packet-aligned evidence warrants it. Local AF_PACKET and sustained CPU throughput remain deferred to the physical NIC environment.
