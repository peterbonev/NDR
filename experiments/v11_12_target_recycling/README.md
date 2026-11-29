# HF-X NDR V11.12 — Generation-safe attack target reuse

**Status: offline C11 qualification only; live AF_PACKET capture and any production alarm verdict remain unqualified.**

V11.12 is the next stage after V11.11. It preserves the same capture/sort/analyze worker pools, immediate attack-candidate path, attack-scoped post-alarm prefix reading, and bounded 600-second service-history counters. It changes only the supplementary **attack target/source evidence index** and its tests.

## Design

- Primary target identity: protected destination IPv4/IPv6 + protocol + destination service port; reflection-response hints use source service port, while non-port-bearing traffic groups by IP protocol. Network source identity is never a mandatory positive detector gate.
- Target index: **16,384 preallocated entries**, **eight-way set association**. Lookups examine at most eight entries. Occupancy states and reader pins live in the same `atomic_uint control` word. No malloc, mutex, FIFO queue or application scheduler is used after initialization.
- `hfx_ai_target_find_at()` returns a **pinned handle**. Every caller, including test callers, must release it with `hfx_ai_target_unpin()` before holding it across asynchronous work. Callers must never persist raw slot pointers.
- Recycling is **lazy on a full set**, and only if a target is inactive, unpinned and its last observation is older than **617 seconds** relative to the selected clock. New uses get `generation + 1`; wrap is blocked. This is separate from the 600-second rolling history and 64-second in-flight sort directory.
- Source cache: **16,384 preallocated eight-way entries**; `src:port` is temporary supporting evidence with a 60-second expiration. Its key is `(target_slot,target_generation,src_ip,src_port,protocol)`; a recycled target can never inherit old source evidence merely by occupying the same slot.
- Concurrent registrations recheck keys before claiming vacant/recyclable slots. Busy or saturated sets return an explicitly counted miss/contended status rather than silently duplicate source or target identities.
- No entry is `PROVEN_ATTACK`: current G01/G02/G04 candidate gates remain disabled by default and **are not qualified to block**. No HyperROOT persistent publication has been added.

## Build and regression

```sh
make test
```

This runs native and UBSan target-recycling tests, source-index tests, and 56 Python regression tests; an additional 100 repeated native unit invocations were completed locally. No GitHub Actions required.

## Offline real PCAPs

```sh
python3 tools/run_real_v11_12.py --root /path/to/15/captures \
  --baseline /path/to/capture_summary.csv \
  --output reports/real_corpus_15_v11_12.json
```

The corpus test uses `--rate-clock capture` and `--history-clock capture` for reproducibility. Physical NIC mode uses local receive-clock timestamps; this offline test does **not** qualify live timing or loss accounting. PCAPs and malware payloads are **never replayed** to the OS network stack.

## Unresolved constraints

1. A permanently active attack target cannot be recycled. Under an adversarial set collision, additional target attribution is explicitly dropped even though global packet accounting continues.
2. Reuse discards the old target's in-memory *index* counters. The independent ring preserves its rolling statistics; **HyperROOT persistent evidence publication is not yet implemented**.
3. Source attribution remains best-effort, particularly for spoofed sources and reflection. A source from a reflector is not necessarily an attacker.
4. AF_PACKET socket creation and physical-NIC packet-loss accounting must be tested on a local Linux host with suitable capabilities; this sandbox cannot do so.
5. The current G01/G02/G04 rules remain candidate gates, not proven attacks. No independent benign/malicious packet-aligned labels or false-positive rates were available.
6. Generation safety requires adhering to the pinned-handle contract, including in all future integrations and downstream workers.
