# HF-X NDR V11.17 — Sorted TCP sessions and HTTP/1.x L7 over integrated V11.16 control

**V11.16 is a working offline integration prototype, NOT the final production-ready architecture.** Physical NIC live tests remain explicitly deferred at the owner's request. Complete architecture HOLD items are listed in [`docs/ARCHITECTURE_COMPLETENESS_V11_16.md`](docs/ARCHITECTURE_COMPLETENESS_V11_16.md).

## Data plane / cold plane

```
AF_PACKET (not live-qualified) OR private PCAP inputs
      |   C11 CAS capture workers: local UTC+monotonic, src:port/dst:port, unique seq
      |   Immediate target-first attack candidates / scoped header-only stats
      v
preallocated 64s time-wheel/slab directory -> independent 10s and 15s sorter pools
      |                                               |
      +-------> service history 600s <---- concurrent analysis workers

Qualified synthetic evidence bundle + separately signed runtime claim
      | independent V11.13 proof verification and V11.14 permit issuance
      v
Private AF_UNIX SOCK_SEQPACKET peer authentication
      | 64-slot fixed CAS mailbox (no FIFO work queue)
      v
Cold/event-driven Ed25519 verification + exact target/epoch/run validation
      v
Private append-only HFXJ15 journal: prepared+final and fdatasync
      v
Signed HFXNR16 root-identified export + independent read-only inspector
```

The local cold control worker is event-driven using socket readiness and a wake pipe; there is no timed polling loop. The hot packet processing executable does **not** link `libcrypto`. In the optional `build/ndr_live_pools_control`, only the cold worker invokes cryptography and filesystem operations.

**Post-alarm offline** header acquisition reads only the required L2/L3/L4 headers, including bounded VLAN tags, TCP/IP options and supported IPv6 extension headers. Unsupported/malformed headers conservatively use the previous bounded inspection prefix and fall back to normal processing when attribution fails. The actual live NIC implementation is still limited to fixed-size prefix acquisition; it is not qualified as full-snapping normal-mode application inspection.

## Build and tests

Requirements: Linux, C11/POSIX threads, OpenSSL development headers, Python 3 and Python `cryptography`.

```sh
make all ubsan integration_build
make test test_ipc test_root test_claim
python3 -m unittest discover -s tests -q
python3 tools/full_integration_check.py --root /mnt/data --require-corpus
```

`tests/test_control_integration_v1116.py` uses short-lived synthetic Ed25519 identities and a controlled PCAP generated inside a private temporary directory. It exercises an actual simultaneously running C11 capture/sort/analyze runtime, runtime active-target discovery, runtime-signed claim, separately verified two-review/impact synthetic proof, bridge permit, authenticated Unix control transport, durable journal and root exporter. **Synthetic proof passing is not malicious-traffic accuracy.**

The real data regression uses the 15 uploaded, private PCAPs and the canonical V11.2 `capture_summary.csv`. No executable malware or packet injection is required; the analyzer never replays to the kernel network stack.

## Operational safety

- Runtime proof is never inferred solely from rate, port or source IP. The 11 candidate episodes remain **HOLD** pending independent packet-aligned labels and service-impact attestations.
- Authenticated AF_UNIX transport and source-signature checks do not replace process hardening and production key governance. The current signer is a cold thread in the same process, not a fully isolated external control service.
- HFXNR16 records preserve complete signed permits under stable `(RootID, NodeID)`; **upstream `hyperroot` has not absorbed these records into its own durable forest.** The export file alone does not satisfy that integration gate.
- Never enable automatic mitigation or schema-9 SSM training based on this unqualified corpus.
- No scheduler, database, `mmap`, GitHub Actions, packet queues, raw third-party PCAPs or signing keys added.

## Source map

| Component | Purpose |
|---|---|
| `src/ndr_live_pools.c` | Hot data plane: parallel packet capture, sorting and analysis |
| `src/ndr_scope_monitor.h`, `ndr_service_history.h` | Candidate detection, episode statistics and bounded 600s windows |
| `src/ndr_attack_index.h` | Target-first plus volatile source-evidence indexes |
| `src/ndr_runtime_claim.h`, `ndr_control_ipc.h` | Signed live incident claims and local peer-authenticated transport |
| `src/ndr_control_mailbox.h`, `ndr_control_runtime.h` | Cold CAS permit mailbox, proof admission and event-driven shutdown |
| `src/ndr_root_export.h` | Journal-bound signed append-only root records |
| `tools/ndr_control_cli.py`, `issue_proof_permit.py` | External operator workflow and independent proof issuance |
| `tools/inspect_root_export.py`, `inspect_evidence_arena.py` | Read-only fail-closed persistence inspection |
| `tests/test_control_integration_v1116.py` | Synthetic E2E proof transport and root publication |
| `tools/full_integration_check.py` | Reproducible unit+UBSan+15-capture offline gate |

See `REPORT_V11_16.md` and the completeness audit for exact limitations and evidence.

## V11.17 — sorted, bidirectional session split and HTTP/1.x L7

**New opt-in offline command:**

```sh
./build/ndr_live_pools --pcap /path/to/capture.pcap --l7 \
  --sort-clock capture --reorder-ms 3600000 --slots 262144 --shards 4 > l7.json
python3 tools/run_real_l7.py --root /path/to/pcaps \
  --bin build/ndr_live_pools --output reports/v11_17_corpus.json
```

`--l7` enables private file-backed frame references in the CAS capture slots and incremental TCP/HTTP parsing exclusively on sorted analysis track 0. Track 1 maintains independent accounting. TCP both directions and IP fragments are sharded by canonical IP endpoint pair; the exact IP:port session key stays separate, so many ports do not become one session. UDP/ICMP canonical flows use a bounded generic pool; SYN-only floods do not consume expensive HTTP session allocations. TCP sequence gaps are stored as byte-range references; no executable network traffic is replayed.

The HTTP/1.x state machine handles request/response framing, incremental headers, Content-Length, chunked bodies, interims, HEAD, CONNECT and 101 upgrades; contradictory or oversized framing goes to HOLD. IPv4/IPv6 TCP IP fragments are assembled using bounded immutable references and fail closed on overlaps. Outputs are bounded structured L7 events with metadata only, not captured packet bodies.

This completes a **tested offline session/TCP/HTTP1 integration slice**, not all protocol and live-device integration. `--l7 --iface` is intentionally rejected until the lock-free live frame-slab reference lifecycle is implemented. TLS, HTTP/2, HTTP/3 and upstream HyperROOT absorption remain separate gates. See [REPORT_V11_17.md](REPORT_V11_17.md) for measured results and failure limits.
