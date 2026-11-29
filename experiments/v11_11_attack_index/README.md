# HF-X NDR V11.11 — target-first attack index

Status: C11 offline-tested reference. Experimental alarm candidates are NOT independently verified attacks.

## Architecture

- **AttackTargetPool**: protected destination IP + protocol + service port. Reflection-response traffic uses protected destination IP + protocol + responder SOURCE service port. Source IPs never define target identity.
- **AttackSourcePool**: optional observed src:port:protocol cache attached to the target, populated only after a candidate episode opens. Fixed 16,384 cells, eight-way associative sets, lazy 60-second inactivity recycling, explicit admission misses. Never interpreted as proven attacker addresses.
- **AttackPatternRoot**: G01 header-volume/diversity, G02 SYN dominance, G04 response-channel descriptors; all unqualified. Existing V11.10 candidate gate remains authoritative.
- **Incident processing**: the prior immediate alarm-to-header-only lifecycle remains authoritative. Sorting and analysis continue in their separate pools, with 10s/15s tracks; 600-second statistical history remains independent.
- **Concurrency**: C11 atomics and CAS, no mutex, FIFO worker queue, heap allocation in the packet path, mmap, or custom scheduler. CAS BUSY sentinels fail with explicit attribution gaps rather than waiting. A formal lock-free progress proof is still required.

## Reproduction

```sh
make test
./build/ndr_live_pools --pcap /path/to/traffic.pcap --slots 262144 --shards 2 --reorder-ms 0 --candidate-gates --candidate-pps 1000 --candidate-min-bytes 65536 --candidate-peer-bits 3 --rate-clock capture --history-clock capture > evidence.json
python3 tools/run_real_v11_11.py --root /mnt/data --baseline /mnt/data/hfx_ndr_v11_2_real/capture_summary.csv
```

The `capture` clock settings above are for offline historical PCAP qualification only. Live monitoring uses the local receive clock. No GitHub Actions.

## Limitations

There is no independently packet-aligned benign/malicious ground truth; do not report FPR or recall. The permanent target table does not yet support generation-safe recycling. Under a spoofed-source flood, the short-lived source cache can saturate without affecting packet-level or per-host counts. No attacker blacklist or blocking action is enabled. Live AF_PACKET physical-NIC packet loss and throughput remain unqualified. HyperROOT persistence and schema-9 SSM training remain pending.
