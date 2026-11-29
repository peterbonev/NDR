# HF-X NDR V11.10 — multi-signal candidate alarms

**Status: offline experimental, unqualified attack candidates only.** No production blocking, no trained SSM, no independent packet-aligned labels.

V11.10 extends the V11.9 C11 implementation: independent capture, timestamp-sort and analysis worker pools; local UTC/monotonic packet IDs; separate 10s/15s temporal tracks; a 64-second in-flight sparse time wheel; and a distinct 600-second host/service statistics history. The data plane uses preallocated CAS-owned slots, no FIFO interstage work queues, no mmap, and no new custom scheduler.

The alarm path is immediate in capture workers; a 10s/15s watermark is not required for fast detection. When an **opt-in** multi-signal evidence candidate opens, only the affected scope switches to 256-byte prefix monitoring. Other services continue normal reading.

## Rule families

- **G01:** non-TCP traffic with high rate, sufficient wire bytes and source-diversity proxy or extreme rate.
- **G02:** inbound TCP SYN-only dominates the observed service bucket (SYN/total >=90%, low observed ACK), plus source diversity or extreme rate. This does not prove backlog exhaustion.
- **G04:** potential response channel from common service ports, high rate/bytes and source diversity. Generic TCP/80 ACK traffic is rejected. Source port alone does not prove reflection or amplification.

Source diversity is a fixed 32-bit hashed occupancy proxy, not an attacker-IP list or exact distinct-source count. Source port hints and per-second thresholds remain experimental evidence, not verdicts. Authorized high-rate traffic may satisfy these conditions, and short attacks may fall below the thresholds.

## Build and test

```sh
make test
./build/ndr_live_pools --pcap /path/file.pcap --slots 262144 \
  --candidate-gates --candidate-pps 1000 \
  --candidate-min-bytes 65536 --candidate-peer-bits 3 \
  --rate-clock capture --history-clock capture > private_report.json
python3 tools/run_real_v11_10.py
```

The `--rate-clock capture` and `--history-clock capture` switches are **offline-only** diagnostics. Real-world live operation defaults to locally assigned monotonic receive time, plus separate realtime UTC and original PCAP timestamps for evidence. Raw JSON may contain endpoint identities; do not publish it.

Candidate mode is **disabled by default** and is incompatible with `--test-alarm-pps`. The latter remains an experimental regression input.

## Verified local qualification

- 41/41 native and UBSan regression tests passed.
- 15 original PCAPs, 615,437 packets, two analysis tracks equal, diagnostic pool drops: 0.
- 11 candidate episodes, 89,114 header-only packets and 27,907,690 offline source bytes skipped.
- Five CIC-derived and three CAIDA traces had no candidates under the configured rate/byte thresholds. This cannot be called true negatives without trusted labels.
- Independent ground truth and benign high-throughput tests remain mandatory before recall/FPR/production qualification.

Physical NIC AF_PACKET capture, driver drops, full bidirectional service-health proof, byte-exact header-only acquisition, and HyperROOT persistent publication remain unqualified or unimplemented. **Schema-9 SSM stays on HOLD.**

No GitHub Actions. Original third-party PCAP data is intentionally excluded.
