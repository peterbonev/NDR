# HF-X NDR V11.7 — Concurrent stage pools + scoped high-speed alarm lifecycle

**Status: offline qualification prototype, NOT a qualified live NDR detector.**

V11.7 integrates the V11.5 post-alarm evidence lifecycle with the concurrent V11.6 capture, sorting, and analysis worker pools. There is **no packet FIFO work queue**, custom scheduler, mutex-based packet handoff, mmap, replay, or network transmission. Linux/OS threads are scheduled by the OS as usual. The data plane uses C11 atomics, CAS slot ownership, and a preallocated per-shard atomic occupancy bitmap.

## Core lifecycle

- Capture workers timestamp each frame at receipt using local `CLOCK_REALTIME` and `CLOCK_MONOTONIC`, before optional reading of the remainder of an offline PCAP record.
- Packet identity: per-run nonce + local UTC ns + capture source + IP/protocol + src port/dst port (when available) + unique ingress sequence. The historical PCAP timestamp is retained separately.
- A **test-only**, per-target one-second rate trigger is **disabled by default** (`--test-alarm-pps 0`). It is **not a qualified attack detector**. G01 counts packets; G02 counts pure SYNs; G04 groups response-source-port heuristics by protected destination.
- A triggered target service switches to header-only monitoring. Other services continue through the normal path. An idle gap causes recovery; a still-open episode at EOF stays `OPEN_AT_EOF`. Each emitted episode has observed start/last times, header packet/wire-byte counts and skipped bytes, without public raw IP addresses.
- Offline mode consumes entire PCAP records before alarms and skips captured bytes beyond a 256-byte prefix during active alarms. **This is full-frame acquisition, not complete L7 inspection.** The metadata worker uses only headers even before the alarm. Do not equate this with a fully integrated full-payload NDR.
- Live AF_PACKET mode still receives a 256-byte prefix in both modes. Actual physical-NIC sniffing and payload-aware normal inspection were NOT qualified. Kernel driver copy cost, NIC drops and service-health-gated closure remain unresolved.
- Two independent 10s/15s watermark tracks sort by host monotonic receive time for live traffic. Optional `--sort-clock capture` and `--rate-clock capture` are offline-only diagnostics. The immediate alarm path does **not** await watermark finalization.
- Per-shard occupancy bitmaps avoid scanning *every* slot on each sorter pass (still O(slots/64) bitmap scan, not O(1) time-bucket indexing); each locally sorted batch is capped at 1,024 slots and ownership is claimed **before** `qsort_r`, preventing a slot-reuse race and overclaim beyond the batch capacity.
- Memory is fixed at startup (slots and 32,768 monitor scopes), with no per-packet heap allocation. No scope recycling yet: saturation increments an observable counter and is not an alarm-verdict success. Episode record limit 4,096; emitted sample limit 64.

## Build and tests

```sh
make
make ubsan
python3 -m unittest discover -s tests -v
# Requires the original 15 PCAPs under /mnt/data (not republished in GitHub):
python3 tests/run_real_v11_7.py
```

Offline vector experiment (test-only threshold, not an attack classifier):

```sh
./build/ndr_live_pools --pcap /path/to/amp.UDP.DNSANY.pcap \
  --slots 131072 --shards 2 --sort-clock capture --rate-clock capture \
  --test-alarm-pps 1000 --recover-s 5 > local_diagnostic.json
```

Linux host-NIC smoke attempt (requires CAP_NET_RAW and local hardware):

```sh
./build/ndr_live_pools --iface enp1s0 --capture-workers 2 --seconds 60 \
  --slots 2097152 --shards 4 > local_run.json
```

**Do not claim production security coverage from these test thresholds.** No attack-aligned independent ground truth, real NIC packet-loss qualification, end-to-end performance benchmark, or schema-9 SSM training exists here. See `REPORT_V11_7.md`.
