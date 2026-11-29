# HF-X NDR V11.6 — Concurrent lock-free stage pools (C11/Linux reference)

## Status: experimental; live capture not qualified

This version implements a concurrent read-only capture, timestamp-ordering, and metadata-analysis pipeline. It is an **adapter/prototype** alongside V11.5, not a replacement for the existing detector, authenticated source admission, session reconstruction, or HyperROOT persistent publication.

### Hard invariants

* C11 atomics for interstage ownership; immutable packet metadata after publication; no `pthread_mutex`, FIFO work queue, scheduler, database, memory mapping or OS network-stack replay. POSIX threads are the worker pool; the OS necessarily schedules threads.
* `capture` workers, sharded `sort` workers and sharded `analyze` workers operate simultaneously on fixed-capacity arrays. Stage transitions are CAS ownership changes; a batch is a **single fixed staging cell per track/shard**, not a FIFO queue. No per-packet heap allocation.
* Each packet receives a **local host UTC nanosecond timestamp** and `CLOCK_MONOTONIC` nanoseconds when the capture worker receives it; this is not NIC hardware timestamping. Each also retains original PCAP timestamps for offline forensic replay. Packet identity is run nonce + local UTC ns + protocol + source IP/port + destination IP/port + capture source ID + unique ingestion sequence. For non-L4 traffic, `ports_valid=false`; zero ports are not interpreted as real TCP/UDP ports. This is a composite ID, not a collision-prone short hash.
* Live mode **always orders by local monotonic receive time**. Offline mode additionally supports `--sort-clock capture` to test 10s/15s event-time reordering using source PCAP timestamps; the identity continues to use fresh local receive timestamps.
* The immediate capture-path header counters continue without waiting for either watermark, allowing future *qualified* alarm triggers. Ordered analysis uses independently progressing 10s and 15s watermark tracks; each record is returned to the free pool only after **both** track analyzers finish.
* No packet loss is silently accepted: bounded slot exhaustion increments `pool_drops` and causes nonzero exit; `kernel_drops` is read from Linux `PACKET_STATISTICS` when live capture permissions permit. Overflow means incomplete evidence; all source records may not be retained.

### Live capture

On Linux, two or more capture workers each open an `AF_PACKET` raw packet socket with `PACKET_FANOUT_HASH` on the same interface. The socket receives only, never transmits. The implementation uses bounded `recv(..., MSG_TRUNC)` and does **not** use packet mmap/TPACKET rings. It needs `CAP_NET_RAW` and the target NIC to test. No physical NIC capture could run in the current environment: opening raw sockets returned `Operation not permitted`.

`recv` supplies local user-space arrival timing, not NIC hardware or kernel capture timestamps; for high-speed production use, this distinction and loss counters need qualification. Kernel sockets may contain their own internal synchronization; the **interstage data plane** here is lock-free, not the entire Linux stack.

### Header behavior and integration boundary

This pipeline deliberately stores a maximum **256-byte packet header prefix** plus lengths and temporal metadata. Bytes beyond the prefix are ignored, never interpreted or transmitted. The original source snaplen/caplen is separately preserved, so deliberately ignored prefix bytes cannot be mistaken for PCAP truncation. Source PCAP files and their raw payloads are **not committed to GitHub**.

**Important:** V11.5 normal-mode full payload inspection and post-alarm *attack-scoped* header-only switching have **not yet been wired into this concurrent adapter**. This implementation is metadata-only in both modes. Qualified alarms, per-service 600-second attack state, L7 inspection and HyperROOT absorption remain integration gates. Immediate counters are NOT an attack classifier.

### Build and tests

```sh
make && make ubsan
python3 -m unittest discover -s tests -v
```

Offline read-only example (each PCAP gets its own capture worker):

```sh
./build/ndr_live_pools \
  --pcap /path/to/one.pcap --pcap /path/to/two.pcap \
  --slots 131072 --shards 2 \
  --sort-clock capture > local_run.json
```

Live capture after local CAP_NET_RAW/permissions setup:

```sh
./build/ndr_live_pools \
  --iface enp1s0 --capture-workers 2 --seconds 60 \
  --slots 2097152 --shards 4 > local_run.json
```

Parameters: `--slots` must be a power of two in 1024..4194304; `--shards` must be 1..4. Default watermarks: 10,000ms and 15,000ms. For **diagnostic tests only**, `--reorder-ms 0` changes them to 0ms and 5ms, respectively. `--pace-us` artificially slows offline input for concurrency testing. Do not equate accelerated offline input throughput with live capture capacity.

### Real-data qualification

The 15 previously uploaded PCAP/PCAPNG/GZ captures represent 615,437 packet records. `tests/run_real_corpus.py` checked the concurrent adapter against independently computed record counts, using accelerated diagnostic 0/5ms watermarks. All 15 matched; `pool_drops=0` in that test. With CAIDA `ddostrace.20070804_134936.pcap.gz` expanded to PCAP, a separate `--sort-clock capture` pass processed all 166,448 packets at default 10s/15s watermarks with no ordering regression or slot drop. Synthetic event-time regression tests show a 10s/15s behavioral distinction, but are not measurements of real NIC arrival jitter.

The 15-file regression requires the user's raw original captures, **not included in this repository**. Test fixture PCAPs are generated within the test suite. No attack ground-truth labels were admitted; no recall, FPR, SSM training or production attack classification has been claimed.

### Known limits / next development

1. Current sorters linearly scan the slot pool and locally sort eligible batches. Complexity and CPU/energy overhead **are not qualified** for sustained multi-Gbps rates. The next performance step is a preallocated, time-indexed bucket/slab directory with O(1)-amortized admission and bounded per-bucket sorting, still no work queue.
2. The example uses a fixed slot array, not a 600s full-frame retention arena; high-rate capacity needs provisioning as a function of packets-per-second and 15s reorder + 600s evidence requirements.
3. Live `PACKET_FANOUT` needs real Docker host-NIC/physical-NIC tests, interface permissions and kernel drop accounting, deferred to local development.
4. Exact endpoint ordering is per stable hash shard; a global forensic timeline can be produced with deterministic merge of shard outputs. No global, total-order audit exporter is implemented yet.
5. The prototype does not implement full TCP session reassembly, service-alarm transitions, per-service slot eviction, or direct HyperROOT publication. No trained schema-9 SSM is included.
6. Binary publishing is excluded: user-uploaded and third-party PCAPs are inputs retained outside this public repository.
