# HF-X NDR V11.19 — lock-free saturation recovery and capture-format qualification

**Status: offline development and exercised integration PASS; whole NDR architecture NOT yet complete.**

V11.19 builds on V11.18 with three correctness changes: (1) a single atomic per-slot rendezvous for both sorted analysis tracks, eliminating an intermittent unrecycled frame; (2) a generation+reference-count atomic lease and a 64-word fixed free-bitmap with immediate full-pool rejection; and (3) a strict, read-only offline PCAPNG-to-nanosecond-PCAP converter.

## Build and tests

```sh
make -j4 all ubsan integration_build pcapng_converter test_pressure test_retirement
make -j4 test
python3 tools/qualify_v11_19.py --root /path/to/15-uploaded-captures --repeat-runs 100

# Strict offline capture-format preprocessing (no direct live PCAPNG stream):
./build/ndr_pcapng_convert /data/input.pcapng /data/new-output.pcap
./build/ndr_live_pools --pcap /data/new-output.pcap --l7 --sort-clock capture --reorder-ms 3600000
```

`tests/slot_completion_unit.c` tests the real native completion function under 5,000 paired-worker races. The parser has **no network-stack replay**. The frame pool returns a collision-safe generation token and bounded memory. After an alarm, payload references are withheld only for the affected service; when pool admission fails, packet-header statistics continue and L7 becomes incomplete.

The 15-capture classic PCAP integration remains 615,437 packets; 819 TCP sessions, 286 HTTP requests, 271 responses and 269 pairs. The 100-run high-cardinality stress (2,772,500 records) observed no metadata slot leaks or packet-pool drops and always reported 19,820 missing L7 payloads per run under the deliberately saturated configuration. This is not a legitimate-traffic FPR study.

The PCAPNG converter supports timestamped EPBs, multiple interfaces only with a common supported DLT and explicit timestamp-resolution normalization. The validated 36,097-packet test uses **synthetic PCAPNG containers around previously supplied real classic-PCAP payloads**, not an independent PCAPNG corpus.

Read `REPORT_V11_19.md` and `docs/V11_19_PRESSURE_AND_CAPTURE_FORMAT_CONTRACT.md` for exact guarantees, experiments and HOLD gates. No GitHub Actions.
