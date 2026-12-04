# VLAN.5w — pinned offline full-engine qualification runner

Candidate baseline: 5e1b69a46e4a50ea3934e9c84ddfbd67a3597224 (VLAN.5v); comparison arm: 4e358f971ef8975758057a450a619cd1f956327f (VLAN.5u). Both source inventories contain 36 files and differ only in ndr_live_pools.c. SOURCE_BLOBS pins candidate bytes; the runner overrides only the baseline engine blob. No production cutover or runtime source changes.

## Executed locally

- Python selftest independently reads 512 classic PCAP records, 512 mixed-interface PCAPNG records and 8192 churn records; validates IP/transport checksums and rejects truncated input. 15 mock report mutations rejected. Mock reports are checker tests, not runtime evidence.
- Native decoder probe uses the exact 5v wire, VLAN and direct decoder headers recovered from 5s. Actual PacketRecord extract from 5s matches its recorded blob. GCC and Clang optimized and ASan/UBSan each pass 9216 per-record field comparisons (36864 total), including endpoint addresses, ports, IP version/protocol, TCP flags, ordered TPID/TCI/VID and frame immutability. No capture sockets or traffic transmission.
- Missing-source preflight returns HOLD / exit 2. Actual git ls-remote failed DNS (exit 128). No full-engine binaries were compiled or run.

## Prepared full-engine gate (not executed)

From a local checkout containing both pinned source trees:

```
python3 qualify.py --selftest
python3 test_decoder.py
python3 qualify.py --repo /path/to/NDR --out /tmp/ndr5w-gcc
CC=clang python3 qualify.py --repo /path/to/NDR --out /tmp/ndr5w-clang
python3 qualify.py --repo /path/to/NDR --out /tmp/ndr5w-tsan --tsan
```

The default matrix plans 162 invocations (81 per arm): 24 normal scenarios across capture format, clock, L7 mode and shard count, one paced recycling scenario and two negative gates per native/UBSan/ASan build. Optional TSan adds 54 invocations. Each engine invocation is bounded by 120 seconds. Source bytes and capture SHA-256 are checked; outputs are preserved. Candidate failures or missing sources fail the gate. Baseline failures are recorded but are not promoted to candidate evidence. SHA-256 is external fixture-integrity checking, not the forensic decorator.

Limitations: the matrix has not been run on the full engine. No independent real-world capture corpus, historical engine replay, actual wheel epoch rollover, forensic digest parity, performance or production cutover evidence. The sequence XOR is an aggregate accounting check, not an exact-once identity proof. SYN-only TCP and simple UDP do not establish HTTP/TLS reassembly correctness. The default forensic-mode rejection is a negative safety gate, not forensic implementation. Strict malformed UDP/AH/IPv6 extensions remain open. No GitHub Actions. Next: execute the pinned matrix on a local full checkout, fix failures, then qualify actual epoch rollover, historical and independently labeled PCAPs, performance and forensic ABI.
