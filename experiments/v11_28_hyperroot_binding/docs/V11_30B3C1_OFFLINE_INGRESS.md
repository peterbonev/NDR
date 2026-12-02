# V11.30B.3c.1 — standalone offline ingress adapter qualification

Date: 2026-12-02. Parent c38b69d8efddf40cf91b097203ed097c822cc7aa.
Status: OFFLINE_CAPTURE_ADAPTER_PASS / EXACT_NATIVE_PCAPNG_DEPENDENCY_PASS / FULL_ENGINE_INGRESS_HOLD / DURABLE_SOURCE_FAILURE_MANIFEST_HOLD / FORENSIC_ON_HOLD.

## Contract and implementation
Forensic is the prospective default via the selected decorator ABI. FAST explicitly selects the same base callback directly, with no forensic worker, hashing or storage dependency. The legacy executable is not changed by this checkpoint. The new standalone adapter is independent of the existing engine's selective FAST capture path: it reads all available frame bytes in both modes. This isolates capture fidelity qualification from engine performance changes; do not claim selective acquisition performance or complete-engine mode migration.

One synchronous caller per replay context. Open source read-only with O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC, require regular file, compare source descriptor stat fingerprint before/after. Never modify source bytes or timestamps. No guarantee against a non-cooperating transient writer or parent-directory/path substitution; original source is assumed stable. No content hash in this reader. Canonical capture source identity and durable signed binding are pending. Full-frame classic PCAP reader validates four magic variants, version 2.4, bounded snap length (16 MiB), recognized DLT, record lengths and timestamp fraction. It dispatches every structurally supported frame before decoding, including non-IP, zero captured length with positive wire length, and available prefix of torn payload (then parser HOLD). Invalid metadata and incomplete record headers are rejected rather than fabricated. Native PCAPNG reader is the exact existing V11.20 source; no new PCAPNG parser. It dispatches validated timestamped EPBs, exact captured bytes, link type/interface/section and converted capture timestamp. Unsupported/invalid blocks can terminate replay without dispatching their bytes; opaque block count conservatively denies completeness. No support claim for SPB, arbitrary DLT, all options or all timestamp formats. The original source file must be retained for exact container metadata, options, raw timestamp ticks/resolution, padding and malformed bytes. Converted nanoseconds can lose fractional nanoseconds; ABI/journal does not yet retain raw ticks or source offsets. Offline format validation is not equivalent to proof of original network capture completeness. Frame offset is available synchronously through report.frame_offset for future L7 reference integration. Caller supplies nonoverlapping sequence ranges; global concurrent multi-source sequence allocation is not yet implemented. Source-local and receive timestamps remain separate. Base callback false is counted, not allowed to suppress evidence acquisition.

Combined source gate hfx_off_complete requires positive frame count, worker complete, valid stable source, exact confirmed count and zero truncation, partial-read, missing-clock and opaque-block counts. This gate must be used instead of trusting the worker END alone. Corrupt PCAPNG tail can leave an internally clean closed journal with a valid prefix, which is not a complete replay. No seal or legal admissibility claim. This gate is RAM-only pending durable manifest. Existing pool holds at most 65536 bytes/frame; larger supported source frames may be dispatched to base but must be counted as forensic admission failures, not silently truncated. Huge frames, changing sources, multi-source allocation, raw capture metadata retention and source failure persistence remain pending qualification.

## Executed locally
Eight dependency headers recovered exactly (Git blob hashes):
- ndr_pcapng_stream.h 371166f7e5686a5d5b1f29a962ddb755e4d18562
- ndr_ingress_abi.h 72a0c26a8b3409dfe837c42b48b29d0569b911eb
- ndr_forensic_decorator.h eaa39cc3637a420ad3b6e65cfc9d0743eb6a9e07
- ndr_forensic_pool.h 0fd580eda6b8fa7dfe53ab87aa357316f1ed8a76
- ndr_forensic_sink.h 7df8748a450de771876482941b16e863bfea1d17
- ndr_forensic_batch.h 106b6fe1bbd67b68fc7bf4a24a57568b0d1bc8af
- ndr_forensic_worker.h 75e4a1e0c1fde3ffec99bd9a0ab9dd8e3672b932
- ndr_forensic_worker_binding.h 2674fcc765416b8ffca0c1780ed3e3fa3cc5da1c

Actual native optimized, UBSan, ASan+UBSan and ThreadSanitizer builds/runs all passed, no reported races. The first compilation detected misleading indentation in test fixture code; corrected before execution. Per build nine dual-mode fixture cases with 26 dispatched frames per mode: four classic variants, mixed-endian PCAPNG, classic wire truncation and zero caplen, torn classic payload, PCAPNG wire truncation, corrupt PCAPNG trailer after two validated EPBs. All 26 forensic records recovered once per sequence with exact available bytes and tested source metadata, 26 corresponding direct FAST callbacks, original source bytes unchanged in every replay. Invalid magic and symlink input rejected. Corrupt PCAPNG worker may be internally clean; combined source gate denies completeness. Across four builds 104 forensic frame records and 104 matching FAST dispatches, including intentionally degraded records; these are synthetic fixture repetitions, not independent real-world capture observations. Real file persistence through exact previously tested worker/pool/sink, mock synchronous NDR base callback. Separate FAST-only native actual classic capture replay compiled without OpenSSL and ldd showed libc, loader and vdso only. No throughput or detection accuracy assertion. Exact source, tests and logs pinned by locally verified Git blob hashes.

Reproduce from experiment directory:
```sh
cc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -pthread tests/offline_ingress_unit.c -lcrypto -o /tmp/off-native
/tmp/off-native
cc -std=c11 -O1 -Wall -Wextra -Werror -pedantic -pthread -fsanitize=undefined -fno-sanitize-recover=all tests/offline_ingress_unit.c -lcrypto -o /tmp/off-ubsan
/tmp/off-ubsan
cc -std=c11 -O1 -g -Wall -Wextra -Werror -pedantic -pthread -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie tests/offline_ingress_unit.c -lcrypto -o /tmp/off-asan
/tmp/off-asan
cc -std=c11 -O1 -g -Wall -Wextra -Werror -pedantic -pthread -fsanitize=thread -no-pie tests/offline_ingress_unit.c -lcrypto -o /tmp/off-tsan
/tmp/off-tsan
cc -std=c11 -O2 -Wall -Wextra -Werror -pedantic tests/offline_fast_only.c -o /tmp/off-fast
/tmp/off-fast
ldd /tmp/off-fast
```

## Next mandatory gates
B.3c.2: recover/build pinned complete engine locally. Wire decorator before decode and monitor acquisition selection in actual classic PCAP and PCAPNG ingress, keep FAST original selective acquisition behavior. Source review confirms actual engine retains frame offsets and uses pread-based L7 and optional in-memory frame pools; must preserve descriptor lifetimes, section/interface metadata and asynchronous ownership. Need exact operational alarm/session/reassembly equivalence, actual capture sequence mapping, source and durable loss/overflow manifest, independent seal and run-level conservation. Historical executable default remains unchanged; do not advertise forensic ON readiness. Direct codeload.github.com DNS failed in local environment; complete engine not available for compilation this turn. Physical NIC remains deferred. No GitHub Actions, scheduler, DB, mmap, FIFO or live packet transmission. C atomic runtime mode switching; D separate operational/forensic HyperROOT roots; E full offline validation.
