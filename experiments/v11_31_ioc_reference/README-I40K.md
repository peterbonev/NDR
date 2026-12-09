# V11.31I40K — native reconstruction provenance and persistent evidence resolution

Checkpoint: `I40K_NATIVE_SLAB_RESOLVER_PASS_REASSEMBLY_OWNER_HOLD`.

## Reproduction
Linux, C11, POSIX file APIs, OpenSSL libcrypto, GCC-compatible cc and clang (ASan/UBSan), pthreads. Run `sh tests/run_provenance.sh`, `sh tests/run_l7.sh`, `sh tests/run_adapter.sh`. `sha256sum -c SHA256SUMS` verifies the archive contents. No GitHub Actions. No repo push. Baseline I40J archive verified before copying; previous evidence is clearly labelled inherited.

## Native source provenance
Three files under `native/` were recovered from `peterbonev/NDR` commit `95ec53d51bc09183977473b9aa2f353a199aab3c`, directory `experiments/v11_30_vlan5zs_engine/src/`. Each local Git blob hash equals the GitHub connector result:

- ndr_arena_ref.h: 3f78ea1874602cf863d1812988435426226c8450
- ndr_persistent_slab.h: 1c258451a392a7f2650d109fb9e05bd964bf124c
- ndr_persistent_slab.c: d0a5e43469543e7fe52b742541f3967bc1e696bb

Direct clone still fails DNS. Native slab module is compiled and exercised, not the complete native NDR engine or HyperROOT backend.

## New functionality
- `ndr_ioc_provenance`: independently compare every selected span with a trusted reconstruction-owner ledger, resolve immutable frame bytes, bound to transport payload, ensure complete ordered coverage, derive exact HTTP URL or streaming SHA-256/SHA-1/MD5 key, and compare with historical candidate key. SHA-1 and MD5 are legacy correlation only.
- `ndr_ioc_native_resolver`: invokes actual `hfx_ps_read` on a recovered forensic-mode slab and verifies source offset, section, interface, issued slab identity and catalog identity/session/direction/payload bounds. FAST slabs rejected. The native disk ABI lacks packet sequence, capture ID, session and payload bounds; a trusted catalog must supply them. Do not equate native slab record ordinal with packet sequence.
- `nk_append_verified`: verification before append of I40J metadata; synchronous cold path, no new hot-path I/O or locks. Caller must ensure source frames, ledger and catalog remain immutable through both verification and append; no concurrent edits, no untrusted raw offsets. On append failure retire writer per I40J contract. No automatic authorization.
- `nk_scan`: read-only recovery of I40J records; validates framing, reserved fields, span coverage, SHA-256 and exact committed prefix; explicit torn/corrupt/I/O/visitor stop. No truncate or repair. Scanner treats an empty file or complete prefix as structurally valid, not proof of completeness or authenticity. Requires quiescent file. Recovered locators are historical metadata only; re-verify against trusted ledger, packet bytes and IOC history. SHA-256 is integrity only, not a signature.

## Tested boundaries and limitations
HTTP strict complete cleartext origin-form HTTP/1.1 header only, max 16 KiB, no Content-Length (even zero), Transfer-Encoding, folded/duplicate Host or bodies. Canonicalization follows I40J exact URL policy. Object digests stream selected bytes, no full object buffer. The cold HTTP parser copies a bounded header into stack scratch; this is not zero-copy. No independent DNS/TLS reconstruction, chunked HTTP or object boundary discovery. Maximum 4,096 spans inherited. The verifier derives key bytes, not whether the candidate offsets genuinely belonged to that key/generation at observation time; trusted historical IOC lookup remains necessary. The trusted ledger/catalog are fixtures in tests, not actual native reconstruction hooks. Native persistent-slab test uses synthetic frame bytes and trusted metadata; no real decoder/reassembly or packet capture. Native HyperROOT absorption, native retention/alarm authority, full engine build, real PCAP accuracy, power-loss and full concurrent qualification remain HOLD. No changes to native slab files, upstream engine or store algorithm. No new TSAN run.

## Evidence
`evidence/provenance.log`: normal and ASan/UBSan each pass HTTP and three digest profiles, 64 payload byte mutations, 464 metadata mutations, 463 partial suffix lengths, plus actual native forensic slab creation/append/recovery/read, reference and payload bounds rejection, tampered header rejection, FAST rejection and reopen. `evidence/inherited-l7-rerun.log` and `evidence/inherited-adapter-rerun.log` record actual reruns (normal + sanitizer); prior I40J, I40I and I40H evidence preserved separately. Counts are unique test cases, not doubled for sanitizer execution. Synthetic metadata microbenchmark is not full packet throughput.

Next I40L: recover native reassembly module and compile a selected-span ledger hook; derive trusted catalog from actual decoder/retention owner; verify DNS/TLS bytes; bind historical IOC generation/offsets to actual committed observations; then integrate authority gate and actual PCAP offline replay.
