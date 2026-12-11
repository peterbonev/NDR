# HF-X NDR

CPU-first C11 passive network detection and evidence memory.

**Release scope:** the stable branch currently builds the qualified offline IOC candidate-screening component and includes a separately qualified offline capture index, not a production NDR appliance. No live capture, automated attack verdict, mitigation, persistent forensic publication, native HyperROOT integration or P2 authorization is qualified. A CANDIDATE result is not an attack verdict. The fixture decoder supports classic Ethernet PCAP only; it is not the native strict decoder.

## Build and test

On Linux with a C11 compiler, Make, pthreads and Python 3:

```sh
make
make test
```

The default build creates `build/ndr-offline-screen`. Tests use only the included synthetic fixture and a temporary intelligence journal. No network access or GitHub Actions is required.

Usage: `build/ndr-offline-screen CAPTURE.pcap JOURNAL GENERATION UNIFORM_CAPACITY ARENA_BYTES BATCH_WIDTH`. Supply a compatible, independently validated journal. Discard partial CSV on nonzero exit. Never use screening output alone to authorize an alarm or evidence retention.

## Canonical project layout

- `src/`: C11 runtime implementation by subsystem.
- `include/`: public/component interfaces, including bounded external capture indexing under `include/index/`.
- `tools/`: command-line applications.
- `tests/`: local regressions and synthetic fixtures.
- `docs/`: architecture, qualification and promotion policy.
- `data/`: corpus provenance and manifests; raw third-party captures excluded.

Development proceeds on [dev](https://github.com/peterbonev/NDR/tree/dev), using the same canonical root layout. Historical experiments and qualification evidence remain on dev, never wholesale merged to main. See [promotion policy](docs/branch-policy.md) and [qualification](docs/qualification.md).

The standalone offline index regression is also available as `make test-index`. See [U.13 qualification](docs/U13-index-qualification.md). The index is not yet integrated into the complete native production engine.

U.16 adds a qualified captured-byte integrity component (default forensic SHA-256; opt-in fast mode without hashing). The full `make test` suite now requires OpenSSL development headers and `libcrypto` (e.g. `libssl-dev` on Debian). See [U.16 qualification](docs/U16-evidence-integrity-qualification.md). This component is not a full authenticated forensic chain of custody or complete native-engine release.
