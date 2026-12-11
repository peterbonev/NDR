# Development integration map — U.12 checkpoint

This branch is the active development branch. The root Makefile builds/tests the exact stable offline component shared with main. It does not activate the full candidate engine.

- src/ioc/ and include/: complete IOC reference sources and interfaces, including the main baseline.
- src/engine/: complete pinned V11.30-VLAN.5zs native engine tree, with U.9 hierarchical allocator/main candidate selected as the next integration baseline. These two substitutions are not full-engine qualified.
- include/index/: U.10–U.12 certified frontier, classic-PCAP preflight, mixed-format scanner and buffered external index headers. They are not yet wired into the production engine main.
- experiments/: all 65 experiment trees at the prior IOC candidate head, byte-identical; plus v11_30_vlan5zs_pre_ioc, the distinct historical engine variant from the older candidate branch.
- development/: previous native recovery checkpoints, candidate files and qualification reports. legacy/ holds the previous root README and docs.
- PUBLICATION_INDEX.json: unchanged historical index; historical experiment paths remain valid on dev.

Continue U.13 in canonical paths. Preserve capture immutability, no database/mmap, CPU-first C11, independent lock-free hot-path pools and candidate-only IOC semantics. Keep historical experiment snapshots unchanged. Full engine, HyperROOT integration, real traffic, live capture and production authorization remain HOLD/DENIED as documented on main. The old candidate refs are not active development branches; do not delete recovery refs.

Before integrating new native code, recover a complete checkout on a machine with Git access, compile the complete candidate main with native includes and IOC sources, run native smoke and full conservation regressions. Use selective release commits, never wholesale merge experiments into main. The latest local qualification archives contain additional harnesses and logs not yet transferred to Git; their digests and stage reports remain available in development/native_recovery.
