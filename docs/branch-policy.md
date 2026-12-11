# Branch and release policy

- main: only tested canonical components and release documentation. No experimental directories, raw captures, malware samples, credentials, generated binaries or GitHub Actions.
- dev: canonical source layout identical in convention to main; new implementation, integration and regression work here. experiments/ and development/ preserve historical checkpoints and candidate evidence.
- Old candidate branch refs remain recovery references; active development moves to dev.

Run local GCC and Clang strict C11 builds, the relevant regression/oracle tests, ASan/UBSan and concurrency checks before promotion. Integrated engine changes require the complete engine build, packet/byte/identity conservation, ordering, shutdown, failure/recovery and independent input qualification. Preserve immutable packet evidence and passive operation. Do not equate component PASS with full-engine or P2 authorization.

Promotion: select only the verified canonical paths/changes and associated tests and evidence from dev, construct a clean release commit based on main, verify the release checkout, and push to main with a non-forced expected-head update. Do not merge the complete dev tree into main, because that would reintroduce experiments. Synchronize dev with the promoted baseline while preserving ongoing development. No CI workflows; qualification is local and recorded. This document defines the workflow, not an enforced GitHub branch-protection rule.
