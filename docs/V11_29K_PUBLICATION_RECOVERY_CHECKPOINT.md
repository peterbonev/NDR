# NDR V11.29K — publication recovery checkpoint

Status: PUBLICATION_RECOVERY_COMPONENT_PASS / CANONICAL_FOREST_HOLD.

Canonical cumulative NDR engine remains V11.28 (9465ca6005a4da53a4695a321085217a06a060a2). HyperROOT experimental integration branch pinned at 2507b7ebbb98e1fd4dadf7531364b0a0569af14e.

Report: https://github.com/peterbonev/hyperroot/blob/2507b7ebbb98e1fd4dadf7531364b0a0569af14e/docs/NDR_EVIDENCE_ROOTS_V11_29K.md
Executed log: https://github.com/peterbonev/hyperroot/blob/2507b7ebbb98e1fd4dadf7531364b0a0569af14e/tests/reports/forest_v1129k.log

Actual local E/F/G/H/I/J/K strict C11 native, UBSan and ASan+UBSan: 21 successful suite executions. All 20 baseline compiler inputs verified. Eight changed/new upstream source/test blobs match local Git hashes. Captured K log and six regression logs matched. Process-exit tests at full/torn legacy migration marker, full/torn staged record and full/torn second native record; staged-file and directory sync EIO; subset reconciliation and original export retry; exact native identities and offsets. No native append on barrier failure. Missing staging files HOLD; no repair. Real signature backend, synthetic evidence only. Separate strict 13-function K map and CLI preserve J compatibility.

## Offline build handoff
```sh
sh experiments/v11_28_hyperroot_binding/integrations/hyperroot/build_forest_v1129k.sh /path/to/hyperroot /path/to/output
```
Actual local build PASS; 13 dynamic text symbols; CLI usage exit 2; changed input header rejected before output creation. Manifest and script match local hashes. Use the same trusted configuration arguments as J. For recovery, replace root.bin journal.bin with --reconcile -; this processes existing verified staging only and does not prove complete ingestion of a closed export. Retry the original export to finish partial staging. CLI remains separate from the packet path and supports candidate I-format authority; mixed legacy uses C API. No new standalone backend.

## Actual NDR source handoff audit
Inspected V11.28 src/ndr_live_pools.c, src/ndr_control_runtime.h, src/ndr_root_export.h, tools/inspect_root_export.py and tools/run_live_pool_offline.py. The engine already accepts --control-root and --control-journal, root export appends with fdatasync, and the control teardown closes both files. The inspector explicitly distinguishes durable root export from independent reviewer ground truth. Handoff must follow successful offline engine shutdown and closed export/journal validation, with trusted independently issued permits; do not generate or infer proof from a detector alert. No new automatic invocation or engine build performed in K. Source PCAP files not found in local /tmp or /mnt/data. Actual independently labeled end-to-end gate remains HOLD; synthetic fixture tests do not count as real attacks.

## Remaining
Canonical ABI, globally enforced allocation, authenticated inventory, rollback and inode reuse defense, concurrency outside cooperative directory lease, repeated full staging verification performance, production engine integration, real independently labeled corpus, actual power loss and additional write boundaries remain HOLD. No scheduler, database, mmap, kernel replay or live authorization changes. No GitHub Actions. Direct clone DNS unavailable. Physical NIC remains deferred.

Next V11.29L: actual offline engine build, closed-export handoff, independently labeled PCAP qualification with authorized independent evidence issuer.
