# V11.21 — Mixed PCAPNG and forest query contract

## PCAPNG read boundary

The file parser emits `(frame, caplen, wirelen, DLT, interface_id, original_capture_ns, frame_file_offset)` per Enhanced Packet Block. The capture worker assigns a local UTC and monotonic receive timestamp and a unique sequence. Source file index stays separate from interface ID, because the file-indexed L7 `pread` reader must open the correct original file. DLT is stored per packet for the normal-mode session splitter. A section header resets interface IDs; interface ID alone has no global meaning across sections. EPB byte ranges are never passed to the OS network stack.

Supported DLTs: 1 (Ethernet), 101 (raw IP), 113 (Linux SLL), 276 (Linux SLL2). Every IDB must declare a supported DLT; EPBs referencing an absent IDB are rejected. Timestamp-less SPB, malformed block sizes/trailers, invalid lengths or unsupported encodings fail closed. Native PCAPNG does not claim per-EPB byte skipping: blocks are fully validated before dispatch. The older conversion tool intentionally still rejects mixed DLT, because classic PCAP cannot encode per-record DLT.

## Read-only HyperROOT evidence forest boundary

`hr_ndr_forest_catalog(directory, public_key, out)` accepts only a private real directory, obtains a nonblocking shared flock, validates boot records and every record's original signed-permit provenance through the underlying direct-record verifier, then returns counts for G01/G02/G04. It fails instead of returning a partial catalog when any root is torn/corrupt or a writer holds the lock. Complexity is O(total root records), cold path only.

`hr_ndr_forest_read_node(directory, public_key, node_id, out_record)` uses `root_id = node_id >> 32` and `ordinal = node_id & 0xffffffff` to select the fixed root file and read/verify the exact persistent record. Under the same shared lock, it returns historical signed evidence without installing runtime qualification. Complexity is O(1) file addressing plus constant cryptographic checks. Unknown root IDs and zero/nonexistent ordinals fail closed.

This does **not** make all imported records visible as general `HRArena` resident nodes, change existing model roots, or implement an atomic cross-root publication transaction. That remains an explicit integration gate.
