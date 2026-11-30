# HF-X NDR V11.17 — Session and sorted L7 ABI

## Packet identity and ownership

`run_nonce + local receive UTC + monotonic receive timestamp + src IP:port + dst IP:port + IP protocol + capture_source + ingestion_sequence` is the canonical packet identity. PCAP timestamps are preserved as secondary evidence. A sorted payload reference names an **immutable source file** using `(capture_source, frame_offset, caplen, DLT)`; capture does not retain payload copies in the CAS slots. The source file descriptor remains open until both sort tracks finish and L7 pending references are finalized. Never dereference a reference after a capture fd closes.

The deterministic shard key for TCP/UDP is the canonical IP endpoint pair with protocol, not the directional five-tuple, because later IP fragments do not contain ports. The independently stored session key is `(IP version, protocol, endpoint A IP+port, endpoint B IP+port)`. Directions are canonical A→B/B→A, never inferred from client/server port alone. One analysis track per shard is sole writer of all L7 parser memory; there is no L7 write in the capture thread and no FIFO session queue. Workers run concurrently with capture.

## TCP connection incarnation

`SYN(ISN)` → optional SYN-ACK and handshake provisional pool → payload-bearing stream allocation → sequence-range assembly → independent FIN/FIN or RST close. A new ISN on an active tuple produces a new incarnation; same-ISN SYN retransmission remains in place. Idle timeout 120s. Midstream first payload can create a synthetic incomplete session. High-fanout SYN-only traffic remains in bounded lightweight evidence, not a full HTTP state. No source is labeled malicious by a session admission.

Each direction's TCP expected seq tracks wrap-around using bounded signed deltas and a 1 MiB future horizon. Up to 64 pending references/stream. Earlier contiguous ranges may be consumed into the HTTP parser; future segments retain only `(fd, offset, seq, length)`. Exact duplicate ranges are ignored; conflicting retransmitted bytes can quarantine the stream. Pending and saturation gaps have explicit counters, not reconstructed pseudo-bytes. FIN is only committed when the matching sequence boundary has been reached. Attack-scoped header-only gaps poison the affected L7 direction rather than silently bridging missing bytes.

## IP fragments

IPv4 `(src,dst,IP ID,protocol,capture source)` and IPv6 `(src,dst,fragment ID,next header,capture source)` are bounded assembly identities. Each fragment holds immutable offset+length+fd. The assembler accepts only contiguous, non-overlapping datagrams with sufficient TCP header bytes; identical retransmissions are ignored; conflicting/partial overlaps quarantine the datagram. Max 128 active assemblies/shard, 64 parts each, 65,535 B bounded IPv4 datagrams. Unfinished groups at EOF, unsupported IPv6 extension layouts and expired groups are explicit HOLD. TCP fragments never pass to L7 separately or execute in the kernel stack.

## HTTP1 message evidence

Parser states: `HEADERS → FIXED | CHUNK_SIZE/CHUNK_DATA/CHUNK_CRLF/TRAILERS | EOF | TUNNEL | BAD`. Request and response directions maintain separate byte streams. Headers up to 8,192 bytes; requests support token method names (including extension methods); responses support 1xx interims and HEAD, 204, 304, CONNECT and 101 no-body/tunnel cases. Conflicting CL/TE and duplicate Host are rejected as ambiguous. Bodies are counted, not retained or executed; chunk trailers are delimited. HTTP/1.x only; TLS/H2/H3 are not decoded by this parser.

The fixed metadata event pool includes `(session_id, ordinal, direction, method, status, header_count, body_bytes, declared_length, chunked)` plus private advisory noncryptographic host/path fingerprints. Do not use bare FNV fingerprints as strong identity, cryptographic evidence, or guaranteed anonymization. Do not put endpoint IP addresses or raw HTTP bodies in public qualification artifacts.

## Acceptance and explicit HOLD

`make all ubsan integration_build ...`, Python regression, synthetic fragment overlap tests, and all 15 private captures must pass. Preserve two-track packet counts and raw capture size evidence. Real detection accuracy is not established by this module. Live full-frame capture, externally secured control-plane permissions and upstream persistent HyperROOT root absorption are separate unfinished architectural contracts. No packet replay, no OS network-stack invocation for sandboxed payloads, no database, no mmap, no application scheduler, no GitHub Actions.
