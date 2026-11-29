# HF-X NDR V11.3 — Native C11 Stage-1 evidence scanner

Local-only C11 reference for G01 direct flooding, G02 TCP-state asymmetry, and G04 reflection-response hints. Consumes classic PCAP as a read-only file or stdin. No raw sockets, network replay, scheduler, mmap, DB, Python runtime dependency, or GitHub Actions.

## Build and test

```sh
make
make test
./build/ndr_stage1 ./capture.pcap capture_identifier
# For compressed CAIDA captures, use a local-only decompression pipe:
gzip -cd ddostrace.20070804_134936.pcap.gz | ./build/ndr_stage1 - caida_segment_1
```

To regenerate all 15 result reports after placing the uploaded originals in one directory:

```sh
python3 tools/run_all.py --root /path/to/captures --output reports
```

The corpus source hashes and original filenames remain in the report, never the model feature input. The scanner emits no raw IP addresses or packet payload. `response_by_source_port_hint` and candidate flags are low-confidence descriptive heuristics; no malicious ground-truth is inferred from filenames.

## Bounded resources / decoder limits

- Fixed 262,144-entry open-address session table, no external hash table library. Capacity overruns counted, not silently substituted.
- Maximum classic-PCAP snaplen 16 MiB and maximum one million sparse second-buckets. Memory includes all sessions for the entire input; **NOT** yet a 600-second bounded live ring.
- Supports classic little/big endian and micro/nanosecond PCAP; DLT 1 (Ethernet), 101 (RAW IP), 113 (Linux SLL) and 276 (SLL2).
- IPv4/IPv6 packet metadata, VLAN, basic IPv6 extension/fragment parsing, TCP/UDP, ICMP, GRE, ESP. Non-first IP fragments are never misattributed to transport ports.
- Classic PCAP only; files named `.pcapng` are accepted if their actual magic is classic PCAP (as in the uploaded SNMP sample). True pcapng is deliberately rejected.
- Tracks SYN, SYN/ACK, ACK for a conservative *observed* three-way handshake, without classifying capture gaps as failed handshakes.
- Sorting is of sparse per-second evidence buckets, not of retained raw packet frames; computes retrospective 1/5/10/60/600-second maxima.

## File layout

- `src/ndr_stage1.c`: C11 decoder, session observations, sparse event-time windows.
- `tests/test_stage1.py`: local reproducible unit fixtures; no training data.
- `tools/run_all.py`: offline capture runner and V11.2 crosscheck.
- `reports/*`: derived results without IP addresses or packet payload.
- `REPORT_V11_3.md`: evidence, limitations and next qualification gates.

No third-party PCAP bytes or malware are committed into the public GitHub repository.
