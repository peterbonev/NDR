# HF-X NDR V11.31I40C — IOC ingestion (staging candidate)

Status: offline staging PASS; native HyperROOT absorption/integration HOLD. Base repository observed: `peterbonev/NDR` main `af9055daa5115dd074f5778109308d710dc085c9`; prior I40A/B archive unavailable in this runtime. No repo edits, network capture, malware binaries, or GitHub Actions.

## Reproduction

Run from this directory on Linux with Python 3.9+ and C11 compiler:

```sh
sh tests/run.sh
python3 tools/ingest.py --format feodo --source feodo-projection \
  --source-url https://feodotracker.abuse.ch/downloads/ipblocklist.json \
  --as-of 2026-12-09T08:01:00Z fixtures/feodo_projection.json new-staging
```

The fixture is a manually transcribed projection of all five entries returned by the official Feodo JSON endpoint through web retrieval on 2026-12-09, not the original byte stream. It retains IP/port, status, first_seen, last_online, malware; other provider metadata is excluded. Its SHA-256 authenticates only the local projection, not the remote feed. No endpoint was contacted except the public feed through retrieval. All five observations expired under the chosen conservative 30-day policy, including one inconsistent online status. The actual live freshness of those records is not established.

Source documentation: https://feodotracker.abuse.ch/blocklist/ ; https://threatfox.abuse.ch/api/ ; https://urlhaus.abuse.ch/api/ ; https://bazaar.abuse.ch/api ; https://attack.mitre.org/resources/attack-data-and-tools/ ; https://www.rfc-editor.org/info/rfc9424/ . Authenticated feeds require operator credentials and applicable licensing. Only Feodo native JSON and explicitly normalized local JSON are implemented; other provider-specific adapters are not implemented. Do not fetch malware binaries or resolve/visit IOC addresses. The offline tool does no network I/O.

## Data contract

One source and one input per staging batch. JSON normalized records have kind, value, valid_from, expires, malware, provider_status (reported, online, offline, revoked). Time is UTC epoch seconds, end-exclusive. A timezone-less input is interpreted as UTC. Domain normalization is ASCII lowercase, one final dot removed; IP uses binary network order, family tag, and numeric port; URL uses exact ASCII representation (no rewrite); hashes use exact decoded bytes. Protocol/direction are not represented yet; an IP-port hit is a candidate only. No CIDR, IDN, wildcard, STIX pattern parser or endpoint event ingestion yet. Feed status does not establish truth; the 30-day Feodo validity policy is a proposed conservative choice. Inactive evidence is retained in observations.json but excluded from index.bin. Same-key conflicting active and inactive statuses fail the batch, since revision reconciliation is absent. Separate batches are not merged or reconciled. A provider returning no entries does not imply global absence of threats.

Records are de-duplicated by exact canonical JSON evidence digest. The binary format uses big-endian integers: 16-byte header (magic HFXIOC1 NUL, row count u32, row size u32); sorted 563-byte rows: key type u8, key length u16, key bytes 512 padded with zero, valid_from u64, expires u64, observation SHA-256 32 bytes. Evidence offsets are relative to the file, not native HyperROOT NodeIDs. The sidecar resolves evidence digests. Source input and index SHA-256 are in the manifest; these are not signatures. No index integrity check in C; it must receive authenticated, structurally validated immutable backing storage. Structural validation accepts some byte mutations; integrity validation is a separate required gate. Build produces a new staging directory; a failed write may leave an incomplete directory. It is not a transactional publisher.

C11 lookup uses a caller-owned immutable buffer, no allocation, locks, syscalls, network or hashing in the lookup. It returns MISS, CANDIDATE or INVALID. O(log N + k) lookup; k<=64 by batch validation. It is a reference filter, not an O(1) production HyperROOT index. Caller must construct keys exactly as above and retain the validated backing buffer; a miss is not a clean verdict. Domain and URL structural validation in C does not reproduce all Python normalization rules; only trusted prepared keys are supported. Hash lookup requires complete reconstructed object and context. MD5/SHA1 are weak legacy correlation only. Hash and metadata are not malware payloads.

## Integration gate (I40D proposal)

1. Recover verified I40A/B ABI and repository ancestry; do not graft this on stale main.
2. Implement source registry, rights/credential policies, pinned feed manifests, stable provider record IDs, revocation/revision reconciliation and per-source coverage tracking. Add native ThreatFox, URLhaus, MalwareBazaar, STIX/MISP adapters and full feed verification. Preserve source relationship semantics and distinguish ATT&CK knowledge from IOCs.
3. Build append-only typed HyperROOT roots, using offset references and immutable observation records; publish or delete nodes atomically using PREPARE/COMMIT/ABORT records, not a mutable lifecycle state machine. Reject incomplete batches. Do not erase forensic history on expiry. Preserve generation lifetime until all readers release it. Do not treat absence from partial feed as a revocation. Test interrupted writes, replay and recovery.
4. Integrate exact IP/port at L3/L4 and domain at DNS/visible SNI, URL at reconstructed HTTP, hashes only on complete reconstructed objects. Do not infer encrypted observables. Keep evidence offsets and all packet references for L7 reconstruction. Forensic mode default, no packet mutation; fast mode bypasses per-packet evidence hashing as previously specified. Threat candidates undergo independent validation; no automatic alarm or blocking.
5. Benchmark native root lookup at 100k/1M/10M entries, bounded memory, generation replacement, concurrent readers, labeled PCAP recall and FPR. No performance/accuracy claim from staging tests.
