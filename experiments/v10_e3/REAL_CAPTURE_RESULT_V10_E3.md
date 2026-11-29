# HF-X NDR V10-E3 — First externally sourced malicious-PCAP evidence

**Run date:** 2026-11-20  
**Status:** OFFLINE_REPRODUCED_RAW_PCAP; **not** HF-X NDR detection qualification.

## Provenance

- Publisher: Fox-IT, `quantuminsert` research repository.
- Source: https://github.com/fox-it/quantuminsert/blob/master/presentations/brocon2015/pcaps/id1.cn-inject.pcap
- GitHub `master` blob SHA-1: `075d45c5d851eaaed9fc3d83c021ee49efaa789a` (verified against raw bytes).
- Source capture size: **1,842 bytes**.
- Source capture SHA-256: `ef6eaa548fdb29568f43c502f5a78c6332b926191dc7a5a56a07078d8b808fc3`.
- Local extraction method: authenticated GitHub file connector delivered the repository's base64-encoded binary, which was decoded locally. The Git blob SHA-1 of the decoded bytes matches the repository's reported blob SHA-1. No packet was replayed or any embedded web page/script executed.
- Raw original not redistributed in this package. Obtain it from its publisher and verify SHA-256.

## Observations from actual bytes

- Classic PCAP, 9 packet records, all 9 parsed as TCP/IP (no parser skips).
- On-capture time span: **0.8920300007 s**, 2015-08-06 (UTC, based on PCAP timestamps).
- Single observed TCP session: client `172.20.6.1` communicating with an external HTTP service on TCP port 80. The specific remote address is not needed in the persistent evidence schema.
- Packet #5 carries an `HTTP/1.1 200 OK` response; packet #8 carries an `HTTP/1.1 403 Forbidden` response.
- Both responses use TCP sequence number `2049302086` in the **same sender-to-recipient direction**, inside the same connection.
- Their TCP payload spans are 290 and 726 bytes. The 290-byte overlap contains **270 differing bytes**, with first difference at sequence number `2049302095`.
- The second response follows the first by **0.103937 seconds**.
- The byte-overlap routine emitted **one `TCP_CONTRADICTORY_OVERLAP` evidence record**, with packet indexes, interval/delta, normalized service identity, HTTP response codes, and payload hashes; it does not persist the response bodies or remote IP.

| Resolution | Active host windows | Active service windows | Volume/fanout candidate count | TCP contradiction records |
|---|---:|---:|---:|---:|
| 1s | 2 | 2 | 0 | 1 independent packet-level record |
| 5s | 1 | 1 | 0 | 1 independent packet-level record |
| 60s | 1 | 1 | 0 | 1 independent packet-level record |

**Interpretation:** The generic volume/fanout filters do not raise a triage candidate in this small capture, but the independent TCP sequence-overlap analysis finds a reproducible contradiction. This demonstrates a *feature gap in the simple triage filters*, not a demonstrated HF-X baseline miss: there is no exported HF-X alert file, and no actual HF-X engine was executed here.

The context of the publisher's injection example supports treating this as adversarial research evidence, but a byte conflict alone is **not proof** that one peer is malicious; out-of-order packets, capture artifacts, middleboxes, or legitimate retransmissions require independent review. This trace is one incident; it cannot be used for statistical recall or FPR.

## Replay-free reproduction

```bash
# Download the publisher's exact capture manually from the source URL,
# ensure the SHA-256 matches the provenance listed above, then:
python3 scripts/pcap_facts.py --pcap id1.cn-inject.pcap \
  --output evidence/id1.facts.jsonl --stats evidence/id1.decode.json
python3 scripts/graph_evidence_v10_e3.py --packets evidence/id1.facts.jsonl \
  --host 172.20.6.1 --output evidence/id1.graph.json
python3 scripts/tcp_overlap_evidence_v10_e3.py --pcap id1.cn-inject.pcap \
  --host 172.20.6.1 --output evidence/id1.overlap.json
```

Raw-PCAP analysis is local, read-only. No AF_PACKET, TUN, TAP, socket replay, malware execution, GitHub Actions, model-training or packet execution is used.

## Gate for schema-9 SSM

- The sequence-overlap proof is deterministic. Adding SSM to identify *the same obvious byte contradiction* would be an unnecessary model.
- Test this deterministic event class on independent benign traces and several unrelated malicious attack families before qualification.
- Schema-9 SSM is eligible only for independently confirmed **remaining** temporal attack patterns whose evidence requires multi-window context, with a frozen baseline and disjoint held-out families.
- HyperROOT persistent graph publication remains unimplemented; the current JSON evidence is a staging representation, **not** HyperROOT-backed persistent memory.
