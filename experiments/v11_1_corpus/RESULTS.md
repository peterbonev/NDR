# V11.1 qualification results

| Check | Result | Meaning |
|---|---|---|
| G01/G02/G04 taxonomy selection | 29 entries (25 leaf + 4 modifier/open-parent) | Inventory coverage, not model accuracy |
| Classic-PCAP offline protocol decoding | 7 protocol/transport metadata families | Header handling only |
| Offline Python regression | 20/20 PASS | Synthetic unit tests including a hand-encoded classic PCAP |
| 10s/15s paired watermark unit fixture | PASS | One deliberately delayed packet accepted at 15s, rejected at 10s |
| Time-causal validation | PASS | Future event-time packet excluded from earlier tick |
| Label leakage guard | PASS | Features separated from labels; no absolute IP/time or capture identifiers |
| Actual G01/G02/G04 PCAP acquisition | NOT RUN | External raw downloads failed/are unavailable in this container |
| Matched expert label alignment | NOT RUN | No independently reviewed source label files supplied |
| Baseline HF-X C11 run | NOT RUN | No frozen production detector supplied in this environment |
| Model training/SSM recall/FPR | NOT RUN | Corpus admission gate unresolved |

**Interpretation:** Unit tests confirm reference mechanics, not readiness for supervised training or real-world detection accuracy. Real 10s versus 15s packet arrival distributions cannot be inferred from standalone PCAP capture timestamps.
