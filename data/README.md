# Captures and derived features

`manifests/uploaded_pcap_provenance.csv` describes 15 uploaded public research PCAPs, with SHA-256 and original source URLs. The PCAP bytes are intentionally **not redistributed** in this public repository; their distribution terms and potentially sensitive network metadata vary by original source.

`experiments/v11_2_real/features/` contains derived, IP-free, unlabeled temporal statistics for evaluating the offline pipeline; the feature rows are not qualified SSM training samples.

Retrieve the original files from their cited sources and verify hashes before running experiments. **Never replay malicious traffic on the OS network stack**.
