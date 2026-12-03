# VLAN.4b preflight — IPv4/IPv6 TCP fragmentation and HTTP stream isolation

Baseline 4ee5fa2334ae2d793ba76a18ff7e6b3337027144. VLAN.3d full engine execution remains HOLD.
VLAN.4/4b fixtures are prepared, not engine-qualified.

New tools/test_engine_vlan4b.py constructs two distinct ordered QinQ domains
with equal addresses, transport ports, TCP ISNs and fragment IDs. The positive
cases contain independent GET and POST requests, with a PCP/DEI change within
one domain. The negative cases split complementary pieces of the same datagram
or stream between domains. Neither may generate an HTTP event.

Executed local Python fixture oracle (bounded parser, checksum residue and
independent reassembly of the fixture profile):
  
| IP version | Scenario | Frames | Complete TCP IP datagrams | Incomplete IP datagrams | HTTP events |
|---|---|---:|---:|---:|---:|
| IPv4 | fragmented positive | 10 | 2 | 0 | 2 |
| IPv4 | fragmented negative | 8 | 0 | 2 | 0 |
| IPv4 | split stream positive | 10 | 0 | 0 | 2 |
| IPv4 | split stream negative | 8 | 0 | 0 | 0 |
| IPv6 | fragmented positive | 10 | 2 | 0 | 2 |
| IPv6 | fragmented negative | 8 | 0 | 2 | 0 |
| IPv6 | split stream positive | 10 | 0 | 0 | 2 |
| IPv6 | split stream negative | 8 | 0 | 0 | 0 |

All 8 passed, 72 packet observations across fixtures; Python syntax check
passed. TCP checksums checked for complete segments/datagrams; IPv4 header
checksums checked. The oracle verifies exact HTTP bytes and domain/method.
Test blob 7ea7a39b7812f675eafd383fdcb1735cf9b4b5c6, dependency
test_engine_vlan4.py blob 8b028f9aadbd750fedfe0a9be48da31b5d9fa3ca.

Prepared engine assertions additionally check domain and method per emitted
HTTP event (GET=1, POST=3), two sessions, expected fragment counts, no overlaps
or read errors, zero completion mask, and immutable captures.
96 runs: 8 scenarios x 2 capture formats x 3 compiler modes x 2 L7 reference modes.
All 96 engine runs UNEXECUTED. Single shard deliberately exercises exact
identity within a shared table. No claim of multishard, IPv6 UDP fragmentation,
atomic fragments, TCP header split, out-of-order fragments, or general HTTP
parser qualification. No production runtime source changed.

Execution remains blocked by local sandbox GitHub DNS. Run on local Linux
after retrieving this repository:
```sh
cd experiments/v11_28_hyperroot_binding
sh tools/build_engine_vlan3b.sh . /tmp/ndr-vlan3d-build
python3 tools/test_engine_vlan4.py --build /tmp/ndr-vlan3d-build
python3 tools/test_engine_vlan4b.py --build /tmp/ndr-vlan3d-build
```
No GitHub Actions, live sockets, or packet transmission. No gate promotion.
