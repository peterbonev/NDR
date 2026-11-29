#!/usr/bin/env python3
"""Consistency checks for real data-derived artifacts (requires outputs, not PCAPs)."""
import json,gzip,collections
from pathlib import Path
P=Path('/mnt/data/hfx_ndr_v11_2_real')
r=json.loads((P/'capture_summary.json').read_text())
q=json.loads((P/'episode_quality.json').read_text())
s=json.loads((P/'conversation_summary.json').read_text())
a=json.loads((P/'corpus_admission.json').read_text())
p=json.loads((P/'provenance_stopddos.json').read_text())
assert len(r)==len(q)==len(s)==len(a)==15
assert sum(x['packet_records'] for x in r)==615437
assert all(x.get('error') is None for x in r)
assert all(not x['training_admitted'] for x in a)
assert all(x['exact_match'] for x in p)
assert sum(x['packet_records'] for x in r if x['file'].startswith('ddostrace.'))==409073
assert sum(x['quality'].get('nonfirst_fragments',0) for x in r if x['file']=='pkt.UDP.fragmented.pcap')==0
assert sum(x['quality'].get('ipv4_first_fragment_more_flag_set',0) for x in r if x['file']=='pkt.UDP.fragmented.pcap')==19774
assert next(x for x in q if x['file']=='CIC-DDoS-2019-UDPLag.pcap')['interpacket_gaps_gt_600s']==1
assert all(x['file_order_lag_over_10s']==0 and x['file_order_lag_over_15s']==0 for x in r)
assert len({x['sha256'] for x in r})==len(r)
for x in r:
  for window in (1,5,10,60,600):
   path=P/'features'/(x['file']+f'.{window}s.features.jsonl')
   total=0
   for line in open(path):
    obj=json.loads(line);total+=obj['packet_count']
    assert 'src_ip' not in obj and 'dst_ip' not in obj and 'label' not in obj
   assert total==x['quality']['parsed_l3'],(x['file'],window,total,x['quality']['parsed_l3'])
print('PASS: capture counts, provenance, episode splits, 10s/15s capture-order checks, 75 feature-row totals, no label/IP leakage, admission HOLD')
