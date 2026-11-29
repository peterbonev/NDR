#!/usr/bin/env python3
import json,csv,datetime
from pathlib import Path
P=Path('/mnt/data/hfx_ndr_v11_2_real')
r=json.loads((P/'capture_summary.json').read_text())
q={a['file']:a for a in json.loads((P/'episode_quality.json').read_text())}
s={a['file']:a for a in json.loads((P/'conversation_summary.json').read_text())}
V={
 'CIC-DDoS-2019-Benign.pcap':('CIC2019','BENIGN_CANDIDATE','unverified_scenario'),
 'CIC-DDoS-2019-SynFlood.pcap':('CIC2019','G02','unverified_scenario'),
 'CIC-DDoS-2019-DNS.pcap':('CIC2019','G04/G05','unverified_scenario'),
 'CIC-DDoS-2019-UDPLag.pcap':('CIC2019','G01','unverified_scenario'),
 'CIC-DDoS-2019-WebDDoS.pcap':('CIC2019','G05','unverified_scenario'),
 'pkt.TCP.synflood.spoofed.pcap':('StopDDoS','G02','unverified_scenario'),
 'amp.TCP.reflection.SYNACK.pcap':('StopDDoS','G04','unverified_scenario'),
 'amp.UDP.DNSANY.pcap':('StopDDoS','G04','unverified_scenario'),
 'amp.UDP.memcached.ntp.cldap.pcap':('StopDDoS','G04','unverified_scenario'),
 'amp.UDP.snmp.src161.pcapng':('StopDDoS','G04','unverified_scenario'),
 'pkt.ICMP.largeempty.pcap':('StopDDoS','G01','unverified_scenario'),
 'pkt.UDP.fragmented.pcap':('StopDDoS','G01/G03','unverified_scenario'),
 'ddostrace.20070804_134936.pcap.gz':('CAIDA2007_one_incident','G01','incident_reference_only'),
 'ddostrace.20070804_135436.pcap.gz':('CAIDA2007_one_incident','G01','incident_reference_only'),
 'ddostrace.20070804_135936.pcap.gz':('CAIDA2007_one_incident','G01','incident_reference_only')}
ad=[]
for x in r:
 name=x['file'];origin,vector,source_label=V[name]
 reasons=['no_per-flow_independent_label','no_hfx_frozen_baseline_output','no_arrival_timestamp_for_real_watermark_test']
 if x['duration_seconds']<15:reasons.append('too_short_for_10s_or_15s_sequence')
 if q[name]['interpacket_gaps_gt_60s']:reasons.append('time_gap_requires_episode_split')
 if x['quality'].get('caplen_less_than_origlen',0):reasons.append('some_packets_snapshot_truncated')
 if x['quality'].get('ipv4_first_fragment_more_flag_set',0):reasons.append('first_fragments_require_reassembly_visibility_check')
 if name.endswith('.pcapng'):reasons.append('pcapng_extension_but_classic_pcap_magic')
 ad.append({'file':name,'sha256':x['sha256'],'source_group':origin,'source_vector_hint':vector,
  'label_provenance':source_label,'training_admitted':False,'admission_state':'HOLD',
  'hold_reasons':reasons,'packet_records':x['packet_records'],
  'time_span_s':x['duration_seconds'],'bidirectional_keys':s[name]['observed_bidirectional_keys'],
  'unidirectional_keys':s[name]['observed_unidirectional_keys']})
(P/'corpus_admission.json').write_text(json.dumps(ad,indent=2))
with open(P/'corpus_admission.csv','w',newline='') as f:
 cols=['file','sha256','source_group','source_vector_hint','label_provenance','training_admitted','admission_state','hold_reasons','packet_records','time_span_s','bidirectional_keys','unidirectional_keys']
 w=csv.DictWriter(f,fieldnames=cols);w.writeheader()
 for a in ad:
  a=a.copy();a['hold_reasons']=';'.join(a['hold_reasons']);w.writerow(a)
print('admissions',len(ad),'train admitted',sum(a['training_admitted'] for a in ad))
