#!/usr/bin/env python3
"""Verify uploaded StopDDoS files against GitHub connector content-list blob SHA-1 IDs."""
import hashlib,json
from pathlib import Path
expected={
 'pkt.TCP.synflood.spoofed.pcap':'f72ce27f757626e03e3c90cdbad970e791cbdc78',
 'amp.TCP.reflection.SYNACK.pcap':'ca8f8bafb0a5092b09082025e312e781298c0ad0',
 'amp.UDP.DNSANY.pcap':'5ee8b4d6423144b2c865b7c3299da7ec15569f1f',
 'amp.UDP.memcached.ntp.cldap.pcap':'fb2cc0f80f6cc645febd270e4408d4096b760367',
 'amp.UDP.snmp.src161.pcapng':'053be8298e2f0d2e64b05dcff2dff6696a1d9e8d',
 'pkt.ICMP.largeempty.pcap':'36b32e67aba16b04b668a5b87fe493374c00fd71',
 'pkt.UDP.fragmented.pcap':'f961b5339e1c29e227478fe05692dbfc271ff556'}
r=[]
for nm,exp in expected.items():
 p=Path('/mnt/data')/nm;h=hashlib.sha1()
 h.update(('blob '+str(p.stat().st_size)+'\0').encode())
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
 got=h.hexdigest()
 r.append({'file':nm,'expected_git_blob_sha1':exp,'observed_git_blob_sha1':got,'exact_match':exp==got,
           'canonical_github_path':'https://github.com/StopDDoS/packet-captures/blob/main/'+nm})
Path('/mnt/data/hfx_ndr_v11_2_real/provenance_stopddos.json').write_text(json.dumps(r,indent=2))
assert all(x['exact_match'] for x in r)
print(len(r),'exact matches')
