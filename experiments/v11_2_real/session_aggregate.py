#!/usr/bin/env python3
"""Offline bidirectional TCP/UDP conversation-key aggregation; no IP export.
A conversation-key aggregate is NOT a reconstructed full TCP session and may
span several distinct TCP connections sharing one 5-tuple.
"""
from pathlib import Path
import gzip,struct,csv,json,sys
from collections import Counter
sys.path.insert(0,str(Path(__file__).parent))
from pcap_audit import FILES, MAGIC, packet_tuple, Skip
BASE=Path('/mnt/data');OUT=Path('/mnt/data/hfx_ndr_v11_2_real')
FIELDS=['file','flow_local_id','transport','packets','bytes_wire','first_relative_s','duration_s','direction0_packets','direction1_packets','direction0_bytes','direction1_bytes','syn_noack','synack','rst','fin']

def scan(filename, writer):
 path=BASE/filename;open_fn=gzip.open if filename.endswith('.gz') else open
 flows={}; first_global=None; malformed=0; raw_records=0; rec_flags=Counter()
 with open_fn(path,'rb') as f:
  hdr=f.read(24);endian,fac=MAGIC[hdr[:4]];dlt=struct.unpack(endian+'I',hdr[20:24])[0]&0xffff
  while True:
   h=f.read(16)
   if not h:break
   sec,sub,cap,wire=struct.unpack(endian+'IIII',h)
   b=f.read(cap)
   if len(b)!=cap:raise ValueError('partial')
   t=sec+sub*fac
   if first_global is None:first_global=t
   raw_records+=1
   try:p=packet_tuple(b,dlt)
   except Skip:malformed+=1;continue
   if p['proto'] not in ('tcp','udp') or not p.get('l4_ports_observed'):continue
   src=(p['src_ip'],p['src_port']);dst=(p['dst_ip'],p['dst_port'])
   if src<=dst:a,b=src,dst;di=0
   else:a,b=dst,src;di=1
   k=(p['proto'],a,b)
   x=flows.get(k)
   if x is None:
    x={'first':t,'last':t,'p0':0,'p1':0,'b0':0,'b1':0,'syn':0,'synack':0,'rst':0,'fin':0}
    flows[k]=x
   else:
    if t<x['first']:x['first']=t
    if t>x['last']:x['last']=t
   x['p'+str(di)]+=1;x['b'+str(di)]+=wire
   if p['proto']=='tcp':
    v=p['tcp_flags']
    if v&2 and not v&16:x['syn']+=1
    if v&18==18:x['synack']+=1
    if v&4:x['rst']+=1
    if v&1:x['fin']+=1
 one=both=0;tcp=udp=0;attack_reflections=0
 for i,((proto,a,b),x) in enumerate(flows.items()):
  cnt=x['p0']+x['p1'];bytesw=x['b0']+x['b1']
  writer.writerow({'file':filename,'flow_local_id':i,'transport':proto,'packets':cnt,'bytes_wire':bytesw,
   'first_relative_s':round(x['first']-first_global,6),'duration_s':round(x['last']-x['first'],6),
   'direction0_packets':x['p0'],'direction1_packets':x['p1'],'direction0_bytes':x['b0'],'direction1_bytes':x['b1'],
   'syn_noack':x['syn'],'synack':x['synack'],'rst':x['rst'],'fin':x['fin']})
  if x['p0'] and x['p1']:both+=1
  else:one+=1
  if proto=='tcp':tcp+=1
  else:udp+=1
 return {'file':filename,'conversation_keys':len(flows),'tcp_conversation_keys':tcp,'udp_conversation_keys':udp,
  'observed_bidirectional_keys':both,'observed_unidirectional_keys':one,
  'bidirectional_ratio':round(both/len(flows),6) if flows else None,
  'capture_record_count':raw_records,'skipped_nontransport_or_fragments':raw_records-sum(x['p0']+x['p1'] for x in flows.values())}

def main():
 results=[]
 with gzip.open(OUT/'conversation_key_stats.csv.gz','wt',newline='') as f:
  writer=csv.DictWriter(f,fieldnames=FIELDS);writer.writeheader()
  for filename in FILES:
   r=scan(filename,writer);results.append(r);print(r,flush=True)
 (OUT/'conversation_summary.json').write_text(json.dumps(results,indent=2))

if __name__=='__main__':main()
