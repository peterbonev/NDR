#!/usr/bin/env python3
"""HF-X V11.2 read-only PCAP metrics and schema-9 *candidate* temporal evidence.
Input files are treated as untrusted bytes; the decoder cannot execute packets.
No capture labels inferred from filenames, no IP addresses in exported features.
Classic PCAP including gzipped classic PCAP; pcapng fails closed.
"""
from __future__ import annotations
import argparse, csv, gzip, hashlib, io, json, os, struct, sys, time
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0,str(Path(__file__).parent/'hfx_ndr_v11_g014_corpus'/'src'))
from pcap_facts_stage1 import packet_tuple, Skip, MAGIC

WINDOWS=(1,5,10,60,600)
FILES=(
  'CIC-DDoS-2019-Benign.pcap','CIC-DDoS-2019-SynFlood.pcap',
  'CIC-DDoS-2019-DNS.pcap','CIC-DDoS-2019-UDPLag.pcap','CIC-DDoS-2019-WebDDoS.pcap',
  'pkt.TCP.synflood.spoofed.pcap','amp.TCP.reflection.SYNACK.pcap',
  'amp.UDP.DNSANY.pcap','amp.UDP.memcached.ntp.cldap.pcap',
  'amp.UDP.snmp.src161.pcapng','pkt.ICMP.largeempty.pcap','pkt.UDP.fragmented.pcap',
  'ddostrace.20070804_134936.pcap.gz','ddostrace.20070804_135436.pcap.gz',
  'ddostrace.20070804_135936.pcap.gz')


def sha256(path):
 h=hashlib.sha256()
 with open(path,'rb') as f:
  for b in iter(lambda:f.read(1024*1024),b''): h.update(b)
 return h.hexdigest()




def ipv4_fragment_flags(frame:bytes, linktype:int):
 """Returns (MF, offset_nonzero) for IPv4, None if not safely visible."""
 if linktype==101:
  p=frame
 elif linktype==1:
  if len(frame)<14:return None
  kind=int.from_bytes(frame[12:14], 'big');off=14
  for _ in range(4):
   if kind not in (0x8100,0x88a8,0x9100):break
   if len(frame)<off+4:return None
   kind=int.from_bytes(frame[off+2:off+4],'big');off+=4
  if kind!=0x0800:return None
  p=frame[off:]
 else:
  return None
 if len(p)<20 or (p[0]>>4)!=4:return None
 value=int.from_bytes(p[6:8],'big')
 return (bool(value&0x2000),bool(value&0x1fff))

def buckets_new():return defaultdict(Counter)


def scan(path: Path, output_dir: Path):
 started=time.monotonic()
 quality=Counter(); proto=Counter(); destports=Counter(); srcports=Counter(); flags=Counter()
 srcs=set();dsts=set(); flows=set(); buf=buckets_new()
 first_ts=last_ts=None; min_ts=max_ts=None; max_seen=None
 time_regressions=0; file_order_lag_gt_10=0;file_order_lag_gt_15=0;maximum_file_order_lag_s=0.0
 peak_wire=0; peak_cap=0
 by_dir=Counter()
 raw_open=gzip.open if str(path).endswith('.gz') else open
 with raw_open(path,'rb') as f:
  hdr=f.read(24)
  if len(hdr)!=24 or hdr[:4] not in MAGIC:raise ValueError('not classic PCAP')
  endian,factor=MAGIC[hdr[:4]]
  major,minor,_,_,snaplen,linktype=struct.unpack(endian+'HHiIII',hdr[4:24])
  linktype &= 0xffff
  if major!=2 or minor!=4 or not(0<snaplen<=16_777_216) or linktype not in (1,101,113,276):
   raise ValueError(f'Unsupported PCAP metadata {major}.{minor} DLT={linktype}')
  unpack_record=struct.Struct(endian+'IIII').unpack
  while True:
   rh=f.read(16)
   if not rh:break
   if len(rh)!=16: raise ValueError('truncated record header')
   sec,sub,inc,orig=unpack_record(rh)
   if inc>snaplen or inc>16777216 or orig<inc:raise ValueError('invalid record length')
   raw=f.read(inc)
   if len(raw)!=inc:raise ValueError('truncated packet')
   quality['packet_records']+=1
   ts=sec+sub*factor
   first_ts=ts if first_ts is None else first_ts
   last_ts=ts
   min_ts=ts if min_ts is None else min(min_ts,ts)
   max_ts=ts if max_ts is None else max(max_ts,ts)
   if max_seen is not None and ts<max_seen:
    time_regressions+=1
    lag=max_seen-ts
    maximum_file_order_lag_s=max(maximum_file_order_lag_s,lag)
    if lag>10:file_order_lag_gt_10+=1
    if lag>15:file_order_lag_gt_15+=1
   max_seen=ts if max_seen is None else max(max_seen,ts)
   if inc<orig:quality['caplen_less_than_origlen']+=1
   try:
    p=packet_tuple(raw,linktype)
   except Skip as e:
    quality['skipped_'+str(e)]+=1
    continue
   quality['parsed_l3']+=1
   frag_flags=ipv4_fragment_flags(raw,linktype)
   if frag_flags is not None:
    mf,nf=frag_flags
    if mf:quality['ipv4_more_fragments_flag_set']+=1
    if mf and not nf:quality['ipv4_first_fragment_more_flag_set']+=1
   pr=p['proto']; proto[pr]+=1
   if p.get('ip_payload_truncated'):quality['ip_payload_truncated']+=1
   if p.get('fragment_nonfirst'):quality['nonfirst_fragments']+=1
   src,dst=p['src_ip'],p['dst_ip'];srcs.add(src);dsts.add(dst)
   sport,dport=p['src_port'],p['dst_port']
   if p.get('l4_ports_observed'):
    destports[dport]+=1;srcports[sport]+=1
   flow=(src,dst,pr,sport,dport)
   flows.add(flow)
   if pr=='tcp':
    v=p['tcp_flags'];
    if (v&2) and (v&16):flags['syn_ack']+=1
    elif v&2:flags['syn_noack']+=1
    elif v&16:flags['ack_no_syn']+=1
    if v&4:flags['rst']+=1
    if v&1:flags['fin']+=1
   quality['total_record_wire_bytes']+=orig
   quality['total_record_captured_bytes']+=inc
   # canonical timeline using UTC second bucket: no sorting and no future-peeking
   tick=int(ts)
   c=buf[tick]
   c['packets']+=1; c['wire_bytes']+=orig; c['cap_bytes']+=inc
   c[pr+'_packets']+=1
   if pr=='tcp':
    if v&2 and not (v&16):c['tcp_syn']+=1
    if v&18==18:c['tcp_synack']+=1
    if v&4:c['tcp_rst']+=1
   if p.get('fragment_nonfirst'):c['nonfirst_fragments']+=1
   if frag_flags is not None and frag_flags[0] and not frag_flags[1]:c['ipv4_first_fragment_mf']+=1
   if pr=='udp' and sport in (53,123,161,1900,389,11211,19,3702,10001):c['udp_response_port_hint']+=1
 # Aggregate time bins by UTC origin for comparability, emit only metadata and relative windows.
 if min_ts is None:raise ValueError('no packets')
 minsec=int(min_ts)
 timeline=[]
 for w in WINDOWS:
  rows=defaultdict(Counter)
  for utcsec, cnt in buf.items():
   b=(utcsec-minsec)//w
   rows[b].update(cnt)
  peak=max([r['packets'] for r in rows.values()] or [0])
  peak_wire=max([r['wire_bytes'] for r in rows.values()] or [0])
  hist={}
  for n,c in sorted(rows.items()):
   if not c['packets']:continue
   hist[str(n)]={k:int(v) for k,v in c.items()}
  out={'window_s':w,'bucket_origin_utc_second':minsec, 'observed_buckets':len(rows),
       'peak_packets_per_window':peak, 'peak_record_bytes_per_window':peak_wire,
       'max_occupied_bucket_packets_per_second_equivalent':round(peak/w,3)}
  timeline.append(out)
  # Capture-derived evidence only. Labels, file names, IPs, wall dates excluded.
  with open(output_dir/(path.name+'.'+str(w)+'s.features.jsonl'),'w') as fo:
   for n,c in sorted(rows.items()):
    item={'relative_bucket':n,'window_s':w,'packet_count':c['packets'],'wire_bytes':c['wire_bytes'],
      'tcp_count':c['tcp_packets'],'udp_count':c['udp_packets'],'icmp_count':c['icmp_packets'],
      'gre_count':c['gre_packets'],'esp_count':c['esp_packets'],
      'tcp_syn_noack':c['tcp_syn'],'tcp_synack':c['tcp_synack'],
      'tcp_rst':c['tcp_rst'],'ip_nonfirst_fragments':c['nonfirst_fragments'],
      'udp_response_port_hint':c['udp_response_port_hint'],
      'ipv4_first_fragment_mf':c['ipv4_first_fragment_mf']}
    fo.write(json.dumps(item,separators=(',',':'))+'\n')
 duration=max_ts-min_ts
 summary={'file':path.name,'sha256':sha256(path),'file_bytes':path.stat().st_size,
          'linktype':linktype,'duration_seconds':round(duration,6),'first_capture_utc':min_ts,
          'last_capture_utc':max_ts, 'packet_records':quality['packet_records'],
          'total_wire_bytes_in_records':quality['total_record_wire_bytes'],
          'aggregate_packets_per_second':round(quality['packet_records']/duration,3) if duration>0 else None,
          'aggregate_record_bits_per_second':round(8*quality['total_record_wire_bytes']/duration,3) if duration>0 else None,
          'unique_src_ips':len(srcs),'unique_dst_ips':len(dsts),'unique_directed_5tuples':len(flows),
          'file_order_timestamp_regression_packets':time_regressions,
          'file_order_lag_over_10s':file_order_lag_gt_10,'file_order_lag_over_15s':file_order_lag_gt_15,
          'file_order_max_lag_s':round(maximum_file_order_lag_s,6),
          'protocol_packet_counts':dict(proto),'quality':dict(quality),
          'tcp_flags':dict(flags),
          'top_dst_ports':[{'port':port,'packets':count} for port,count in destports.most_common(5)],
          'top_src_ports':[{'port':port,'packets':count} for port,count in srcports.most_common(5)],
          'windows':timeline, 'processing_wall_s':round(time.monotonic()-started,3)}
 return summary


def main():
 ap=argparse.ArgumentParser();ap.add_argument('--root',default='/mnt/data');ap.add_argument('--output',default='/mnt/data/hfx_ndr_v11_2_real/features');ap.add_argument('--file',action='append'); a=ap.parse_args()
 out=Path(a.output);out.mkdir(parents=True,exist_ok=True)
 results=[]
 for name in a.file or FILES:
  try:
   result=scan(Path(a.root)/name,out)
   results.append(result)
   print(json.dumps({k:result[k] for k in ('file','packet_records','duration_seconds','protocol_packet_counts','file_order_lag_over_10s','file_order_lag_over_15s','processing_wall_s')}),flush=True)
  except Exception as e:
   print(f'FAILED: {name}: {type(e).__name__}: {e}',file=sys.stderr,flush=True)
   results.append({'file':name,'error':str(e)})
 with open(out.parent/'capture_summary.json','w') as f:json.dump(results,f,indent=2)
 with open(out.parent/'capture_summary.csv','w',newline='') as f:
  cols=['file','file_bytes','sha256','linktype','packet_records','duration_seconds',
        'aggregate_packets_per_second','aggregate_record_bits_per_second','unique_src_ips','unique_dst_ips',
        'unique_directed_5tuples','file_order_timestamp_regression_packets','file_order_lag_over_10s','file_order_lag_over_15s',
        'file_order_max_lag_s','tcp_syn_noack','tcp_synack','tcp_rst','nonfirst_fragments','first_fragment_mf','tcp','udp','icmp','icmpv6','gre','esp',
        'peak_packets_1s','peak_packets_5s','peak_packets_10s','peak_packets_60s','peak_packets_600s',
        'top_dst_ports','top_src_ports','error']
  writer=csv.DictWriter(f,fieldnames=cols);writer.writeheader()
  for r in results:
   flags=r.get('tcp_flags',{});proto=r.get('protocol_packet_counts',{});quality=r.get('quality',{})
   row={k:r.get(k) for k in cols};row.update({k:flags.get(k,0) for k in ('tcp_syn_noack','tcp_synack','tcp_rst')})
   row['tcp_syn_noack']=flags.get('syn_noack',0)
   row['nonfirst_fragments']=quality.get('nonfirst_fragments',0)
   row['first_fragment_mf']=quality.get('ipv4_first_fragment_more_flag_set',0)
   row.update({k:proto.get(k,0) for k in ('tcp','udp','icmp','icmpv6','gre','esp')})
   for window in r.get('windows',[]):row['peak_packets_'+str(window['window_s'])+'s']=window['peak_packets_per_window']
   row['top_dst_ports']=json.dumps(r.get('top_dst_ports',[]),separators=(',',':'))
   row['top_src_ports']=json.dumps(r.get('top_src_ports',[]),separators=(',',':'))
   writer.writerow(row)

if __name__=='__main__':main()
