#!/usr/bin/env python3
"""Offline-only: real file scans with locally built C11 binary, no packet replay."""
import argparse, csv, gzip, hashlib, json, subprocess, sys, time
from pathlib import Path
FILES=(
 'CIC-DDoS-2019-Benign.pcap','CIC-DDoS-2019-SynFlood.pcap',
 'CIC-DDoS-2019-DNS.pcap','CIC-DDoS-2019-UDPLag.pcap',
 'CIC-DDoS-2019-WebDDoS.pcap','pkt.TCP.synflood.spoofed.pcap',
 'amp.TCP.reflection.SYNACK.pcap','amp.UDP.DNSANY.pcap',
 'amp.UDP.memcached.ntp.cldap.pcap','amp.UDP.snmp.src161.pcapng',
 'pkt.ICMP.largeempty.pcap','pkt.UDP.fragmented.pcap',
 'ddostrace.20070804_134936.pcap.gz','ddostrace.20070804_135436.pcap.gz',
 'ddostrace.20070804_135936.pcap.gz')

def sha256(p):
 h=hashlib.sha256()
 with open(p,'rb') as f:
  for b in iter(lambda:f.read(1<<20),b''):h.update(b)
 return h.hexdigest()

def run(binfile,p):
 t=time.monotonic()
 if p.name.endswith('.gz'):
  with subprocess.Popen(['gzip','-cd',str(p)],stdout=subprocess.PIPE,stderr=subprocess.PIPE) as unzip:
   assert unzip.stdout is not None
   cmd=subprocess.run([str(binfile),'-',p.name],stdin=unzip.stdout,capture_output=True,text=True)
   unzip.stdout.close()
   uz_err=unzip.stderr.read() if unzip.stderr else b''
   unzip.wait()
   if unzip.returncode:raise ValueError(f'decompression failed: {uz_err[:200]!r}')
 else:cmd=subprocess.run([str(binfile),str(p),p.name],capture_output=True,text=True)
 if cmd.returncode:raise ValueError(f'C11 parser failed: {cmd.stderr[:400]}')
 r=json.loads(cmd.stdout);r['elapsed_wall_s']=round(time.monotonic()-t,4)
 r['sha256_compressed_or_raw']=sha256(p)
 return r

def main():
 ap=argparse.ArgumentParser();ap.add_argument('--root',default='/mnt/data');ap.add_argument('--output',default='/mnt/data/ndr_v11_3/reports');a=ap.parse_args()
 out=Path(a.output);out.mkdir(parents=True,exist_ok=True)
 binfile=Path(__file__).resolve().parents[1]/'build/ndr_stage1'
 prev_path=Path('/mnt/data/hfx_ndr_v11_2_real/capture_summary.json')
 prev={x['file']:x for x in json.loads(prev_path.read_text())} if prev_path.exists() else {}
 rows=[]; diffs=[]
 for name in FILES:
  p=Path(a.root)/name
  if not p.is_file():raise FileNotFoundError(p)
  r=run(binfile,p);rows.append(r)
  old=prev.get(name,{})
  compare={'file':name,'record_match':old.get('packet_records')==r['records'],
           'parsed_old':old.get('quality',{}).get('parsed_l3'), 'parsed_c11':r['parsed'],
           'syn_old':old.get('tcp_flags',{}).get('syn_noack'), 'syn_c11':r['tcp_flags']['syn_noack'],
           'wire_old':old.get('quality',{}).get('total_record_wire_bytes'), 'wire_c11_parsed':r['wire_bytes_parsed_l3'], 'wire_c11_all':r['wire_bytes']}
  diffs.append(compare)
  print(f"{name:43} {r['records']:7,d} records, {r['parsed']:7,d} L3, {r['elapsed_wall_s']:6.3f}s | candidates {r['candidate_flags']}",flush=True)
 (out/'v11_3_native_results.json').write_text(json.dumps(rows,indent=2)+'\n')
 (out/'v11_3_crosscheck.json').write_text(json.dumps(diffs,indent=2)+'\n')
 with (out/'v11_3_summary.csv').open('w',newline='') as f:
  fields=['file','records','parsed','duration_s','peak_1s_packets','peak_60s_packets','peak_600s_packets','syn_noack','synack','handshake_observed','handshake_pending','sessions_bidir','responses_by_source_port','first_mf','nonfirst','late10','late15','g01_candidate','g02_candidate','g04_candidate','g04_synack_candidate','elapsed_wall_s','ssm_admission','sha256']
  w=csv.DictWriter(f,fieldnames=fields);w.writeheader()
  for r in rows:
   peak={e['seconds']:e['packets'] for e in r['rolling_peaks']};c=r['candidate_flags'];q=r['capture_quality'];s=r['sessions']
   w.writerow({'file':r['source'],'records':r['records'],'parsed':r['parsed'],'duration_s':r['duration_s'],
    'peak_1s_packets':peak[1],'peak_60s_packets':peak[60],'peak_600s_packets':peak[600],
    'syn_noack':r['tcp_flags']['syn_noack'],'synack':r['tcp_flags']['synack'],
    'handshake_observed':s['observed_handshake_complete'],'handshake_pending':s['observed_handshake_pending'],
    'sessions_bidir':s['bidirectional'],'responses_by_source_port':r['responses_by_source_port_hint'],
    'first_mf':q['first_mf'],'nonfirst':q['nonfirst_fragments'],
    'late10':r['file_order_watermarks']['late10'],'late15':r['file_order_watermarks']['late15'],
    'g01_candidate':c['g01_high_1s_packet_rate'],'g02_candidate':c['g02_syn_dominance'],
    'g04_candidate':c['g04_response_port_dominance'],'g04_synack_candidate':c['g04_synack_dominance'],'elapsed_wall_s':r['elapsed_wall_s'],
    'ssm_admission':r['ssm_admission'],'sha256':r['sha256_compressed_or_raw']})
 assert len(rows)==15
 assert all(d['record_match'] for d in diffs), 'record count mismatch'
 assert all(d['wire_old']==d['wire_c11_parsed'] for d in diffs), 'wire bytes mismatch'
 assert all(r['ssm_admission']=='HOLD' for r in rows)
 print('C11 records and wire lengths cross-check: PASS 15/15')

if __name__=='__main__':main()
