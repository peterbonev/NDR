#!/usr/bin/env python3
"""Read-only PCAP re-evaluation; no network sockets or replay."""
import argparse, csv, gzip, json, subprocess, sys
from pathlib import Path

def run(binfile, f, vector, threshold, max_scopes=2048):
    cmd=[str(binfile),'-' if str(f).endswith('.gz') else str(f),'--max-scopes',str(max_scopes),'--top','0','--id',f.name]
    if threshold:
        cmd+=['--test-alarm-pps',str(threshold),'--test-vector',vector,'--recover-s','5']
    if str(f).endswith('.gz'):
        with gzip.open(f,'rb') as stream:
            r=subprocess.run(cmd,input=stream.read(),stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=False)
    else:
        r=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=False)
    if r.returncode:raise RuntimeError(f'{f.name}: {r.stderr[:300].decode(errors="replace")}')
    return json.loads(r.stdout)

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--root',default='/mnt/data');ap.add_argument('--out',default='reports');ap.add_argument('--bin',default='build/ndr_stage1_lifecycle');a=ap.parse_args()
    root=Path(a.root);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
    binfile=Path(a.bin).resolve()
    old=json.loads((root/'ndr_v11_4/reports/service_results_v11_4.json').read_text())
    sample={x['source']:x for x in old}
    profile={'pkt.TCP.synflood.spoofed.pcap':('g02',1000),
             'amp.UDP.DNSANY.pcap':('g04',1000),
             'amp.UDP.memcached.ntp.cldap.pcap':('g04',1000),
             'amp.UDP.snmp.src161.pcapng':('g04',1000),
             'amp.TCP.reflection.SYNACK.pcap':('g04',1000),
             'pkt.ICMP.largeempty.pcap':('g01',500),
             'CIC-DDoS-2019-Benign.pcap':('g01',500),
             'CIC-DDoS-2019-SynFlood.pcap':('g02',500)}
    rows=[];full=[]
    fields=['records','parsed','wire_bytes']
    for name,b in sample.items():
        f=root/name
        assert f.is_file(),f
        vector,threshold=profile.get(name,('g01',0))
        obj=run(binfile,f,vector,threshold)
        for k in fields:
            assert obj[k]==b[k],(name,k,obj[k],b[k])
        for k in ['non_ip','malformed_or_unsupported','cap_truncated','missing_l4_ports']:
            assert obj['capture_quality'][k]==b['capture_quality'][k],(name,k,obj['capture_quality'][k],b['capture_quality'][k])
        lc=obj['high_speed_lifecycle'];qual=obj['scope_quality'];full.append(obj)
        rows.append(dict(capture=name,vector=vector,probe_pps=threshold,
                         packets=obj['records'],parsed=obj['parsed'],episodes=lc['episodes'],
                         header_only=lc['header_only_frames'],bytes_skipped=lc['payload_bytes_skipped'],
                         full_frames=lc['full_frames'],overflow_service=qual['overflow_service'],
                         overflow_protocol=qual['overflow_protocol'],
                         peak_ep_pps=max([e['peak_pps'] for e in lc['events']],default=0),
                         end_open=sum(e['end_type']=='OPEN_AT_EOF' for e in lc['events'])))
    with (out/'v11_5_validation.csv').open('w',newline='') as h:
        writer=csv.DictWriter(h,fieldnames=list(rows[0]));writer.writeheader();writer.writerows(rows)
    (out/'v11_5_validation.json').write_text(json.dumps(rows,indent=2)+'\n')
    (out/'v11_5_complete_observations.json').write_text(json.dumps(full,indent=2)+'\n')
    print(json.dumps({'captures':len(rows),'packets':sum(x['packets'] for x in rows),
    'experimental_episodes':sum(x['episodes'] for x in rows),'header_only_packets':sum(x['header_only'] for x in rows),
    'skipped_payload_bytes':sum(x['bytes_skipped'] for x in rows),
    'crosschecks':'PASS'},indent=2))
if __name__=='__main__':main()
