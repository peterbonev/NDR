#!/usr/bin/env python3
"""Read-only PCAP reassembly regression. Gzip files are decompressed to private temporary PCAPs."""
import argparse,gzip,json,os,subprocess,tempfile,time
from pathlib import Path
FILES=[
'CIC-DDoS-2019-Benign.pcap','CIC-DDoS-2019-DNS.pcap','CIC-DDoS-2019-SynFlood.pcap',
'CIC-DDoS-2019-UDPLag.pcap','CIC-DDoS-2019-WebDDoS.pcap',
'amp.TCP.reflection.SYNACK.pcap','amp.UDP.DNSANY.pcap','amp.UDP.memcached.ntp.cldap.pcap',
'amp.UDP.snmp.src161.pcapng','ddostrace.20070804_134936.pcap.gz',
'ddostrace.20070804_135436.pcap.gz','ddostrace.20070804_135936.pcap.gz',
'pkt.ICMP.largeempty.pcap','pkt.TCP.synflood.spoofed.pcap','pkt.UDP.fragmented.pcap']

def main():
    p=argparse.ArgumentParser();p.add_argument('--root',default='/mnt/data');p.add_argument('--bin',default='build/ndr_live_pools');p.add_argument('--output',default='reports/v11_17_corpus.json');p.add_argument('--slots',type=int,default=262144);p.add_argument('--reorder-ms',type=int,default=3600000)
    a=p.parse_args();root=Path(a.root);exe=Path(a.bin).resolve()
    results=[];totals={'source_records':0,'sorted_track0':0,'sorted_track1':0,'pool_drops':0,'tcp_packets':0,'sessions':0,'requests':0,'responses':0,'paired':0,'http_ambiguous':0,'ip_fragments_hold':0,'session_overflows':0,'flow_overflows':0,'tcp_frag_completed':0,'frag_incomplete':0,'frag_conflicts':0,'http_events':0,'http_event_overflow':0,'control_only_tcp':0,'tls_client_hellos':0,'tls_server_hellos':0,'tls_encrypted_records':0,'tls_malformed_hold':0,'tls_partial_hold':0}
    with tempfile.TemporaryDirectory(prefix='hfx_l7_decompressed_') as td:
        for name in FILES:
            path=root/name
            if not path.is_file():raise RuntimeError('missing real capture '+str(path))
            temporary=Path(td)/name.removesuffix('.gz')
            if name.endswith('.gz'):
                with gzip.open(path,'rb') as fi,temporary.open('wb') as fo:
                    while True:
                        buf=fi.read(1048576)
                        if not buf:break
                        fo.write(buf)
                active=temporary
            else:active=path
            t=time.monotonic()
            cmd=[str(exe),'--pcap',str(active),'--l7','--sort-clock','capture',
                 '--reorder-ms',str(a.reorder_ms),'--slots',str(a.slots),'--shards','4']
            proc=subprocess.run(cmd,capture_output=True,text=True,timeout=100)
            if not proc.stdout:
                raise RuntimeError(f'{name}: process did not emit JSON: {proc.returncode} {proc.stderr[-500:]}')
            report=json.loads(proc.stdout);l=report['l7'];n=report['recorded']
            row={'capture':name,'rc':proc.returncode,'seconds':round(time.monotonic()-t,3),'source_records':n,
                 'sorted_track0':report['tracks'][0]['packets'],'sorted_track1':report['tracks'][1]['packets'],
                 'pool_drops':report['pool_drops'],
                 'tcp_packets':l['tcp_packets'],'sessions':l['sessions'],'requests':l['requests'],
                 'responses':l['responses'],'paired':l['paired'],'http_ambiguous':l['ambiguous'],
                 'ip_fragments_hold':l['fragments_hold'],'session_overflows':l['overflows'],'flow_overflows':l['flow_overflows'],
                 'tcp_frag_completed':l['fragment_reassembly']['completed_tcp_datagrams'],
                 'frag_incomplete':l['fragment_reassembly']['incomplete_datagrams'],
                 'frag_conflicts':l['fragment_reassembly']['conflicting_fragments'],
                 'http_events':l['http_events'],'http_event_overflow':l['http_event_overflow'],
                 'control_only_tcp':l['control_only_tcp'],
                 'tls_client_hellos':l['tls_metadata']['client_hellos'],
                 'tls_server_hellos':l['tls_metadata']['server_hellos'],
                 'tls_encrypted_records':l['tls_metadata']['encrypted_records'],
                 'tls_malformed_hold':l['tls_metadata']['malformed_hold'],
                 'tls_partial_hold':l['tls_metadata']['partial_hold']}
            results.append(row)
            for k in totals:totals[k]+=row[k]
            print(name,n,'drops',row['pool_drops'],'tcp',row['tcp_packets'],'sessions',row['sessions'],'requests',row['requests'],'responses',row['responses'],'rc',proc.returncode,flush=True)
            if proc.returncode!=0 or n!=row['sorted_track0'] or n!=row['sorted_track1']:
                raise RuntimeError(f'accounting failure {name}: {row}')
    out={'status':'OFFLINE_L7_ACCOUNTING_COMPLETE','type':'descriptive_observations_not_labels','total':totals,'results':results,
         'qualification_ordering':'offline_capture_clock_long_watermark_not_live_latency',
         'limitations':['classical PCAP not PCAPNG binary','TCP IPv4/IPv6 fragment assemblies are bounded and non-overlapping; incomplete/collision cases HOLD','UDP fragments are counted not reassembled for application parsing','TLS ClientHello/ServerHello metadata is bounded; TLS application records remain encrypted and opaque; HTTP2/HTTP3 not decoded','live full-frame memory reference reader built but physical NIC not qualified', 'bounded hash pools may saturate']}
    target=Path(a.output);target.parent.mkdir(parents=True,exist_ok=True);target.write_text(json.dumps(out,indent=2,sort_keys=True)+'\n')
    print('TOTAL',json.dumps(totals,sort_keys=True))
if __name__=='__main__':main()
