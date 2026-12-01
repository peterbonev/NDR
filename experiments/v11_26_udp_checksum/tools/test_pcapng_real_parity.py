#!/usr/bin/env python3
"""Wrap existing real classic PCAP bytes in synthetic PCAPNG sections, convert back,
then compare sorted L7 facts; this is format validation, NOT an independent PCAPNG source.
No capture payload is included in the exported JSON report.
"""
import argparse,json,struct,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]

def block(kind,payload):
    n=len(payload)+12
    if n%4:raise ValueError(n)
    return struct.pack('<II',kind,n)+payload+struct.pack('<I',n)

def repack(path,output):
    data=path.read_bytes()
    if len(data)<24 or data[:4] != b'\xd4\xc3\xb2\xa1':raise RuntimeError('requires classic little-endian microsecond PCAP')
    magic,major,minor,zone,accuracy,snaplen,linktype=struct.unpack_from('<IHHIIII',data)
    assert (major,minor)==(2,4)
    pos=24;packets=0
    with output.open('wb') as f:
        f.write(block(0x0a0d0d0a,struct.pack('<IHHq',0x1a2b3c4d,1,0,-1)))
        f.write(block(1,struct.pack('<HHI',linktype,0,snaplen)))
        while pos<len(data):
            if len(data)-pos<16:raise ValueError('truncated record header')
            sec,usec,cap,wire=struct.unpack_from('<IIII',data,pos);pos+=16
            if cap>len(data)-pos or cap>wire or usec>=1000000:raise ValueError('bad record')
            payload=data[pos:pos+cap];pos+=cap
            ticks=sec*1000000+usec
            header=struct.pack('<IIIII',0,(ticks>>32)&0xffffffff,ticks&0xffffffff,cap,wire)
            f.write(block(6,header+payload+b'\0'*((-cap)%4)))
            packets+=1
    return packets

def run(binfile,path):
    cmd=[str(binfile),'--pcap',str(path),'--l7','--sort-clock','capture','--reorder-ms','3600000','--slots','65536','--shards','4']
    p=subprocess.run(cmd,capture_output=True,text=True,timeout=90)
    if p.returncode:raise RuntimeError(p.stderr[-500:])
    v=json.loads(p.stdout);l=v['l7']
    return {'records':v['recorded'],'track_packets':[t['packets'] for t in v['tracks']],
            'http_requests':l['requests'],'http_responses':l['responses'],
            'http_pairs':l['paired'],'tcp_sessions':l['sessions'],
            'frag_complete':l['fragment_reassembly']['completed_tcp_datagrams'],
            'read_errors':l['read_errors'],'metadata_drops':v['pool_drops'],
            'tls_client_hellos':l['tls_metadata']['client_hellos'],
            'tls_server_hellos':l['tls_metadata']['server_hellos'],
            'tls_encrypted_records':l['tls_metadata']['encrypted_records'],
            'tls_sni_present':l['tls_metadata']['sni_present'],
            'tls_alpn_present':l['tls_metadata']['alpn_present']}

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--root',type=Path,default=Path('/mnt/data'))
    ap.add_argument('--out',type=Path,default=ROOT/'reports/v11_19_pcapng_real_parity.json')
    a=ap.parse_args()
    names=['CIC-DDoS-2019-WebDDoS.pcap','CIC-DDoS-2019-DNS.pcap','CIC-DDoS-2019-Benign.pcap']
    binfile=ROOT/'build/ndr_live_pools';converter=ROOT/'build/ndr_pcapng_convert';rows=[]
    with tempfile.TemporaryDirectory() as td:
        for name in names:
            source=a.root/name;wrapped=Path(td)/(name+'.ng');unwrapped=Path(td)/(name+'.new.pcap')
            n=repack(source,wrapped)
            p=subprocess.run([str(converter),str(wrapped),str(unwrapped)],capture_output=True,text=True,timeout=40)
            if p.returncode:raise RuntimeError('converter failed '+p.stderr)
            original=run(binfile,source);reconverted=run(binfile,unwrapped)
            if original!=reconverted or original['records']!=n:raise AssertionError((name,original,reconverted,n))
            rows.append({'capture':name,'packet_records':n,'converted_equal':True,'metrics':reconverted})
    out={'status':'OFFLINE_PCAPNG_REPACK_PARITY_PASS','independent_original_pcapng_corpus':False,
         'format_coverage':'PCAPNG_SHB_IDB_EPB_TIMESTAMPED_CLASSIC_NANO_CONVERSION',
         'original_source':'previously supplied classic PCAP; synthetic PCAPNG wrapper',
         'results':rows}
    a.out.parent.mkdir(parents=True,exist_ok=True);a.out.write_text(json.dumps(out,indent=2,sort_keys=True)+'\n')
    print(json.dumps({'captures':len(rows),'packets':sum(r['packet_records'] for r in rows)}))
if __name__=='__main__':main()
