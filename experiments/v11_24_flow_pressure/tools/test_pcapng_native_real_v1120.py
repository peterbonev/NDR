#!/usr/bin/env python3
"""Direct native PCAPNG vs original classic PCAP using known real payload bytes.
This does not constitute a native third-party PCAPNG-source qualification.
"""
import argparse,json,subprocess,tempfile
from pathlib import Path
from test_pcapng_real_parity import repack,run

def main():
    p=argparse.ArgumentParser();p.add_argument('--root',type=Path,default=Path('/mnt/data'))
    p.add_argument('--out',type=Path,default=Path(__file__).resolve().parents[1]/'reports/native_pcapng_real_v11_20.json')
    a=p.parse_args();binary=Path(__file__).resolve().parents[1]/'build/ndr_live_pools'
    names=['CIC-DDoS-2019-WebDDoS.pcap','CIC-DDoS-2019-DNS.pcap','CIC-DDoS-2019-Benign.pcap']
    rows=[]
    with tempfile.TemporaryDirectory() as td:
        for name in names:
            src=a.root/name;ng=Path(td)/(name+'.pcapng')
            count=repack(src,ng)
            original=run(binary,src);direct=run(binary,ng)
            if original!=direct or count!=direct['records']:
                raise AssertionError((name,original,direct))
            rows.append({'capture':name,'packet_records':count,'native_direct_equal':True,'metrics':direct})
    v={'status':'NATIVE_PCAPNG_REAL_PAYLOAD_PARITY_PASS','independent_original_pcapng_source':False,
       'cases':rows,'total_packets':sum(x['packet_records'] for x in rows)}
    a.out.parent.mkdir(parents=True,exist_ok=True)
    a.out.write_text(json.dumps(v,indent=2,sort_keys=True)+'\n')
    print(json.dumps({'captures':len(rows),'packets':v['total_packets']}))
if __name__=='__main__':main()
