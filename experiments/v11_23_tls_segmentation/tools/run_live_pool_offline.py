"""Read-only PCAP qualification of the V11.18 memory-backed live L7 contract.
Only aggregate counters are emitted. Never interpret filename as an attack label.
"""
import argparse,json,subprocess,time
from pathlib import Path

def run(binfile,pcap,mode,cap=8192,framecap=4096):
    cmd=[str(binfile),'--pcap',str(pcap),'--l7-memory' if mode=='memory' else '--l7',
         '--sort-clock','capture','--reorder-ms','3600000','--slots',str(cap),
         '--shards','4','--frame-slots',str(framecap)]
    now=time.monotonic()
    r=subprocess.run(cmd,capture_output=True,text=True,timeout=90)
    if r.returncode:raise RuntimeError(f'{pcap.name}:{mode}:return={r.returncode},stderr={r.stderr[-300:]}')
    v=json.loads(r.stdout)
    l=v['l7'];f=v.get('frame_pool',{})
    return {'mode':mode,'elapsed_s':round(time.monotonic()-now,3),
            'records':v['recorded'],'track_packets':[t['packets'] for t in v['tracks']],
            'pool_drops':v['pool_drops'],'requests':l['requests'],'responses':l['responses'],
            'paired':l['paired'],'sessions':l['sessions'],'read_errors':l['read_errors'],
            'reference_gaps':l.get('reference_gaps',0),'memory_frame_pool':f,
            'l7_status':l.get('evidence_status')}

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--root',type=Path,default=Path('/mnt/data'))
    ap.add_argument('--out',type=Path,default=Path('reports/v11_18_real_subset.json'))
    ap.add_argument('--bin',type=Path,default=Path('build/ndr_live_pools'))
    args=ap.parse_args()
    names=['CIC-DDoS-2019-WebDDoS.pcap','CIC-DDoS-2019-Benign.pcap','CIC-DDoS-2019-DNS.pcap']
    results=[]
    for name in names:
        f=args.root/name
        if not f.exists():raise FileNotFoundError(f)
        slotcap=32768 if 'Benign' in name else 8192
        a=run(args.bin,f,'file',slotcap)
        b=run(args.bin,f,'memory',slotcap)
        if a['records']!=b['records'] or a['track_packets']!=b['track_packets'] or b['pool_drops']:
            raise AssertionError((name,a,b))
        results.append({'capture':name,'file_reference':a,'in_memory':b,
                        'http_parity':all(a[k]==b[k] for k in ('requests','responses','paired'))})
    out={'qualification':'OFFLINE_PCAP_BACKED_MEMORY_REPLAY_NOT_PHYSICAL_NIC',
         'capture_labels':'NOT_INDEPENDENTLY_QUALIFIED','results':results}
    args.out.parent.mkdir(parents=True,exist_ok=True)
    args.out.write_text(json.dumps(out,indent=2,sort_keys=True)+'\n')
    print(json.dumps({'captures':len(results),'matched_http':[r['http_parity'] for r in results],
                      'memory_reference_gaps':[r['in_memory']['reference_gaps'] for r in results]}))
if __name__=='__main__':main()
