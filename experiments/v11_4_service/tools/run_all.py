#!/usr/bin/env python3
"""Read-only local PCAP corpus runner. No network calls, payload publication, or alerts."""
import argparse, csv, gzip, hashlib, io, json, os, subprocess, sys, time, zipfile
from pathlib import Path
HERE=Path(__file__).resolve().parents[1]
BIN=HERE/'build/ndr_stage1_service'
SOURCES=[
'CIC-DDoS-2019-Benign.pcap','CIC-DDoS-2019-DNS.pcap',
'CIC-DDoS-2019-SynFlood.pcap','CIC-DDoS-2019-UDPLag.pcap',
'CIC-DDoS-2019-WebDDoS.pcap','amp.TCP.reflection.SYNACK.pcap',
'amp.UDP.DNSANY.pcap','amp.UDP.memcached.ntp.cldap.pcap',
'amp.UDP.snmp.src161.pcapng','pkt.ICMP.largeempty.pcap',
'pkt.TCP.synflood.spoofed.pcap','pkt.UDP.fragmented.pcap',
'ddostrace.20070804_134936.pcap.gz','ddostrace.20070804_135436.pcap.gz',
'ddostrace.20070804_135936.pcap.gz']

def sha256(path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda:f.read(1<<20),b''):h.update(chunk)
    return h.hexdigest()

def decoded(path):
    if path.suffix=='.gz':
        with gzip.open(path,'rb') as f:return f.read()
    return path.read_bytes()

def scanner(data,name,scopes=2048,top=12):
    start=time.monotonic()
    cmd=[str(BIN),'-','--id',name,'--max-scopes',str(scopes),'--top',str(top)]
    run=subprocess.run(cmd,input=data,capture_output=True,timeout=60)
    if run.returncode:raise RuntimeError(f'{name} failed: {run.stderr.decode(errors="replace")[:900]}')
    out=json.loads(run.stdout)
    out['elapsed_s']=round(time.monotonic()-start,5)
    return out

def reference():
    local=HERE.parent/'v11_3_native/reports/v11_3_native_results.json'
    if local.is_file():
        rows=json.loads(local.read_text())
    else:
        archive=HERE.parent/'hfx_ndr_v11_3_native_qualification.zip'
        if not archive.is_file():
            raise RuntimeError('V11.3 reference missing: use a repository checkout with experiments/v11_3_native')
        with zipfile.ZipFile(archive) as f:
            rows=json.loads(f.read('v11_3_native/reports/v11_3_native_results.json'))
    return {r['source']:r for r in rows}

def extract_summary(r):
    sc=r['scopes']
    kinds={k:sum(s['accepted_15']['packets'] for s in sc if s['kind']==k) for k in ('host','service','reflection_channel')}
    best={}
    for kind in ('host','service','reflection_channel'):
        arr=[s for s in sc if s['kind']==kind]
        if arr:
            h=max(arr,key=lambda s:s['peaks']['15s'][0]['metric']['packets'])
            best[kind]={'port':h['port'],'proto':h['proto'],'peak_1s':h['peaks']['15s'][0]['metric']['packets'],
              'peak_syn_1s':h['peaks']['15s'][0]['metric']['syn'],'peak_response_1s':h['peaks']['15s'][0]['metric']['response_hints']}
    q=r['scope_quality']
    return {'file':r['source'],'records':r['records'],'scopes':q['count'],
      'capacity_overflow':sum(q['overflow_'+k] for k in ('host','service','reflection')),
      'retired_scopes':q['retired_scopes'], 'active_scope_counts':kinds,
      'peak_observed':best,'late10':r['watermark_file_order']['late10_us'],
      'late15':r['watermark_file_order']['late15_us'],'elapsed_s':r['elapsed_s']}

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--root',type=Path,required=True)
    ap.add_argument('--out',type=Path,default=HERE/'reports');ap.add_argument('--max-scopes',type=int,default=2048)
    args=ap.parse_args()
    args.out.mkdir(exist_ok=True,parents=True)
    baseline=reference()
    results=[];summaries=[];cross=[]
    for name in SOURCES:
        path=args.root/name
        if not path.is_file():raise RuntimeError(f'missing input {path}')
        raw=decoded(path)
        r=scanner(raw,name,args.max_scopes)
        old=baseline[name]
        fields=['records','parsed','wire_bytes']
        verified={k:r[k]==old[k] for k in fields}
        verified.update({k:r['capture_quality'][k]==old['capture_quality'][k]
                         for k in ('non_ip','malformed_or_unsupported','cap_truncated','ip_truncated','missing_l4_ports')})
        if not all(verified.values()):raise RuntimeError('baseline mismatch '+name+' '+str(verified))
        cross.append({'source':name,'sha256':sha256(path),'matches_v11_3':verified})
        results.append(r);summaries.append(extract_summary(r))
        print(f'{name}: records={r["records"]:,}, scopes={r["scope_quality"]["count"]}, '
              f'overflow={summaries[-1]["capacity_overflow"]}, recycled={summaries[-1]["retired_scopes"]}',flush=True)
    # Stitch contiguous CAIDA captures in arrival order, preserving original timestamps.
    caida=[decoded(args.root/n) for n in SOURCES[-3:]]
    for data in caida[1:]:
        if data[:24]!=caida[0][:24]:raise RuntimeError('CAIDA global PCAP headers differ; cannot stitch')
    joined=caida[0]+b''.join(d[24:] for d in caida[1:])
    stitched=scanner(joined,'caida_3_files_stitched',args.max_scopes)
    if stitched['records']!=sum(r['records'] for r in results[-3:]):raise RuntimeError('stitched records mismatch')
    (args.out/'service_results_v11_4.json').write_text(json.dumps(results,indent=2)+'\n')
    (args.out/'crosscheck_v11_4.json').write_text(json.dumps(cross,indent=2)+'\n')
    (args.out/'summary_v11_4.json').write_text(json.dumps(summaries,indent=2)+'\n')
    (args.out/'caida_stitched_v11_4.json').write_text(json.dumps(stitched,indent=2)+'\n')
    with (args.out/'summary_v11_4.csv').open('w',newline='') as f:
        w=csv.writer(f);w.writerow(['file','records','scopes','overflow','retired','peak_host_1s','peak_service_1s','peak_reflection_1s','late_10s','late_15s','elapsed_s'])
        for x in summaries:
            p=x['peak_observed'];w.writerow([x['file'],x['records'],x['scopes'],x['capacity_overflow'],x['retired_scopes'],
                *[p.get(kind,{}).get('peak_1s',0) for kind in ('host','service','reflection_channel')],
                x['late10'],x['late15'],x['elapsed_s']])
    print('CAIDA stitched:',stitched['records'],'scopes',stitched['scope_quality'],flush=True)

if __name__=='__main__':main()
