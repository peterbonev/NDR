#!/usr/bin/env python3
"""Read-only real-PCAP accounting test. Never transmits packets."""
import csv, json, pathlib, subprocess, sys, time
root=pathlib.Path(__file__).resolve().parents[1]
raw=pathlib.Path('/mnt/data')
expected={r['file']:int(r['packet_records']) for r in csv.DictReader(open('/mnt/data/hfx_ndr_v11_2_real/capture_summary.csv'))}
if len(expected)!=15:raise SystemExit('unexpected corpus cardinality')
rows=[]
for name,count in expected.items():
    p=(root/'scratch'/name[:-3]) if name.endswith('.gz') else (raw/name)
    t=time.perf_counter()
    run=subprocess.run([str(root/'build/ndr_live_pools'),'--pcap',str(p),'--slots','131072','--reorder-ms','0','--shards','2'],capture_output=True,text=True,timeout=60)
    if not run.stdout:
        print(name,run.stderr[:700],file=sys.stderr)
        raise SystemExit('missing output')
    data=json.loads(run.stdout)
    record={'file':name,'expected':count,'recorded':data['recorded'],'track_0':data['tracks'][0]['packets'], 'track_5ms':data['tracks'][1]['packets'],'regressions_0ms':data['tracks'][0]['out_of_order'],'regressions_5ms':data['tracks'][1]['out_of_order'],'pool_drops':data['pool_drops'],'capture_errors':data['capture_errors'],'wall_elapsed_seconds':round(time.perf_counter()-t,4),'test_pass':run.returncode==0 and data['recorded']==count and data['tracks'][0]['packets']==count and data['tracks'][1]['packets']==count}
    rows.append(record)
    print(name,record['recorded'],record['test_pass'],record['wall_elapsed_seconds'],flush=True)
    if not record['test_pass']:print('failure:',run.stderr,record,file=sys.stderr)
(root/'reports'/'real_corpus_15.json').write_text(json.dumps({'experiment':'concurrent metadata pipeline, diagnostic 0/5ms watermark (NOT 10/15s live qualification)','captured_packets':sum(x['recorded'] for x in rows),'all_pass':all(x['test_pass'] for x in rows),'results':rows},indent=2)+'\n')
print('all_pass',all(x['test_pass'] for x in rows),'total',sum(x['recorded'] for x in rows))
if not all(x['test_pass'] for x in rows):sys.exit(1)
