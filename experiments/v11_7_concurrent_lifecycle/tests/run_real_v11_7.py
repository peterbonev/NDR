#!/usr/bin/env python3
"""Read-only PCAP benchmark. Rate alarms are uncalibrated evidence triggers."""
from pathlib import Path
import csv, gzip, json, subprocess, time, sys
ROOT=Path(__file__).resolve().parents[1]
BIN=ROOT/'build/ndr_live_pools'
DATA=Path('/mnt/data')
EXPECT=DATA/'hfx_ndr_v11_2_real/capture_summary.csv'
rows=[]
for src in csv.DictReader(EXPECT.open()):
    f=src['file'];input_file=DATA/f
    if f.endswith('.gz'):
        input_file=ROOT/'scratch'/f[:-3]
        input_file.parent.mkdir(exist_ok=True)
        if not input_file.exists():
            with gzip.open(DATA/f,'rb') as rd, input_file.open('wb') as wr:
                while b:=rd.read(1024*1024):wr.write(b)
    t=time.perf_counter()
    args=[str(BIN),'--pcap',str(input_file),'--slots','262144','--shards','2',
          '--reorder-ms','0','--rate-clock','capture','--test-alarm-pps','1000','--recover-s','5']
    p=subprocess.run(args,capture_output=True,text=True,timeout=120)
    if not p.stdout:raise RuntimeError(f+' missing output: '+p.stderr[:500])
    r=json.loads(p.stdout);m=r['attack_monitor']
    row={'capture':f,'expected':int(src['packet_records']),'observed':r['recorded'],
        'track_0ms':r['tracks'][0]['packets'],'track_5ms':r['tracks'][1]['packets'],
        'source_bytes_fetched':m['source_bytes_fetched'],'source_bytes_skipped':m['source_bytes_skipped'],
        'header_only_packets':m['header_only_packets'],'normal_packets':m['normal_packets'],
        'alarm_openings':m['alarm_openings'],'recoveries':m['recoveries'],
        'scopes':m['allocated_scopes'],'scope_overflows':m['scope_overflows'],
        'registration_races':m['scope_registration_races'],
        'pool_drops':r['pool_drops'],'capture_errors':r['capture_errors'],
        'wall_seconds':round(time.perf_counter()-t,3),
        'pass':p.returncode==0 and all(r['recorded']==n for n in (r['tracks'][0]['packets'],r['tracks'][1]['packets'],int(src['packet_records']))) and m['normal_packets']+m['header_only_packets']==r['recorded'] and m['source_bytes_fetched']+m['source_bytes_skipped']==int(src['file_bytes'])-24-16*r['recorded'] if not f.endswith('.gz') else p.returncode==0 and r['recorded']==int(src['packet_records']) and r['pool_drops']==0}
    # The original PCAP may have a compressed file-size in the V11.2 source manifest.
    if f.endswith('.gz'):
        row['pass']=p.returncode==0 and row['observed']==row['expected'] and row['pool_drops']==0
    rows.append(row)
    print(f, 'ok=',row['pass'],'headers=',row['header_only_packets'],'alarm=',row['alarm_openings'],'drops=',row['pool_drops'],flush=True)
    if not row['pass']:print('details',row,p.stderr[:1000],file=sys.stderr)
out={'experiment':'V11.7 offline experimental scope monitor; not calibrated detection',
     'threshold_pps':1000,'rate_clock':'original_pcap_timestamp',
     'watermarks_ms':[0,5],
     'captures':len(rows),'expected_packet_total':sum(r['expected'] for r in rows),
     'observed_packet_total':sum(r['observed'] for r in rows),
     'all_pass':all(r['pass'] for r in rows),'records':rows}
(ROOT/'reports'/'real_corpus_15_v11_7.json').write_text(json.dumps(out,indent=2)+'\n')
print('TOTAL',out['observed_packet_total'],'OK',out['all_pass'],flush=True)
if not out['all_pass']:sys.exit(1)
