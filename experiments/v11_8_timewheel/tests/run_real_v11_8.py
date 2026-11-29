#!/usr/bin/env python3
"""Read-only qualification of sparse time directory against V11.2 counts.
This does not train a model, establish ground truth, or replay network traffic.
"""
from pathlib import Path
import csv, gzip, json, subprocess, time, sys
ROOT=Path(__file__).resolve().parents[1]
BIN=ROOT/'build/ndr_live_pools'
DATA=Path('/mnt/data')
EXPECT=DATA/'hfx_ndr_v11_2_real/capture_summary.csv'
rows=[]
for src in csv.DictReader(EXPECT.open()):
    filename=src['file']; input_file=DATA/filename
    if filename.endswith('.gz'):
        input_file=ROOT/'scratch'/filename[:-3]
        input_file.parent.mkdir(exist_ok=True)
        if not input_file.exists():
            with gzip.open(DATA/filename,'rb') as rd, input_file.open('wb') as wr:
                while block:=rd.read(1024*1024):wr.write(block)
    t=time.perf_counter()
    args=[str(BIN),'--pcap',str(input_file),'--slots','262144','--shards','2',
          '--reorder-ms','0','--rate-clock','capture','--test-alarm-pps','1000','--recover-s','5']
    p=subprocess.run(args,capture_output=True,text=True,timeout=120)
    if not p.stdout:raise RuntimeError(f'{filename}: missing output: {p.stderr[:500]}')
    r=json.loads(p.stdout);m=r['attack_monitor'];d=r['time_directory'];count=int(src['packet_records'])
    row={'capture':filename,'expected':count,'observed':r['recorded'],
        'track_0ms':r['tracks'][0]['packets'],'track_5ms':r['tracks'][1]['packets'],
        'out_of_order_0ms':r['tracks'][0]['out_of_order'],
        'out_of_order_5ms':r['tracks'][1]['out_of_order'],
        'time_bucket_assignments':d['assigned'],'time_bucket_reuses':d['bucket_reuses'],
        'time_bucket_fallbacks':d['fallback_assignments'],
        'word_bitmap_scans':r['pool_bitmap_words_scanned'],
        'sparse_word_reads':d['slot_words_scanned'],
        'summary_word_reads':d['summary_words_scanned'],
        'header_only_packets':m['header_only_packets'],
        'source_bytes_skipped':m['source_bytes_skipped'],
        'alarms_experimental':m['alarm_openings'],
        'monitor_scope_overflows':m['scope_overflows'],
        'pool_drops':r['pool_drops'],'capture_errors':r['capture_errors'],
        'elapsed_seconds_uncontrolled':round(time.perf_counter()-t,4)}
    row['pass']=(p.returncode==0 and r['pool_drops']==0 and r['capture_errors']==0 and all(
        x==count for x in (row['observed'],row['track_0ms'],row['track_5ms'])) and
        d['assigned']+d['fallback_assignments']==r['recorded'] and
        m['normal_packets']+m['header_only_packets']==r['recorded'])
    rows.append(row)
    print(filename, 'PASS' if row['pass'] else 'FAIL',f'{count:,}',f"indexed={d['assigned']:,}",flush=True)
    if not row['pass']:print(p.stderr[:1000],file=sys.stderr)
res={'experiment':'V11.8 sparse 64-second receive-time wheel, two watermark tracks, experimental alarm only',
     'ordering_clock':'host_receive_monotonic_ns',
     'watermarks_test_ms':[0,5],
     'requested_production_default_ms':[10000,15000],
     'source_ground_truth':'NOT_PROVIDED',
     'captures':len(rows),'expected_packet_total':sum(x['expected'] for x in rows),
     'observed_packet_total':sum(x['observed'] for x in rows),
     'wheel_packet_assignments':sum(x['time_bucket_assignments'] for x in rows),
     'wheel_fallbacks':sum(x['time_bucket_fallbacks'] for x in rows),
     'wheel_reuses':sum(x['time_bucket_reuses'] for x in rows),
     'fallback_bitmap_words_scanned':sum(x['word_bitmap_scans'] for x in rows),
     'wheel_data_words_read':sum(x['sparse_word_reads'] for x in rows),
     'wheel_summary_words_read':sum(x['summary_word_reads'] for x in rows),
     'header_only_packets':sum(x['header_only_packets'] for x in rows),
     'source_bytes_skipped':sum(x['source_bytes_skipped'] for x in rows),
     'experimental_alarm_openings':sum(x['alarms_experimental'] for x in rows),
     'observed_out_of_order_0ms':sum(x['out_of_order_0ms'] for x in rows),
     'observed_out_of_order_5ms':sum(x['out_of_order_5ms'] for x in rows),
     'all_pass':all(x['pass'] for x in rows),'records':rows}
(ROOT/'reports'/'real_corpus_15_v11_8.json').write_text(json.dumps(res,indent=2)+'\n')
print('TOTAL',res['observed_packet_total'],'OK',res['all_pass'],flush=True)
if not res['all_pass']:sys.exit(1)
