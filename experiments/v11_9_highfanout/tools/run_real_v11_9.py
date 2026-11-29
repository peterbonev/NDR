#!/usr/bin/env python3
"""Read-only real-PCAP regression. Never emits endpoint IPs, raw payload or packet IDs."""
from pathlib import Path
import csv, gzip, json, subprocess, time, sys
HERE=Path(__file__).resolve().parents[1]
BIN=HERE/'build/ndr_live_pools'
DATA=Path('/mnt/data')
EXPECT=DATA/'hfx_ndr_v11_2_real/capture_summary.csv'
SCRATCH=HERE/'scratch'
SCRATCH.mkdir(exist_ok=True)
rows=[]
for src in csv.DictReader(EXPECT.open()):
    filename=src['file']; input_file=DATA/filename
    if filename.endswith('.gz'):
        input_file=SCRATCH/filename[:-3]
        if not input_file.exists():
            with gzip.open(DATA/filename,'rb') as r,input_file.open('wb') as w:
                while block:=r.read(1048576):w.write(block)
    t=time.perf_counter()
    cmd=[str(BIN),'--pcap',str(input_file),'--slots','262144','--shards','2',
         '--reorder-ms','0','--history-clock','capture','--test-alarm-pps','1000',
         '--rate-clock','capture','--recover-s','5']
    p=subprocess.run(cmd,capture_output=True,text=True,timeout=120)
    if not p.stdout:raise RuntimeError(f'{filename} {p.stderr[:1000]}')
    j=json.loads(p.stdout);h=j['service_history'];count=int(src['packet_records']);m=j['attack_monitor']
    row={'capture':filename,'expected':count,'captured':j['recorded'],
         'track_packets':[t['packets'] for t in j['tracks']],
         'drops':j['pool_drops'],'capture_errors':j['capture_errors'],
         'valid_l3_records':h['host_packets']+h['host_missed_packets'],
         'host_aggregated':h['host_packets'],'host_misses':h['host_missed_packets'],
         'service_aggregated':h['service_packets'],'service_misses':h['service_missed_packets'],
         'missing_port_headers':h['missing_port_headers'],
         'host_recycled':h['recycled_hosts'],'service_recycled':h['recycled_services'],
         'bucket_late':h['bucket_late'],'bucket_contention':h['bucket_contention'],
         'registration_contention':h['registration_contention'],
         'top_host_600':h['host_profiles_top'][0] if h['host_profiles_top'] else None,
         'top_service_600':h['service_profiles_top'][0] if h['service_profiles_top'] else None,
         'monitor_alarm_openings_experimental':m['alarm_openings'],
         'monitor_header_packets':m['header_only_packets'],
         'elapsed_wall_s_uncontrolled':round(time.perf_counter()-t,3)}
    row['pass']=p.returncode==0 and count==row['captured'] and row['track_packets']==[count,count] and row['drops']==0 and row['capture_errors']==0 and row['valid_l3_records']+h['non_ip_records']==count and h['host_packets']+h['host_missed_packets']==row['valid_l3_records'] and m['header_only_packets']+m['normal_packets']==count
    rows.append(row)
    print(('PASS' if row['pass'] else 'FAIL'),filename,count,'host missed',row['host_misses'],'service missed',row['service_misses'],flush=True)
    if not row['pass']:print(p.stderr[:500],file=sys.stderr)
res={'stage':'V11.9','type':'offline_real_pcap_reference','test_alarms':'EXPERIMENTAL_ONLY',
     'ground_truth':'NOT_PROVIDED','history_clock':'original_pcap_timestamp_for_offline_diagnostics',
     'live_clock':'local_receive_monotonic','window_seconds':[1,5,10,60,600],
     'host_fanout':'HLL64 approximate 600-second union (not verified attack)',
     'count_total':sum(x['captured'] for x in rows),'expect_total':sum(x['expected'] for x in rows),
     'host_packets':sum(x['host_aggregated'] for x in rows),
     'host_misses':sum(x['host_misses'] for x in rows),
     'service_packets':sum(x['service_aggregated'] for x in rows),
     'service_misses':sum(x['service_misses'] for x in rows),
     'all_pass':all(x['pass'] for x in rows),'captures':rows}
(HERE/'reports/real_corpus_15_v11_9.json').write_text(json.dumps(res,indent=2)+'\n')
print('TOTAL',res['count_total'],'PASS',res['all_pass'],flush=True)
if not res['all_pass']:sys.exit(1)
