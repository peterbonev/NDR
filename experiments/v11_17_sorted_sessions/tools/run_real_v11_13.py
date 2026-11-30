#!/usr/bin/env python3
"""Offline corpus coverage; NOT an accuracy/recall/FPR evaluation.
No network access, no PCAP replay, no endpoint IPs in exported JSON.
"""
from pathlib import Path
import argparse,csv,gzip,hashlib,json,subprocess,time
HERE=Path(__file__).resolve().parents[1]
BIN=HERE/'build/ndr_live_pools'
DATA=Path('/mnt/data')
AP=argparse.ArgumentParser()
AP.add_argument('--root',type=Path,default=DATA)
AP.add_argument('--baseline',type=Path,default=DATA/'hfx_ndr_v11_2_real/capture_summary.csv')
AP.add_argument('--output',type=Path,default=HERE/'reports/real_corpus_15_v11_13.json')
AP.add_argument('--min-pps',type=int,default=1000)
args=AP.parse_args()
rows=[]
for src in csv.DictReader(args.baseline.open()):
    filename=src['file'];inp=args.root/filename
    if filename.endswith('.gz'):
        inp=HERE/'scratch'/filename[:-3];inp.parent.mkdir(exist_ok=True)
        if not inp.exists():
            with gzip.open(args.root/filename,'rb') as r,inp.open('wb') as w:
                for block in iter(lambda:r.read(1048576),b''):w.write(block)
    t=time.perf_counter()
    cmd=[str(BIN),'--pcap',str(inp),'--slots','262144','--shards','2','--reorder-ms','0',
         '--candidate-gates','--candidate-pps',str(args.min_pps),'--candidate-min-bytes','65536',
         '--candidate-peer-bits','3','--rate-clock','capture','--history-clock','capture']
    p=subprocess.run(cmd,capture_output=True,text=True,timeout=120)
    if not p.stdout:raise RuntimeError(f'{filename}: {p.stderr[:1200]}')
    j=json.loads(p.stdout);m=j['attack_monitor'];h=j['service_history']
    n=int(src['packet_records']);row={
       'file':filename,'source_family_hint':('CAIDA' if filename.startswith('ddostrace.') else 'CIC' if filename.startswith('CIC-') else 'StopDDoS'),
       'expected_records':n,'actual_records':j['recorded'],
       'analysis_tracks':[x['packets'] for x in j['tracks']],
       'pool_drops':j['pool_drops'],'capture_errors':j['capture_errors'],
       'decoded_ip':h['host_packets']+h['host_missed_packets'],
       'host_history_misses':h['host_missed_packets'],
       'service_history_misses':h['service_missed_packets'],
       'candidate_alarms':m['alarm_openings'],
       'candidate_g01_scopes':m['scope_counts']['g01'],
       'candidate_g02_scopes':m['scope_counts']['g02'],
       'candidate_g04_scopes':m['scope_counts']['g04'],
       'candidate_checks':m['candidate_config']['candidate_checks'],
       'attack_index':j['attack_index'], 'proof_admission':j['proof_admission'],
       'candidate_rejections':m['candidate_config']['candidate_rejected'],
       'header_only_packets':m['header_only_packets'],
       'normal_packets':m['normal_packets'],
       'captured_bytes_skipped':m['source_bytes_skipped'],
       'complete_episodes':m['recoveries'],
       'open_at_eof_episodes':m['active_scopes_at_end'],
       'policy':'MULTI_SIGNAL_EVIDENCE_CANDIDATE_NOT_QUALIFIED',
       'ground_truth':'NONE_PACKET_ALIGNED',
       'elapsed_wall_s_uncontrolled':round(time.perf_counter()-t,3)
    }
    row['accounting_pass']=p.returncode==0 and row['actual_records']==n and row['analysis_tracks']==[n,n] and row['pool_drops']==0 and row['capture_errors']==0 and row['header_only_packets']+row['normal_packets']==n
    rows.append(row)
    print(('PASS' if row['accounting_pass'] else 'FAIL'),filename,n,'alarms',row['candidate_alarms'],'headers',row['header_only_packets'],flush=True)
output={'stage':'V11.13','status':'UNQUALIFIED_CANDIDATES_ONLY',
  'dataset_labels':'FILENAMES_AND_PUBLISHER_HINTS_NOT_INDEPENDENT_GT',
  'reported_accuracy':None,'reported_recall':None,'reported_false_positive_rate':None,
  'candidate_policy':{'min_pps':args.min_pps,'min_bytes_per_sec':65536,'min_source_bitmap_bits':3,
                      'clock':'original_pcap_timestamp_offline_only'},
  'total_records':sum(r['actual_records'] for r in rows),
  'total_candidate_alarms':sum(r['candidate_alarms'] for r in rows),
  'total_source_observations':sum(r['attack_index'].get('source_observations',0) for r in rows),
  'total_target_misses':sum(r['attack_index'].get('target_overflows',0) for r in rows),
  'total_source_misses':sum(r['attack_index'].get('source_misses',0) for r in rows),
  'total_proven_attackers':0,'total_proven_attack_windows':0,
  'total_header_only_packets':sum(r['header_only_packets'] for r in rows),
  'total_bytes_skipped':sum(r['captured_bytes_skipped'] for r in rows),
  'all_accounting_pass':all(x['accounting_pass'] for x in rows),'captures':rows}
args.output.parent.mkdir(exist_ok=True,parents=True)
args.output.write_text(json.dumps(output,indent=2)+'\n')
print('TOTAL',output['total_records'],'alarm episodes',output['total_candidate_alarms'],'PASS',output['all_accounting_pass'])
if not output['all_accounting_pass']:raise SystemExit(1)
