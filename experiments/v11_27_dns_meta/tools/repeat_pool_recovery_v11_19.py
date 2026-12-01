#!/usr/bin/env python3
"""Repeated high-cardinality classic-PCAP offline pool saturation / retirement qualification.
This probes concurrency races, not benchmark pps, real attack identity, or NIC throughput.
"""
import argparse,json,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]

def main():
    p=argparse.ArgumentParser();p.add_argument('--pcap',type=Path,default=Path('/mnt/data/CIC-DDoS-2019-Benign.pcap'))
    p.add_argument('--runs',type=int,default=100);p.add_argument('--out',type=Path,default=ROOT/'reports/v11_19_repeated_pressure.json')
    a=p.parse_args()
    if a.runs<1 or a.runs>2000:raise ValueError('1 <= runs <= 2000')
    cmd=[str(ROOT/'build/ndr_live_pools'),'--pcap',str(a.pcap),'--l7-memory',
         '--sort-clock','capture','--reorder-ms','3600000','--slots','32768','--shards','4','--frame-slots','4096']
    total=0;misses=[];snapshots=[]
    for i in range(a.runs):
        r=subprocess.run(cmd,capture_output=True,text=True,timeout=60)
        if r.returncode:raise AssertionError(f'run {i} exit={r.returncode} stderr={r.stderr[-400:]}')
        v=json.loads(r.stdout);n=v['recorded'];fp=v['frame_pool'];l7=v['l7'];ret=v['retirement'];total+=n
        if (n!=v['tracks'][0]['packets'] or n!=v['tracks'][1]['packets'] or v['pool_drops'] or
            ret['errors'] or ret['incomplete_slots_at_eof'] or fp['read_failures'] or fp['retired_blocks'] or
            fp['fast_full_rejects']!=fp['admission_misses'] or fp['admission_misses']!=l7['reference_gaps']):
            raise AssertionError(f'run {i} invariants failed {n} {ret} {fp}')
        misses.append(fp['admission_misses'])
        if i in (0,a.runs-1):snapshots.append({'run':i,'records':n,'admission_misses':fp['admission_misses'],
              'saturation_events':fp['saturation_events'],'recovery_events':fp['recovery_events'],
              'claim_word_visits':fp['claim_word_visits'],'unrecycled_metadata_slots':ret['incomplete_slots_at_eof']})
    out={'qualification':'OFFLINE_REPEATED_POOL_SATURATION_PASS','runs':a.runs,'packets_checked':total,
         'source_file':a.pcap.name,'labels':'not independently verified; benign filename not authoritative',
         'frame_capacity':4096,'pool_metadata_drops':0,'unrecycled_packet_slots':0,
         'l7_gaps_reported':True,'exact_source_attribution':'not evaluated',
         'admission_misses_min':min(misses),'admission_misses_max':max(misses),'snapshots':snapshots,
         'live_nic':'NOT_TESTED'}
    a.out.parent.mkdir(parents=True,exist_ok=True)
    a.out.write_text(json.dumps(out,indent=2,sort_keys=True)+'\n')
    print(json.dumps({'runs':a.runs,'packets':total,'admission_misses_min':min(misses),'admission_misses_max':max(misses)}))
if __name__=='__main__':main()
