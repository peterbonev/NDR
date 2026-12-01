#!/usr/bin/env python3
"""One-command offline architecture gate; never accesses a live NIC.
Original capture filenames are not attack labels.
"""
from pathlib import Path
import argparse,json,subprocess,sys,time

HERE=Path(__file__).resolve().parents[1]
ap=argparse.ArgumentParser()
ap.add_argument('--root',type=Path,default=Path('/mnt/data'))
ap.add_argument('--out',type=Path,default=HERE/'reports/v11_18_integration_gate.json')
a=ap.parse_args()

def run(cmd,timeout=240):
    p=subprocess.run(cmd,cwd=HERE,capture_output=True,text=True,timeout=timeout)
    if p.returncode:raise RuntimeError('command failed '+repr(cmd)+'\n'+p.stdout[-3000:]+'\n'+p.stderr[-3000:])
    return p.stdout+p.stderr

build=run(['make','all','ubsan','integration_build','test_frame_pool',
           'test_ipc','test_root','test_claim','test_mailbox','test_proof'],120)
tests=run([sys.executable,'-m','unittest','discover','-s','tests','-q'],120)
count=int(tests.rsplit('Ran ',1)[1].split(' tests')[0])
run([sys.executable,'tools/run_real_l7.py','--root',str(a.root),
     '--bin','build/ndr_live_pools','--output','reports/v11_18_file_corpus.json'],240)
run([sys.executable,'tools/run_live_pool_offline.py','--root',str(a.root),
     '--bin','build/ndr_live_pools','--out','reports/v11_18_real_subset.json'],120)
old=json.loads((HERE/'reports/v11_17_corpus.json').read_text())['total']
file=json.loads((HERE/'reports/v11_18_file_corpus.json').read_text())
new=file['total']
assert new==old,(old,new)
subset=json.loads((HERE/'reports/v11_18_real_subset.json').read_text())
assert len(subset['results'])==3
assert subset['results'][0]['http_parity'] and subset['results'][0]['in_memory']['reference_gaps']==0
assert not subset['results'][1]['http_parity'] and subset['results'][1]['in_memory']['reference_gaps']>0
assert subset['results'][2]['http_parity'] and subset['results'][2]['in_memory']['reference_gaps']==0
report={'version':'V11.18','qualification':'OFFLINE_INTEGRATION_PASS_FOR_TESTED_CASES',
    'tests':{'python_regressions':count,'native_and_ubsan_frame_pool':'PASS',
             'native_and_ubsan_inherited':'PASS','control_enabled_build':'PASS'},
    'classic_pcap':{'captures':len(file['results']),'packets':new['source_records'],
      'track0':new['sorted_track0'],'track1':new['sorted_track1'],
      'http_requests':new['requests'],'http_responses':new['responses'],
      'http_pairs':new['paired'],'same_as_v11_17':True},
    'live_memory_fixture':{'concurrent_paced_test':'PASS','parity_reverse_direction':'PASS',
      'parity_tcp_reorder':'PASS','parity_tcp_fragments':'PASS',
      'saturated_pool_explicit_gap':'PASS'},
    'real_subset':[{ 'capture':r['capture'],'http_parity':r['http_parity'],
                    'payload_reference_gaps':r['in_memory']['reference_gaps'],
                    'memory_frame_peak':r['in_memory']['memory_frame_pool']['peak_live']}
                   for r in subset['results']],
    'production_gates':{'physical_NIC':'DEFERRED','live_AF_PACKET_L7':'BUILT_NOT_LIVE_TESTED',
      'encrypted_protos':'NOT_IN_SCOPE','pcapng_binary':'NOT_IMPLEMENTED',
      'hyperroot_root_absorption':'NOT_IMPLEMENTED','verified_attack_recall':'UNQUALIFIED',
      'automatic_mitigation':'DISABLED'}}
a.out.parent.mkdir(parents=True,exist_ok=True)
a.out.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
print(json.dumps({'status':report['qualification'],'tests':count,'pcap_packets':new['source_records'],
                  'http_requests':new['requests'],'memory_subset_gaps':[x['payload_reference_gaps'] for x in report['real_subset']]}))
