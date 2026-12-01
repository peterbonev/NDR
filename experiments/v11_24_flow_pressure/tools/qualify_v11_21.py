#!/usr/bin/env python3
"""V11.21 controlled offline NDR + HyperROOT evidence-root qualification.
Never measures physical NIC throughput, independent PCAPNG provenance, or attack recall.
"""
import argparse
import json
import subprocess
import sys
from pathlib import Path

HERE=Path(__file__).resolve().parents[1]

def check(cmd,working,timeout=240):
    p=subprocess.run(cmd,cwd=working,capture_output=True,text=True,timeout=timeout)
    if p.returncode:raise RuntimeError('Command failed: '+str(cmd)+'\n'+p.stdout[-1500:]+'\n'+p.stderr[-1500:])
    return p.stdout+'\n'+p.stderr

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--pcaps',type=Path,default=Path('/mnt/data'))
    ap.add_argument('--hyperroot-module',type=Path,required=True)
    ap.add_argument('--out',type=Path,default=HERE/'reports/v11_21_integration_gate.json')
    a=ap.parse_args()
    ndrtests=check(['make','-j2','test'],HERE)
    import re
    m=re.findall(r'Ran (\d+) tests',ndrtests)
    if not m or int(m[-1])!=159:raise RuntimeError('unexpected NDR test count '+str(m))
    hr=a.hyperroot_module.resolve()
    hrt=check(['make','test-ndr-evidence'],hr)
    m=re.findall(r'Ran (\d+) tests',hrt)
    if not m or int(m[-1])!=9:raise RuntimeError('unexpected HyperROOT test count '+str(m))
    check([sys.executable,'tools/run_real_l7.py','--root',str(a.pcaps), '--bin',str(HERE/'build/ndr_live_pools'), '--output',str(HERE/'reports/v11_21_corpus.json')],HERE)
    check([sys.executable,'tools/test_pcapng_native_real_v1120.py','--root',str(a.pcaps), '--out',str(HERE/'reports/native_pcapng_real_v11_21.json')],HERE)
    counts=json.loads((HERE/'reports/v11_21_corpus.json').read_text())['total']
    parity=json.loads((HERE/'reports/native_pcapng_real_v11_21.json').read_text())
    expected={'source_records':615437,'sorted_track0':615437,'sorted_track1':615437,'pool_drops':0,'sessions':819,'requests':286,'responses':271,'paired':269}
    if any(counts[k]!=v for k,v in expected.items()):raise RuntimeError('real corpus differs from frozen V11.20 totals')
    if parity['total_packets']!=36097 or not all(c['native_direct_equal'] for c in parity['cases']):raise RuntimeError('PCAPNG repack parity regression')
    summary={'stage':'V11.21','verdict':'CONTROLLED_OFFLINE_PASS','ndr_python_tests':159,
             'hyperroot_evidence_python_tests':9,'real_classic_pcap_records':counts['source_records'],
             'independent_capture_clock_tracks':[counts['sorted_track0'],counts['sorted_track1']],
             'tcp_sessions':counts['sessions'],'http_requests':counts['requests'],'http_responses':counts['responses'],
             'http_pairs':counts['paired'],'packet_pool_drops':counts['pool_drops'],
             'repackaged_pcapng_real_payload_packets':parity['total_packets'],
             'independently_sourced_pcapng_qualified':False,'physical_nic_qualified':False,
             'real_proven_attack_windows':0,'full_hyperroot_model_forest_integration':False,
             'capabilities':['mixed supported DLT native PCAPNG','per-interface identity','read-only signed forest catalog']}
    a.out.parent.mkdir(parents=True,exist_ok=True)
    a.out.write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n')
    print(json.dumps(summary,indent=2))

if __name__=='__main__':main()
