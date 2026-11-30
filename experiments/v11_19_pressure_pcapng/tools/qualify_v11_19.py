#!/usr/bin/env python3
"""One-command V11.19 offline integration gate. No physical NIC, no malware replay.
Uses synthetic fixtures and uploaded independently UNQUALIFIED sample captures.
"""
import argparse,json,re,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parents[1]

def check(argv,timeout=240):
    p=subprocess.run(argv,cwd=HERE,capture_output=True,text=True,timeout=timeout)
    if p.returncode:
        raise RuntimeError(f'FAILED: {argv}\nrc={p.returncode}\nstdout:\n{p.stdout[-1500:]}\nstderr:\n{p.stderr[-1500:]}')
    return p.stdout+p.stderr

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--root',type=Path,default=Path('/mnt/data'))
    ap.add_argument('--repeat-runs',type=int,default=100)
    ap.add_argument('--out',type=Path,default=HERE/'reports/v11_19_integration_gate.json')
    a=ap.parse_args()
    check(['make','-j4','all','ubsan','integration_build','test_frame_pool','test_pressure','test_retirement',
           'pcapng_converter','test_ipc','test_root','test_claim','test_mailbox','test_proof'],240)
    out=check([sys.executable,'-m','unittest','discover','-s','tests','-q'],120)
    match=re.search(r'Ran (\d+) tests',out)
    if not match:raise AssertionError(out[-500:])
    tests=int(match.group(1));assert tests>=145,tests
    (HERE/'reports/v11_19_python_tests.log').write_text(out)
    check([sys.executable,'tools/run_real_l7.py','--root',str(a.root),'--bin','build/ndr_live_pools',
           '--output','reports/v11_19_file_corpus.json'],240)
    check([sys.executable,'tools/run_live_pool_offline.py','--root',str(a.root),'--bin','build/ndr_live_pools',
           '--out','reports/v11_19_memory_subset.json'],120)
    check([sys.executable,'tools/test_pcapng_real_parity.py','--root',str(a.root),
           '--out','reports/v11_19_pcapng_real_parity.json'],120)
    check([sys.executable,'tools/repeat_pool_recovery_v11_19.py','--pcap',str(a.root/'CIC-DDoS-2019-Benign.pcap'),
           '--runs',str(a.repeat_runs),'--out','reports/v11_19_repeated_pressure.json'],240)
    now=json.loads((HERE/'reports/v11_19_file_corpus.json').read_text())
    old=json.loads((HERE/'reports/v11_17_corpus.json').read_text())
    assert now['total']==old['total'],(now['total'],old['total'])
    t=now['total'];assert t['source_records']==t['sorted_track0']==t['sorted_track1']==615437
    assert t['pool_drops']==0
    mem=json.loads((HERE/'reports/v11_19_memory_subset.json').read_text())
    assert [r['http_parity'] for r in mem['results']]==[True,False,True]
    assert mem['results'][1]['in_memory']['reference_gaps']>0
    for r in mem['results']:
        p=r['in_memory']['memory_frame_pool']
        assert p['admission_misses']==p['fast_full_rejects']
        assert p['free_slots']+p['remaining_live']==p['slots']
    pcapng=json.loads((HERE/'reports/v11_19_pcapng_real_parity.json').read_text())
    assert len(pcapng['results'])==3 and all(r['converted_equal'] for r in pcapng['results'])
    repeats=json.loads((HERE/'reports/v11_19_repeated_pressure.json').read_text())
    assert repeats['runs']==a.repeat_runs and repeats['unrecycled_packet_slots']==0
    result={
      'version':'V11.19','status':'OFFLINE_INTEGRATION_PASS_FOR_TESTED_CASES',
      'exclusion':'physical NIC, verified attack labels, upstream HyperROOT absorption',
      'python_unittests':tests,
      'native_ubsan_frame_pressure_and_retirement':'PASS',
      'trusted_control_build':'PASS',
      'pcapng_converter':'SHB_IDB_EPB_TIMESTAMPED_OFFLINE_CONVERTER_NOT_NATIVE_ENGINE',
      'pcapng_real_source':'classic PCAP repacked into synthetic PCAPNG; NOT independent PCAPNG corpus',
      'pcapng_packet_parity':sum(r['packet_records'] for r in pcapng['results']),
      'classic_capture_packets':t['source_records'],'tcp_sessions':t['sessions'],
      'http_requests':t['requests'],'http_responses':t['responses'],'http_pairs':t['paired'],
      'metadata_packet_pool_drops':t['pool_drops'],
      'memory_subset_gaps':[r['in_memory']['reference_gaps'] for r in mem['results']],
      'repeated_pressure_runs':repeats['runs'],
      'repeated_pressure_packet_observations':repeats['packets_checked'],
      'repeated_retirement_leaks':repeats['unrecycled_packet_slots'],
      'physical_capture':'NOT_TESTED','independent_attack_proof':'0 real incidents',
      'full_architecture_complete':False}
    a.out.parent.mkdir(parents=True,exist_ok=True)
    a.out.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print(json.dumps({k:result[k] for k in ('status','python_unittests','classic_capture_packets','pcapng_packet_parity','repeated_pressure_runs','repeated_retirement_leaks')}))
if __name__=='__main__':main()
