#!/usr/bin/env python3
"""V11.22 controlled offline qualification; never claims model-forest/live-NIC completeness."""
import argparse,json,re,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]

def check(args,cwd,timeout=240):
    p=subprocess.run(args,cwd=cwd,capture_output=True,text=True,timeout=timeout)
    if p.returncode:raise RuntimeError('FAIL '+str(args)+'\n'+p.stdout[-2000:]+'\n'+p.stderr[-2000:])
    return p.stdout+'\n'+p.stderr

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--pcaps',type=Path,default=Path('/mnt/data'))
    ap.add_argument('--hyperroot-module',type=Path,required=True)
    ap.add_argument('--out',type=Path,default=ROOT/'reports/v11_22_integration_gate.json')
    a=ap.parse_args()
    ndr=check(['make','-j2','test'],ROOT)
    tests=re.findall(r'Ran (\d+) tests',ndr)
    if not tests or int(tests[-1])!=171:raise RuntimeError('unexpected NDR test count '+str(tests))
    hyperroot=check(['make','-f','Makefile.standalone','test-ndr-evidence'],a.hyperroot_module.resolve())
    hr_tests=re.findall(r'Ran (\d+) tests',hyperroot)
    if not hr_tests or int(hr_tests[-1])!=10:raise RuntimeError('unexpected HyperROOT count '+str(hr_tests))
    check([sys.executable,'tools/run_real_l7.py','--root',str(a.pcaps), '--bin',str(ROOT/'build/ndr_live_pools'), '--output',str(ROOT/'reports/v11_22_corpus.json')],ROOT)
    check([sys.executable,'tools/test_pcapng_native_real_v1120.py','--root',str(a.pcaps), '--out',str(ROOT/'reports/native_pcapng_real_v11_22.json')],ROOT)
    totals=json.loads((ROOT/'reports/v11_22_corpus.json').read_text())['total']
    parity=json.loads((ROOT/'reports/native_pcapng_real_v11_22.json').read_text())
    expect={'source_records':615437,'sorted_track0':615437,'sorted_track1':615437,'pool_drops':0,
            'sessions':819,'requests':286,'responses':271,'paired':269,
            'tls_client_hellos':196,'tls_server_hellos':196,'tls_encrypted_records':4276,
            'tls_malformed_hold':0,'tls_partial_hold':1}
    for key,want in expect.items():
        if totals[key]!=want:raise RuntimeError(f'corpus change {key}: {totals[key]} != {want}')
    if parity['total_packets']!=36097 or not all(c['native_direct_equal'] for c in parity['cases']):
        raise RuntimeError('PCAPNG parity error')
    benign=next(r for r in json.loads((ROOT/'reports/v11_22_corpus.json').read_text())['results'] if r['capture']=='CIC-DDoS-2019-Benign.pcap')
    if benign['tls_client_hellos']!=196 or benign['tls_server_hellos']!=196:
        raise RuntimeError('TLS observations changed')
    output={'stage':'V11.22','verdict':'CONTROLLED_OFFLINE_PASS',
        'ndr_python_tests':int(tests[-1]),'hyperroot_evidence_tests':int(hr_tests[-1]),
        'real_pcap_records':totals['source_records'],'repackaged_pcapng_packets':parity['total_packets'],
        'tcp_sessions':totals['sessions'],'http_requests':totals['requests'],'http_responses':totals['responses'],
        'http_pairs':totals['paired'],'tls_client_hellos':totals['tls_client_hellos'],
        'tls_server_hellos':totals['tls_server_hellos'],'tls_encrypted_records':totals['tls_encrypted_records'],
        'tls_partial_hold':totals['tls_partial_hold'],'tls_decryption':False,
        'independently_sourced_pcapng_qualified':False,'physical_nic_qualified':False,
        'general_hyperroot_model_forest_integrated':False,'real_proven_attack_windows':0,
        'known_limits':['TLS metadata only, opaque encrypted application bytes','QUIC/H2/HTTP3 not decoded',
                        'TLS encrypted ClientHello ECH inner name unavailable',
                        'noncryptographic SNI/ALPN hashes are not anonymous or a proof source']}
    a.out.parent.mkdir(parents=True,exist_ok=True)
    a.out.write_text(json.dumps(output,indent=2,sort_keys=True)+'\n')
    print(json.dumps(output,indent=2,sort_keys=True))
if __name__=='__main__':main()
