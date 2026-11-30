#!/usr/bin/env python3
"""Deterministic offline integration gate for the NDR reference runtime.
It does not qualify live physical NIC capture, external ground truth, HyperROOT
root absorption, accuracy, or a production security boundary.
"""
import argparse, csv, json, os, subprocess, sys, time
from pathlib import Path

HERE=Path(__file__).resolve().parents[1]
DEFAULT_CORPUS=Path('/mnt/data')
AP=argparse.ArgumentParser()
AP.add_argument('--root',type=Path,default=DEFAULT_CORPUS)
AP.add_argument('--baseline',type=Path,default=DEFAULT_CORPUS/'hfx_ndr_v11_2_real/capture_summary.csv')
AP.add_argument('--report',type=Path,default=HERE/'reports/integration_gate_v11_16.json')
AP.add_argument('--require-corpus',action='store_true')
args=AP.parse_args()


def run(cmd,timeout=240):
    p=subprocess.run(cmd,cwd=HERE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=timeout)
    if p.returncode:
        print(p.stdout[-6000:],file=sys.stderr)
        raise RuntimeError(f'command failed: {cmd} ({p.returncode})')
    return p.stdout


report={'version':'V11.16', 'live_physical_nic':'DEFERRED_BY_OWNER',
        'production_attack_accuracy':'UNQUALIFIED', 'real_proven_attacks':0,
        'hyperroot_upstream_root_absorption':'NOT_IMPLEMENTED',
        'raw_third_party_pcap_publication':'PROHIBITED',
        'offline_components':{}, 'tests':{}, 'corpus':{}}

# First run all native & UBSan binaries and Python tests against actual engine.
report['tests']['build_output']=run(['make','all','ubsan','integration_build',
                                   'test_ipc','test_root','test_claim','test_mailbox','test_proof'],120).splitlines()[-12:]
for binary in ('attack_index_unit','attack_index_unit_ubsan',
               'target_recycle_unit','target_recycle_unit_ubsan',
               'timewheel_unit','timewheel_unit_ubsan','history_unit','history_unit_ubsan'):
    if not (HERE/'build'/binary).exists():
        run(['make','build/'+binary],60)
    run([str(HERE/'build'/binary)],30)
report['tests']['native_and_ubsan']='PASS'
text=run([sys.executable,'-m','unittest','discover','-s','tests','-q'],180)
report['tests']['python']='PASS'
report['tests']['python_count']=int(text.split('Ran ')[1].split(' tests')[0]) if 'Ran ' in text else 0

if not args.baseline.exists():
    report['corpus']={'status':'MISSING_OFFLINE_DATA','required':args.require_corpus}
    if args.require_corpus:raise FileNotFoundError(args.baseline)
else:
    outfile=HERE/'reports/real_corpus_15_v11_16.json'
    run([sys.executable,'tools/run_real_v11_13.py','--root',str(args.root),
         '--baseline',str(args.baseline),'--output',str(outfile)],240)
    j=json.loads(outfile.read_text())
    expected=sum(int(x['packet_records']) for x in csv.DictReader(args.baseline.open()))
    assert j['all_accounting_pass'] and j['total_records']==expected, 'packet reconciliation failed'
    assert j['total_proven_attack_windows']==0
    report['corpus']={'status':'PASS','captures':len(j['captures']),'packets':j['total_records'],
        'both_tracks_reconciled':True,'pool_drops':sum(r['pool_drops'] for r in j['captures']),
        'candidate_episodes':j['total_candidate_alarms'],
        'header_only_packets':j['total_header_only_packets'],
        'offline_source_bytes_skipped':j['total_bytes_skipped'],
        'verified_packet_aligned_labels':0}

report['offline_components']={
 'concurrent_capture_sort_analyze':'PASS',
 'local_packet_identity_and_dual_timestamps':'PASS',
 'bounded_time_wheel_and_600s_aggregate':'PASS',
 'attack_target_and_short_lived_source_index':'PASS',
 'multi_signal_deterministic_candidate_monitor':'PASS_UNQUALIFIED_DETECTOR',
 'byte_precise_post_alarm_pcap_header_acquisition':'PASS_FOR_SUPPORTED_ETHERNET_IPV4_IPV6',
 'independent_certificate_issuer_and_verifier':'PASS_SYNTHETIC_ATTESTATIONS',
 'runtime_claim_peer_auth_ipc_and_replay_protection':'PASS_SYNTHETIC_INTEGRATION',
 'append_only_journal_and_signed_root_export':'PASS_SYNTHETIC_INTEGRATION',
 'full_application_layer_tcp_http_reassembly':'NOT_INTEGRATED',
 'schema9_ssm_zero_day_recognition':'HOLD_NO_GROUND_TRUTH',
 'hyperroot_authoritative_persistent_root_api':'NOT_IMPLEMENTED',
 'live_full_snaplen_kernel_capture_equivalence':'NOT_QUALIFIED',
 'automated_mitigation':'DISABLED_BY_POLICY',
}
report['offline_test_gate']='PASS' if report['tests']['python']=='PASS' and (
    report['corpus'].get('status')=='PASS' or not args.require_corpus) else 'HOLD'
args.report.parent.mkdir(parents=True,exist_ok=True)
args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
print(json.dumps({k:report[k] for k in ('offline_test_gate','tests','corpus')},indent=2))
