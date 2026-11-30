#!/usr/bin/env python3
"""Inventory uploaded PCAP candidate episodes, WITHOUT inferring ground truth.

Only source SHA-256 + prior aggregate alarm counts are used. No packet replay,
no label guessing, and no attacker-IP export. Candidate-specific targets and
windows are not present in the published V11.12 aggregate report.
"""
from pathlib import Path
import argparse, hashlib, json


def sha256(path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''): h.update(chunk)
    return h.hexdigest()


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--report',type=Path,required=True)
    ap.add_argument('--pcaps',type=Path,required=True)
    ap.add_argument('--output',type=Path,required=True)
    args=ap.parse_args()
    original=json.loads(args.report.read_text())
    if original.get('stage')!='V11.12' or not original.get('all_accounting_pass'):
        raise SystemExit('V11.12 baseline not qualified for inventory')
    out=[]
    for r in original['captures']:
        path=args.pcaps/r['file']
        if not path.is_file():
            raise SystemExit('MISSING_CAPTURE: '+r['file'])
        episodes=r['candidate_alarms']
        out.append({
            'capture':r['file'],
            'capture_sha256':sha256(path),
            'packet_records':r['actual_records'],
            'experimental_candidate_episodes':episodes,
            'status':'HOLD_NO_INDEPENDENT_ATTESTATION',
            'missing':(['packet_aligned_independent_labels', 'per_episode_target_and_interval',
                        'two_independent_signed_reviews', 'independent_signed_impact_or_control_witness']
                       if episodes else ['no_candidate_episode_in_report']),
            'source_family_hint_is_truth':False,
        })
    result={'stage':'V11.13', 'basis':'V11.12 aggregate report + raw PCAP SHA-256',
            'samples':len(out), 'packets':sum(r['packet_records'] for r in out),
            'candidate_episodes':sum(r['experimental_candidate_episodes'] for r in out),
            'proven_attacks':0, 'new_qualified_training_sequences':0,
            'auto_mitigation_enabled':False,'hyperroot_published':False,
            'status':'ALL_HOLD_PENDING_INDEPENDENT_EVIDENCE', 'captures':out}
    args.output.parent.mkdir(exist_ok=True,parents=True)
    args.output.write_text(json.dumps(result, indent=2,sort_keys=True)+'\n')
    print('captures',result['samples'],'packets',result['packets'],
          'candidates',result['candidate_episodes'],'proven',result['proven_attacks'])

if __name__=='__main__':main()
