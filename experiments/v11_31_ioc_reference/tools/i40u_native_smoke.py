#!/usr/bin/env python3
"""Local-only native offline candidate qualification. Never certifies P2.
No capture interface, external network, alarm, persistent retention or Actions.
Fresh output directory preserves compiler and execution failures for review.
"""
import argparse
import collections
import csv
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

STATES = ('skip', 'miss', 'candidate', 'hold')
CLEAN_IDS = (1, 2, 3, 4, 6, 7, 8)
CLEAN_STATES = ('candidate', 'candidate', 'candidate', 'miss', 'candidate', 'miss', 'miss')

def require(ok, msg):
    if not ok:
        raise ValueError(msg)

def sha(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()

def strict_json(path):
    def pairs(xs):
        d = {}
        for k, v in xs:
            require(k not in d, 'duplicate JSON member: ' + k)
            d[k] = v
        return d
    def reject_constant(s):
        raise ValueError('invalid JSON constant: ' + s)
    return json.loads(Path(path).read_text(), object_pairs_hook=pairs, parse_constant=reject_constant)

def fixtures(source, out):
    raw = Path(source).read_bytes()
    require(len(raw) >= 24 and raw[:4] == b'\xd4\xc3\xb2\xa1', 'expected little-endian fixture')
    require(struct.unpack_from('<HHIIII', raw, 4) == (2,4,0,0,65535,1), 'fixture global header')
    rows = []
    p = 24
    while p < len(raw):
        require(len(raw)-p >= 16, 'truncated record header')
        t, sub, cap, wire = struct.unpack_from('<IIII', raw, p)
        require(sub < 1000000 and 0 < cap <= wire <= 65535 and cap <= len(raw)-p-16, 'bad fixture record')
        rows.append((raw[p:p+16+cap],wire))
        p += 16+cap
    require(len(rows)==10, 'unexpected inherited fixture')
    clean = [rows[i-1] for i in CLEAN_IDS]
    (out/'clean.pcap').write_bytes(raw[:24]+b''.join(r[0] for r in clean))
    (out/'malformed.pcap').write_bytes(raw[:24]+rows[8][0])
    return {'packets':len(clean),'wire':sum(r[1] for r in clean),
            'status':{s:CLEAN_STATES.count(s) for s in STATES}}

def u64(x):
    return type(x) is int and 0 <= x < (1 << 64)

def count_eq(x, expected, what):
    require(u64(x) and x == expected, what)

def check_report(r, expected, screen, shards):
    n, wire = expected['packets'], expected['wire']
    require(r['status']=='COMPLETE', 'native completion status')
    count_eq(r['completion_failures'],0,'native completion failures')
    require(r['history_complete'] is True and r['admission']['complete'] is True, 'native history/admission conservation')
    for key in ('pool_drops','capture_errors','clock_failures','kernel_drops','invalid_network_headers','prefix_skipped_bytes','source_snaplen_truncated_records'):
        count_eq(r[key],0,key)
    count_eq(r['recorded'],n,'recorded vs original capture')
    count_eq(r['immediate']['packets'],n,'immediate packets')
    count_eq(r['immediate']['bytes'],wire,'immediate wire bytes')
    count_eq(r['retirement']['incomplete_slots_at_eof'],0,'unrecycled slots')
    count_eq(r['retirement']['errors'],0,'retire errors')
    for key in ('rejected_l2','rejected_ip'):
        count_eq(r['vlan'][key],0,key)
    require(r['equal_track_count'] is True and len(r['tracks'])==2, 'two native tracks')
    for t in r['tracks']:
        count_eq(t['packets'],n,'track packets')
        count_eq(t['bytes'],wire,'track bytes')
        count_eq(t['out_of_order'],0,'track order regression')
        require(u64(t['checksum']) and len(t['shards'])==shards,'track identity/shard count')
        require(sorted(x['id'] for x in t['shards'])==list(range(shards)), 'shard identifiers')
        for x in t['shards']:
            require(all(u64(x[k]) for k in ('packets','bytes','out_of_order')),'invalid shard count')
            count_eq(x['out_of_order'],0,'shard order regression')
        count_eq(sum(x['packets'] for x in t['shards']),n,'shard packet conservation')
        count_eq(sum(x['bytes'] for x in t['shards']),wire,'shard byte conservation')
    require(r['tracks'][0]['checksum']==r['tracks'][1]['checksum'],'track ordering checksum disagreement')
    count_eq(r['admission']['full_flow'],n,'valid clean-flow admissions')
    for k in ('non_ip','policy_hold','endpoint_only'):
        count_eq(r['admission'][k],0,'unexpected admission '+k)
    require(r['proof_admission']['auto_mitigation'] is False and r['proof_admission']['source_ip_is_proof'] is False,'unexpected attack authority')
    count_eq(r['proof_admission']['proven_attack_windows'],0,'unexpected proven attack')
    require(r['evidence_retention']['enabled'] is False and r['evidence_retention']['persistent'] is False and r['evidence_retention']['lanes']==[],'unexpected retention')
    if screen:
        s=r['ioc_screen']
        require(s['failed'] is False and s['authority'] is False,'screen failure or authority')
        count_eq(s['historical_generation'],1,'journal generation')
        count_eq(s['screened'],n,'screen count')
        for k in STATES:
            count_eq(s[k],expected['status'][k], 'screen classification '+k)
    else:
        require('ioc_screen' not in r,'unexpected screen in baseline')

def check_refusal(rc, stderr, marker):
    require(rc==2 and marker in stderr, 'missing startup refusal: '+marker)

def check_malformed(rc, r):
    require(rc==1 and r['status']=='INCOMPLETE' and u64(r['completion_failures']) and r['completion_failures'] & ((1<<5)|(1<<6)), 'malformed input not rejected by native completion gate')
    require(r['evidence_retention']['enabled'] is False,'unexpected retention of malformed data')

def run(root, out, cc):
    root=Path(root).resolve(strict=True); out=Path(out).absolute()
    out.mkdir(exist_ok=False)
    native=root/'experiments/v11_30_vlan5zs_engine/src';ref=root/'experiments/v11_31_ioc_reference'
    flags=['-std=c11','-O2','-Wall','-Wextra','-Werror','-pedantic']
    commands=[]
    def invoke(name, args, expected=0, seconds=120):
        with (out/(name+'.out')).open('xb') as f,(out/(name+'.err')).open('xb') as g:
            p=subprocess.run([str(x) for x in args],stdout=f,stderr=g,timeout=seconds)
        commands.append({'name':name,'args':[str(x) for x in args],'exit':p.returncode})
        (out/'commands.json').write_text(json.dumps(commands,indent=2)+'\n')
        require(p.returncode==expected, f'{name}: exit {p.returncode}, expected {expected}')
        return p.returncode
    src=native/'ndr_live_pools.c'
    data=src.read_bytes()
    require(hashlib.sha1(f'blob {len(data)}\0'.encode()+data).hexdigest()=='c468bfb74387ce56e2b83a0572b4b9fe2bd390f6','wrong I40U native main blob')
    s=data.decode('utf-8')
    require('hfx_ret_append(' not in s and 'HOLD: legacy unfiltered retention disabled; exact-flow authority required' in s, 'I40U native guard absent')
    require('if(mode.mode!=HFX_INGRESS_FAST)' in s and 'HOLD: VLAN.5i candidate is offline only' in s,'native safety gates missing')
    def source_hashes():
        paths=[p for base in (native,ref/'include',ref/'src') for p in sorted(base.rglob('*')) if p.is_file()]
        paths += [ref/'tools/i40t_screen.c',ref/'tools/i40u_native_smoke.py',ref/'tests/native_ioc_fixture_journal.c',ref/'evidence-I40I/fixture/mixed.pcap']
        return {str(p.relative_to(root)):sha(p) for p in paths}
    before=source_hashes()
    common=[cc,*flags,'-I'+str(native)]
    baseline=out/'ndr-baseline';screen=out/'ndr-ioc-screen';refscreen=out/'ref-screen';journalbin=out/'fixture-journal'
    invoke('build-baseline',[*common,src,'-pthread','-lcrypto','-o',baseline])
    invoke('build-screen',[*common,'-DHFX_IOC_OFFLINE_ENABLED','-I'+str(ref/'include'),src,ref/'src/ioc_root.c',ref/'src/ndr_ioc.c','-pthread','-lcrypto','-o',screen])
    rflags=[cc,*flags,'-I'+str(ref/'include'),ref/'src/ioc_root.c']
    invoke('build-reference',[*rflags,ref/'src/ndr_ioc.c',ref/'tools/i40t_screen.c','-pthread','-o',refscreen])
    invoke('build-journal',[*rflags,ref/'tests/native_ioc_fixture_journal.c','-pthread','-o',journalbin])
    expected=fixtures(ref/'evidence-I40I/fixture/mixed.pcap',out)
    journal=out/'ioc.bin';invoke('journal',[journalbin,journal])
    watched=[out/'clean.pcap',out/'malformed.pcap',journal,baseline,screen,refscreen,journalbin]
    inputs={p.name:sha(p) for p in watched}
    invoke('reference',[refscreen,out/'clean.pcap',journal,'1','64','1048576','8'])
    with (out/'reference.out').open() as f:
        require(tuple(row['status'] for row in csv.DictReader(f))==CLEAN_STATES,'reference clean oracle mismatch')
    ioc=['--ioc-journal',journal,'--ioc-generation','1','--ioc-capacity','64','--ioc-arena-bytes','1048576']
    for shards in (1,4):
        args=['--mode','fast','--pcap',out/'clean.pcap','--slots','1024','--shards',str(shards),'--sort-clock','capture','--pace-us','1000']
        for name,exe,extra in [('baseline',baseline,[]),('screen',screen,ioc)]:
            k=f'{name}-{shards}'
            invoke(k,[exe,*args,*extra]);check_report(strict_json(out/(k+'.out')),expected,name=='screen',shards)
    for name,exe,extra in [('baseline',baseline,[]),('screen',screen,ioc)]:
        args=['--pcap',out/'clean.pcap','--slots','1024','--shards','1',*extra]
        for label,more,marker in [('default',[],'HOLD: forensic-default'),('forensic',['--mode','forensic'],'HOLD: forensic-default'),('retention-records',['--mode','fast','--retention-records-per-second','1'],'HOLD: legacy unfiltered retention disabled'),('retention-bytes',['--mode','fast','--retention-bytes-per-second','64'],'HOLD: legacy unfiltered retention disabled'),('retention-both',['--mode','fast','--retention-records-per-second','1','--retention-bytes-per-second','64'],'HOLD: legacy unfiltered retention disabled')]:
            k=f'{name}-{label}';rc=invoke(k,[exe,*args,*more],2);check_refusal(rc,(out/(k+'.err')).read_text(),marker)
        k=f'{name}-malformed';rc=invoke(k,[exe,'--mode','fast','--pcap',out/'malformed.pcap','--slots','1024','--shards','1',*extra],1);check_malformed(rc,strict_json(out/(k+'.out')))
    require(inputs=={p.name:sha(p) for p in watched}, 'input/binary changed during run')
    require(before==source_hashes(), 'source changed during run')
    report={'qualification':'NATIVE_OFFLINE_SCREEN_SMOKE_ONLY','p2':'HOLD','expected':expected,'input_sha256':inputs,'source_sha256':before,'commands':len(commands),'limitations':['No production authority or exact-flow retention activation','No full forensic or native HyperROOT qualification','No real labeled traffic or native service-window accuracy']}
    (out/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print('PASS native offline candidate smoke only; P2 HOLD')

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('repository');p.add_argument('output');p.add_argument('--cc',default=os.environ.get('CC','cc'));a=p.parse_args()
    try: run(a.repository,a.output,a.cc)
    except (ValueError,OSError,KeyError,TypeError,subprocess.SubprocessError) as e:
        p.exit(2,'HOLD: '+str(e)+'\n')
if __name__=='__main__':main()
