#!/usr/bin/env python3
"""Offline-only NDR -> closed historical publication. No permit creation.
Trusted binaries, private stable run/evidence directories and independent issuer
are prerequisites. Engine JSON is a consistency check, not an attack label.
"""
import argparse
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time

class Hold(RuntimeError):
    pass

def need(ok, reason):
    if not ok:
        raise Hold(reason)

def count(v):
    need(type(v) is int and v >= 0, 'INVALID_COUNTER')
    return v

def private_file(p):
    s=p.lstat()
    need(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and s.st_nlink==1 and not s.st_mode&0o077, 'UNTRUSTED_PRIVATE_FILE')
    return s

def private_directory(p):
    s=p.lstat()
    need(stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and not s.st_mode&0o077, 'UNTRUSTED_PRIVATE_DIRECTORY')

def validate_report(v,root,journal):
    need(v['status']=='COMPLETE' and v['pipeline']=='lock_free_fixed_slot_pool', 'ENGINE_INCOMPLETE')
    n=count(v['recorded'])
    need(v['equal_track_count'] is True and len(v['tracks'])==2 and all(count(t['packets'])==n for t in v['tracks']), 'TRACK_CONSERVATION')
    need(all(count(v[k])==0 for k in ('pool_drops','capture_errors','kernel_drops')), 'CAPTURE_LOSS')
    need(all(count(v['retirement'][k])==0 for k in ('incomplete_slots_at_eof','errors')), 'UNRETIRED_PACKETS')
    p=v['proof_admission']
    need(p['mode']=='AUTHENTICATED_LOCAL_IPC_V11_16' and p['degraded'] is False and p['auto_mitigation'] is False and p['source_ip_is_proof'] is False and count(p['root_failures'])==0, 'CONTROL_INCOMPLETE')
    nr=count(p['root_records'])
    need(count(p['permits_admitted'])==nr, 'ADMISSION_COUNT_MISMATCH')
    rs=private_file(root);js=private_file(journal)
    need(rs.st_size==128+512*nr and js.st_size>=64 and (js.st_size-64)%256==0,'EXPORT_GEOMETRY')
    with root.open('rb') as f: rb=f.read(128)
    with journal.open('rb') as f: jb=f.read(64)
    nonce=v['run_nonce']
    need(isinstance(nonce,str) and re.fullmatch('[0-9a-f]{32}',nonce) is not None and rb[48:64].hex()==nonce, 'RUN_NONCE_MISMATCH')
    need(rb[:8]==b'HFXNR16\x01' and jb[:8]==b'HFXJ15\0\1' and rb[32:48]==jb[16:32],'JOURNAL_BINDING')
    return nr

def run(a, source_gate=None, review_gate=None):
    # No extra engine arguments accepted: no iface, kernel replay or live mode.
    need(a.pcap.is_file(), 'CAPTURE_MISSING')
    with a.pcap.open('rb') as f: magic=f.read(4)
    need(magic in (b'\xd4\xc3\xb2\xa1',b'\xa1\xb2\xc3\xd4',b'\x4d\x3c\xb2\xa1',b'\xa1\xb2\x3c\x4d',b'\x0a\x0d\x0d\x0a'), 'NOT_PCAP')
    source=source_gate.inventory(a.pcap) if source_gate else None
    private_file(a.issuer);private_directory(a.run_dir.parent);private_directory(a.evidence_dir)
    review = review_gate.prepare(a, source) if review_gate else None
    a.run_dir.mkdir(mode=0o700) # no reuse of an old engine report/export
    root=a.run_dir/'root.bin';journal=a.run_dir/'journal.bin';sock=a.run_dir/'control.sock'
    cmd=[str(a.engine.resolve()),'--pcap',str(a.pcap.resolve()),'--l7-memory','--sort-clock','capture','--rate-clock','capture','--history-clock','capture','--candidate-gates','--slots',str(a.slots),'--frame-slots',str(a.frame_slots),'--shards',str(a.shards),'--pace-us',str(a.pace_us),'--control-socket',str(sock.resolve()),'--control-pubkey',str(a.issuer.resolve()),'--control-journal',str(journal.resolve()),'--control-root',str(root.resolve())]
    if review_gate:
        cmd.extend(review_gate.engine_args(a))
    start=time.monotonic()
    # Synchronous child exit is mandatory. External authorized reviewer may
    # use existing control protocol; this wrapper never sends a permit.
    with (a.run_dir/'engine.json').open('x') as out,(a.run_dir/'engine.stderr').open('x') as err:
        r=subprocess.run(cmd,stdout=out,stderr=err,timeout=a.timeout)
    elapsed=time.monotonic()-start
    need(r.returncode==0,'ENGINE_EXIT_NONZERO')
    v=json.loads((a.run_dir/'engine.json').read_text())
    nr=validate_report(v,root,journal)
    if source_gate:
        need(source==source_gate.inventory(a.pcap), 'CAPTURE_CHANGED_DURING_RUN')
        source_gate.check_report(v,source)
        source_gate.check_export_boot(root,journal)
        (a.run_dir/'source_inventory.json').write_text(json.dumps(source,sort_keys=True)+'\n')
    if review_gate:
        review_gate.validate(a, review, v, root, journal, nr)
    if nr==0:
        return {'status':'NO_ADMITTED_EVIDENCE','recorded':v['recorded'],'engine_seconds':elapsed,'native_publication':False,'independent_labels':'NOT_QUALIFIED'}
    cmd=[str(a.publisher.resolve()),str(a.catalog.resolve()),str(a.forest),str(a.device),str(a.inode),str(a.limit),str(a.initial_root),str(a.issuer.resolve()),str(a.evidence_dir.resolve()),str(a.owner),str(root.resolve()),str(journal.resolve())]
    for path,sid,limit,dev,ino in a.slab:
        cmd.extend([str(Path(path).resolve()),sid,limit,dev,ino])
    start=time.monotonic()
    p=subprocess.run(cmd,capture_output=True,text=True,timeout=a.timeout)
    (a.run_dir/'publication.stdout').write_text(p.stdout)
    (a.run_dir/'publication.stderr').write_text(p.stderr)
    need(p.returncode==0,'NATIVE_PUBLICATION_HOLD')
    m=re.fullmatch(r'status=0 source=(\d+) staged=(\d+) verified=(\d+) published=(\d+)\n?',p.stdout)
    need(m is not None,'PUBLISHER_REPORT_INVALID')
    source,staged,verified,published=map(int,m.groups())
    need(source==nr and staged<=source and published<=verified and verified>=source,'PUBLISHER_COUNT_MISMATCH')
    return {'status':'HISTORICAL_PUBLICATION_PASS','recorded':v['recorded'],'engine_seconds':elapsed,'publication_seconds':time.monotonic()-start,'source_records':source,'staged':staged,'verified':verified,'published':published,'independent_labels':'NOT_QUALIFIED'}

def main(source_gate=None, review_gate=None):
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('engine','pcap','run-dir','publisher','catalog','issuer','evidence-dir'):
        p.add_argument('--'+k,type=Path,required=True)
    for k in ('forest','device','inode','limit','initial-root','owner'):
        p.add_argument('--'+k,type=int,required=True)
    p.add_argument('--slab',nargs=5,action='append',required=True,metavar=('PATH','ID','LIMIT','DEVICE','INODE'))
    for k,d in (('slots',16384),('frame-slots',512),('shards',2),('pace-us',0),('timeout',300)):
        p.add_argument('--'+k,type=int,default=d)
    if review_gate:
        review_gate.configure(p)
    a=p.parse_args()
    try:
        print(json.dumps(run(a,source_gate,review_gate),sort_keys=True));return 0
    except (Hold,OSError,ValueError,KeyError,TypeError,subprocess.TimeoutExpired) as e:
        print(json.dumps({'status':'HOLD','reason':str(e),'publication_may_have_committed':True},sort_keys=True));return 1
if __name__=='__main__':raise SystemExit(main())
