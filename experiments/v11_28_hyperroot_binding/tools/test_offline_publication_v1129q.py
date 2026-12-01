#!/usr/bin/env python3
"""Actual offline wrapper / detached reviewer / pinned K authority; synthetic only."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, PrivateFormat, NoEncryption

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
from test_qualification_v1113 import Bundle,frame,put
from test_live_pools import pcaps
from qualify_attack import evaluate
from issue_proof_permit import issue
from ndr_control_cli import request_claim,submit
import run_offline_publication_v1129q as gate
from run_offline_publication_v1129l import Hold
import capture_inventory_v1129m as inventory

def raw_public(key):
    return key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)

def private(path,data):
    path.write_bytes(data);path.chmod(0o600)
    return path

def exact_bundle(b,capture,candidate_id='synthetic-window-001'):
    """Test fixture only: independent lab attestations on actual replay bytes."""
    data=capture.read_bytes()
    (b.root/'trace.pcap').write_bytes(data)
    sha=hashlib.sha256(data).hexdigest()
    start=1600000000*10**9;end=start+10**9
    common=dict(candidate_id=candidate_id,capture_sha256=sha,start_ns=start,end_ns=end)
    b.candidate.update(common);b.evidence.update(common)
    b.evidence['counts']={'packets':4800,'wire_bytes':259200,'tcp_syn':4800}
    b.candidate['evidence_sha256']=put(b.root/'facts.json',b.evidence)
    b.labels={'schema':'hfx.ndr.labels.v1','capture_sha256':sha,'windows':[dict(vector='G02',target=b.target,start_ns=start,end_ns=end,label='ATTACK')]}
    b.candidate['label_sha256']=put(b.root/'labels.json',b.labels)
    b.candidate_sha=put(b.root/'candidate.json',b.candidate)
    b.support.update(start_ns=start,end_ns=end)
    support_sha=put(b.root/'independent_support.json',b.support)
    binding={'candidate_sha256':b.candidate_sha,'evidence_sha256':b.candidate['evidence_sha256'],'label_sha256':b.candidate['label_sha256']}
    for name in ('alice','bob'):
        b.write_signed(name,dict(schema='hfx.ndr.review.v1',key_id=name,principal_id=name,method='independent_packet_review',verdict='ATTACK_CONFIRMED',**binding))
    b.write_signed('telemetry',dict(schema='hfx.ndr.impact.v1',key_id='telemetry',principal_id='telemetry',source='service_telemetry',observation='SERVICE_DEGRADATION',start_ns=start,end_ns=end,support_sha256=support_sha,**binding))
    b.save();b.trust_file.chmod(0o600)
    return evaluate(b.root/'bundle.json',b.trust_file)

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--build',type=Path,required=True)
    ap.add_argument('--kbuild',type=Path,required=True)
    ap.add_argument('--mode',choices=('native','ubsan','asan'),default='native')
    ap.add_argument('--scenario',choices=('good','wrong-cert','empty','preflight'),default='good')
    a=ap.parse_args()
    with tempfile.TemporaryDirectory(prefix='ndr-q-') as td:
        w=Path(td);cap=w/'capture.pcap';cap.write_bytes(pcaps([frame()]*4800))
        runtime=Ed25519PrivateKey.generate();bridge=Ed25519PrivateKey.generate()
        rkey=private(w/'runtime.key',runtime.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()))
        bkey=private(w/'bridge.key',bridge.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()))
        pub=private(w/'bridge.pub',raw_public(bridge))
        b=Bundle(w);b.trust_file.chmod(0o600)
        # Original P-style fixture is a different capture, valid independently.
        mismatch=evaluate(b.root/'bundle.json',b.trust_file)
        assert mismatch['capture_sha256']!=hashlib.sha256(cap.read_bytes()).hexdigest()
        dest=w/'stage';dest.mkdir(mode=0o700)
        cat,p,q=(w/x for x in ('forest.bin','slab17.bin','slab29.bin'))
        def boot(kind,owner,slab,limit,initial):
            data=struct.pack('!8Q',0x4852424f4f543031,0x1000000000000|kind,77,owner,slab,256,limit,initial)+raw_public(bridge)+bytes(32)
            return data+bytes(x^255 for x in data)
        for f,body in ((cat,boot(1,0,0,256+128*32,101)),(p,boot(2,7,17,1024,0)),(q,boot(2,7,29,1024,0))):private(f,body)
        def pin(f):s=f.stat();return s.st_dev,s.st_ino
        cp,sp,qp=pin(cat),pin(p),pin(q)
        def helper(action):
            return subprocess.check_output(list(map(str,(a.kbuild/'lookup',action,cat,dest,pub,p,q,*cp,*sp,*qp))),text=True)
        helper('provision')
        def snapshot():return [f.read_bytes() for f in (cat,p,q)]+[(f.name,f.read_bytes()) for f in sorted(dest.iterdir())]
        before=snapshot()
        engine=a.build/('ndr_live_pools_control'+('' if a.mode=='native' else '_'+a.mode))
        run=w/'run'
        args=list(map(str,(sys.executable,ROOT/'tools/run_offline_publication_v1129q.py','--engine',engine,'--pcap',cap,'--run-dir',run,'--publisher',a.kbuild/'hr_ndr_publish_closed','--catalog',cat,'--forest',77,'--device',cp[0],'--inode',cp[1],'--limit',256+128*32,'--initial-root',101,'--issuer',pub,'--runtime-key',rkey,'--evidence-dir',dest,'--owner',7,'--slab',p,17,1024,*sp,'--slab',q,29,1024,*qp,'--slots',8192,'--frame-slots',512,'--pace-us',2500,'--timeout',40)))
        reviewed=args+['--bundle',str(b.root/'bundle.json'),'--review-trust',str(b.trust_file)]
        def direct(cmd):
            r=subprocess.run(cmd,capture_output=True,text=True,timeout=45)
            return r,json.loads(r.stdout)
        if a.scenario=='preflight':
            r,v=direct(reviewed)
            assert r.returncode==1 and v['reason']=='REVIEW_REPLAY_CAPTURE_MISMATCH',v
            assert snapshot()==before and not run.exists()
            cert=exact_bundle(b,cap)
            # Identity pins must reject same-path changes, even when a file remains private.
            options=argparse.Namespace(bundle=[b.root/'bundle.json'],review_trust=b.trust_file,expect_no_evidence=False,runtime_key=rkey,issuer=pub,pcap=cap)
            for path,reason in ((b.trust_file,'REVIEW_TRUST_CHANGED'),(rkey,'REVIEW_IDENTITY_CHANGED'),(pub,'REVIEW_IDENTITY_CHANGED')):
                prepared=gate.prepare(options,inventory.inventory(cap))
                original=path.read_bytes()
                path.write_bytes(original+b'X')
                try:
                    gate.verify_identities(options,prepared[-1])
                    raise AssertionError('changed identity accepted')
                except Hold as exc:assert str(exc)==reason,str(exc)
                finally:path.write_bytes(original)
            assert snapshot()==before and not run.exists()
            # Duplicate bundles, missing review and same identity are separate preflight HOLDs.
            r,v=direct(reviewed+['--bundle',str(b.root/'bundle.json')])
            assert r.returncode==1 and v['reason']=='DUPLICATE_EXPECTED_CERTIFICATE',v
            assert snapshot()==before and not run.exists()
            b.bundle['reviews']=[];b.save()
            r,v=direct(reviewed)
            assert r.returncode==1 and v['reason']=='TWO_REVIEWS_REQUIRED',v
            assert snapshot()==before and not run.exists()
            r,v=direct(args)
            assert r.returncode==1 and v['reason']=='EXPLICIT_REVIEW_OR_NO_EVIDENCE_REQUIRED',v
            r,v=direct(args+['--expect-no-evidence','--runtime-key',str(bkey)])
            assert r.returncode==1 and v['reason']=='RUNTIME_AND_BRIDGE_IDENTITY_MUST_DIFFER',v
            assert snapshot()==before and not run.exists()
            print('PASS preflight: exact capture mismatch, duplicate certificates, missing independent reviews, ambiguous mode, shared identity, changed trust/runtime/issuer pins; no engine launch or publication')
            return
        cert=exact_bundle(b,cap)
        if a.scenario=='wrong-cert':
            otherdir=w/'other';otherdir.mkdir()
            other=Bundle(otherdir)
            exact_bundle(other,cap,'other-synthetic-window')
            # External issuer is trusted for signing but this certificate is not declared.
            issued=other
        else:issued=b
        cmd=args+['--expect-no-evidence'] if a.scenario=='empty' else reviewed
        proc=subprocess.Popen(cmd,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            if a.scenario!='empty':
                deadline=time.monotonic()+25
                claim=None
                while time.monotonic()<deadline and proc.poll() is None:
                    if (run/'claim.sock').exists():
                        try:claim=request_claim(run/'claim.sock',issued.root/'candidate.json');break
                        except (OSError,RuntimeError):pass
                    time.sleep(.025)
                if claim is None:
                    if proc.poll() is None:proc.kill()
                    out,err=proc.communicate(timeout=10)
                    report=(run/'engine.json').read_text() if (run/'engine.json').exists() else ''
                    raise AssertionError(('claim unavailable',out,err,report[-3500:]))
                claim_path=w/'claim.json';put(claim_path,claim)
                permit=issue(issued.root/'bundle.json',issued.trust_file,claim_path,raw_public(runtime).hex(),bkey)
                permit_path=private(w/'permit.bin',permit)
                assert submit(run/'control.sock',permit_path)=='MAILBOX_SUBMITTED_NOT_ADMITTED'
            out,err=proc.communicate(timeout=45);v=json.loads(out)
            if a.scenario=='good':
                assert proc.returncode==0 and v['status']=='HISTORICAL_PUBLICATION_PASS' and v['published']==v['source_records']==1,(v,err)
                assert helper('verify').startswith('native_node=18446744069414584320')
                assert p.stat().st_size==512 and q.stat().st_size==256
                stable=snapshot()
                # Run-dir reuse must not overwrite the accepted export.
                r,v2=direct(reviewed);assert r.returncode==1 and v2['status']=='HOLD' and snapshot()==stable
            elif a.scenario=='wrong-cert':
                assert proc.returncode==1 and v['reason']=='UNEXPECTED_SIGNED_CERTIFICATE',(v,err)
                assert snapshot()==before and not (run/'publication.stdout').exists()
            else:
                assert proc.returncode==0 and v['status']=='NO_ADMITTED_EVIDENCE' and snapshot()==before,(v,err)
            print(json.dumps({'scenario':a.scenario,'mode':a.mode,'result':v,'synthetic_only':True},sort_keys=True))
        finally:
            if proc.poll() is None:proc.kill();proc.communicate(timeout=10)

if __name__=='__main__':main()
