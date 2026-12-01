#!/usr/bin/env python3
"""Boundary tests: simulated engine, real K native publisher, synthetic signed evidence."""
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

FAKE='''#!/usr/bin/env python3
import json,os,shutil,sys
from pathlib import Path
args=sys.argv[1:]
def opt(name):return Path(args[args.index(name)+1])
mode=os.environ['L_MODE'];src=Path(os.environ['L_SOURCE'])
if mode=='exit':sys.exit(4)
if mode=='malformed':print('{');sys.exit(0)
root=opt('--control-root');journal=opt('--control-journal')
for srcname,dst in [('root.bin',root),('journal.bin',journal)]:
    shutil.copyfile(src/srcname,dst);dst.chmod(0o600)
raw=root.read_bytes();n=(len(raw)-128)//512
v={'status':'COMPLETE','pipeline':'lock_free_fixed_slot_pool','recorded':10,'equal_track_count':True,'tracks':[{'packets':10},{'packets':10}],'pool_drops':0,'capture_errors':0,'kernel_drops':0,'retirement':{'incomplete_slots_at_eof':0,'errors':0},'run_nonce':raw[48:64].hex(),'proof_admission':{'mode':'AUTHENTICATED_LOCAL_IPC_V11_16','degraded':False,'auto_mitigation':False,'source_ip_is_proof':False,'root_failures':0,'root_records':n,'permits_admitted':n}}
if mode=='drop':v['pool_drops']=1
if mode=='track':v['tracks'][0]['packets']=9
if mode=='degraded':v['proof_admission']['degraded']=True
if mode=='nonce':v['run_nonce']='00'*16
if mode=='count':v['proof_admission']['root_records']+=1
if mode=='torn':root.write_bytes(raw[:-1])
if mode=='bad-signature':
    bad=bytearray(raw);bad[128+96+178]^=1;root.write_bytes(bad)
if mode=='link':
    root.unlink();root.symlink_to(src/'root.bin')
print(json.dumps(v))
'''

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--hyperroot',type=Path,required=True);ap.add_argument('--build',type=Path,required=True);ap.add_argument('--setup',type=Path,required=True);a=ap.parse_args()
    sys.path.insert(0,str(a.hyperroot/'tests/py'));sys.path.insert(0,str(a.hyperroot/'tools'))
    from test_hr_ndr_binding_v1128 import fixture
    from qualify_forest_v1129i import boot
    wrapper=Path(__file__).with_name('run_offline_publication_v1129l.py')
    with tempfile.TemporaryDirectory(prefix='ndr-1129l-') as td:
        w=Path(td);source=fixture(w/'source',1);empty=fixture(w/'empty',2,())
        dest=w/'dest';dest.mkdir(mode=0o700);cat=w/'forest';p=w/'slab17';q=w/'slab29';key=source[2].read_bytes()
        for f,b in ((cat,boot(1,0,0,256+128*32,101,key)),(p,boot(2,7,17,1024,0,key)),(q,boot(2,7,29,1024,0,key))):f.write_bytes(b);f.chmod(0o600)
        def pin(f):s=f.stat();return s.st_dev,s.st_ino
        cp,sp,qp=pin(cat),pin(p),pin(q)
        subprocess.run(list(map(str,(a.setup,cat,dest,source[2],p,q,*cp,*sp,*qp))),check=True)
        engine=w/'fake_engine';engine.write_text(FAKE);engine.chmod(0o700)
        cap=w/'empty.pcap';cap.write_bytes(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
        def snapshot():return [f.read_bytes() for f in (cat,p,q)]+[(f.name,f.read_bytes()) for f in sorted(dest.iterdir())]
        def phase(name,mode='ok',src=source,status='HOLD',code=1):
            args=(sys.executable,wrapper,'--engine',engine,'--pcap',cap,'--run-dir',w/name,'--publisher',a.build/'hr_ndr_publish_closed','--catalog',cat,'--forest',77,'--device',cp[0],'--inode',cp[1],'--limit',256+128*32,'--initial-root',101,'--issuer',source[2],'--evidence-dir',dest,'--owner',7,'--slab',p,17,1024,*sp,'--slab',q,29,1024,*qp)
            env={**os.environ,'L_MODE':mode,'L_SOURCE':str(src[0].parent)}
            r=subprocess.run(list(map(str,args)),env=env,capture_output=True,text=True)
            assert r.returncode==code,(name,r.returncode,r.stdout,r.stderr)
            v=json.loads(r.stdout);assert v['status']==status,(name,v)
            return v
        before=snapshot()
        for mode in ('exit','malformed','drop','track','degraded','nonce','count','torn','link','bad-signature'):
            v=phase(mode,mode);assert snapshot()==before,mode
            if mode!='bad-signature':assert not (w/mode/'publication.stdout').exists(),mode
        phase('empty-run',src=empty,status='NO_ADMITTED_EVIDENCE',code=0);assert snapshot()==before
        v=phase('good',status='HISTORICAL_PUBLICATION_PASS',code=0);assert (v['source_records'],v['published'])==(3,3) and p.stat().st_size==1024
        before=snapshot();v=phase('retry',status='HISTORICAL_PUBLICATION_PASS',code=0);assert v['published']==v['staged']==0 and snapshot()==before
        phase('good');assert snapshot()==before
        print('PASS: 10 negative engine/export cases, zero admitted evidence, 3 native publications, byte-stable retry, reused run directory rejected; simulated engine / real K publisher')
if __name__=='__main__':main()
