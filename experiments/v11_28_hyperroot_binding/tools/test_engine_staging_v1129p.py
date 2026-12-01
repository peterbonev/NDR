#!/usr/bin/env python3
"""Actual closed engine export -> bundled historical importer (not K native publication).
Uses the existing laboratory-only independent-review fixture; no real attack truth.
All transient source, key and destination data remain in private temporary directories.
"""
import argparse
import ctypes
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import unittest
from capture_inventory_v1129m import inventory,check_report,check_export_boot
from run_offline_publication_v1129l import validate_report

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'))
import test_control_integration_v1116 as lab

MODES={'native':['-O2'],'ubsan':['-O1','-fsanitize=undefined','-fno-sanitize-recover=all'],'asan':['-O1','-fsanitize=address,undefined','-fno-sanitize-recover=all','-no-pie']}
BINARIES={'native':'ndr_live_pools_control','ubsan':'ndr_live_pools_control_ubsan','asan':'ndr_live_pools_control_asan'}
ROOT_G02=0x4e440102

def snapshot(path):
    return {f.name:f.read_bytes() for f in path.iterdir()}

class Handoff(lab.ControlIntegration):
    def capture_preflight(self,capture):
        return inventory(capture)

    def closed_export(self,capture,source_before,root,journal,pub,report):
        source=inventory(capture)
        self.assertEqual(source,source_before)
        check_report(report,source)
        self.assertEqual(report['clock_failures'],0)
        self.assertEqual(validate_report(report,root,journal),1)
        check_export_boot(root,journal)
        src=root.read_bytes()[128:]
        self.assertEqual(len(src),512)
        external=struct.unpack_from('!Q',src,24)[0]
        self.assertEqual(external,(ROOT_G02<<32)|1)
        dest=root.parent/'stage';dest.mkdir(mode=0o700)
        def absorb(r=root,j=journal,k=pub,d=dest,ok=True):
            v=subprocess.run([str(self.importer),str(r),str(j),str(k),str(d)],capture_output=True,text=True,timeout=20)
            self.assertNotIn('Sanitizer',v.stderr);self.assertNotIn('runtime error:',v.stderr)
            self.assertEqual(v.returncode,0 if ok else 1,(v.stdout,v.stderr))
            return json.loads(v.stdout) if ok else None
        # All rejects must leave this initially empty destination untouched.
        wrong=root.parent/'wrong.pub';wrong.write_bytes(bytes(32));wrong.chmod(0o600)
        torn_r=root.parent/'torn_root.bin';torn_r.write_bytes(root.read_bytes()[:-1]);torn_r.chmod(0o600)
        torn_j=root.parent/'torn_journal.bin';torn_j.write_bytes(journal.read_bytes()[:-1]);torn_j.chmod(0o600)
        for args in ({'k':wrong},{'r':torn_r},{'j':torn_j}):
            absorb(ok=False,**args);self.assertEqual(snapshot(dest),{})
        first=absorb();self.assertEqual(first['source_records'],1)
        self.assertEqual(first['added'],{'G01':0,'G02':1,'G04':0})
        self.assertFalse(first['reapplies_live_permits'])
        frozen=snapshot(dest)
        self.assertEqual(len(frozen['ndr_g02.bin']),128+640)
        # Each CLI call is a fresh process, reopening the persistent files.
        retry=absorb();self.assertEqual(retry['added'],{'G01':0,'G02':0,'G04':0})
        self.assertEqual(snapshot(dest),frozen)
        # Read through the actual native direct-read API, not a Python decoder.
        lib=ctypes.CDLL(str(self.reader))
        read=lib.hr_ndr_read_record;read.argtypes=[ctypes.c_char_p,ctypes.c_void_p,ctypes.c_uint32,ctypes.c_uint32,ctypes.c_void_p];read.restype=ctypes.c_int
        out=(ctypes.c_ubyte*512)();key=(ctypes.c_ubyte*32).from_buffer_copy(pub.read_bytes());bad=(ctypes.c_ubyte*32)()
        path=os.fsencode(dest/'ndr_g02.bin')
        self.assertEqual(read(path,key,ROOT_G02,1,out),0);self.assertEqual(bytes(out),src)
        self.assertNotEqual(read(path,key,ROOT_G02,2,out),0)
        self.assertNotEqual(read(path,bad,ROOT_G02,1,out),0)
        # A separate deliberately damaged destination must HOLD without repair.
        damaged=root.parent/'damaged';damaged.mkdir(mode=0o700)
        for name,data in frozen.items():
            f=damaged/name;f.write_bytes(data);f.chmod(0o600)
        with (damaged/'ndr_g02.bin').open('ab') as f:f.write(b'X')
        damaged_before=snapshot(damaged)
        absorb(d=damaged,ok=False);self.assertEqual(snapshot(damaged),damaged_before)
        self.assertEqual(snapshot(dest),frozen)
        print(json.dumps({'mode':self.mode,'engine_records':source['records'],'wire_bytes':source['wire_bytes'],'closed_signed_records':1,'staged':1,'retry_added':0,'external_locator':hex(external),'readback':'EXACT','negative_imports':4,'negative_reads':2,'native_K':'PENDING_SEPARATE_TEST' if self.k_cli else 'NOT_EXECUTED','real_corpus':'NOT_QUALIFIED'},sort_keys=True),flush=True)
        if self.k_cli:k_handoff(self,root,journal,pub)

def k_handoff(case,root,journal,pub):
    """Optional actual K qualification, only with the pinned upstream build.
    Separate forest and staging from the older importer test. Never live proof.
    """
    work=root.parent/'k';work.mkdir(mode=0o700)
    dest=work/'stage';dest.mkdir(mode=0o700)
    cat,p,q=(work/name for name in ('forest.bin','slab17.bin','slab29.bin'))
    key=pub.read_bytes()
    def boot(kind,owner,slab,limit,initial):
        data=struct.pack('!8Q',0x4852424f4f543031,0x1000000000000|kind,77,owner,slab,256,limit,initial)+key+bytes(32)
        return data+bytes(x^255 for x in data)
    for path,b in ((cat,boot(1,0,0,256+128*32,101)),(p,boot(2,7,17,1024,0)),(q,boot(2,7,29,1024,0))):
        path.write_bytes(b);path.chmod(0o600)
    def pin(path):
        s=path.stat();return s.st_dev,s.st_ino
    cp,sp,qp=pin(cat),pin(p),pin(q)
    def invoke(exe,*args,ok=True):
        r=subprocess.run(list(map(str,(exe,*args))),text=True,capture_output=True,timeout=30)
        case.assertEqual(r.returncode,0 if ok else 1,(r.stdout,r.stderr));return r.stdout.strip()
    def helper(action):return invoke(case.k_helper,action,cat,dest,pub,p,q,*cp,*sp,*qp)
    def cli(r,j,k=pub,ok=True):
        return invoke(case.k_cli,cat,77,*cp,256+128*32,101,k,dest,7,r,j,p,17,1024,*sp,q,29,1024,*qp,ok=ok)
    def frozen():return [f.read_bytes() for f in (cat,p,q)],snapshot(dest)
    helper('provision');before=frozen()
    for r,j,k in ((root,journal,root.parent/'wrong.pub'),(root.parent/'torn_root.bin',journal,pub),(root,root.parent/'torn_journal.bin',pub)):
        cli(r,j,k,ok=False);case.assertEqual(frozen(),before)
    case.assertEqual(cli(root,journal),'status=0 source=1 staged=1 verified=1 published=1')
    case.assertEqual(p.stat().st_size,512);case.assertEqual(q.stat().st_size,256)
    stable=frozen();identity=helper('verify');case.assertEqual(frozen(),stable)
    case.assertEqual(cli(root,journal),'status=0 source=1 staged=0 verified=1 published=0')
    case.assertEqual(cli('--reconcile','-'),'status=0 source=0 staged=0 verified=1 published=0')
    case.assertEqual(helper('verify'),identity);case.assertEqual(frozen(),stable)
    print(json.dumps({'mode':case.mode,'native_K':'PASS','identity':identity,'native_published':1,'retry_added':0,'reconcile_added':0,'negative_imports':3,'real_corpus':'NOT_QUALIFIED'},sort_keys=True),flush=True)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--build',type=Path,required=True);p.add_argument('--hyperroot',type=Path,help='Exact K source checkout; optional actual native handoff');a=p.parse_args()
    import tempfile
    with tempfile.TemporaryDirectory(prefix='ndr-p-') as td:
        w=Path(td);cc=os.environ.get('CC','cc');src='integrations/hyperroot/hr_ndr_absorb.c'
        common=[cc,'-std=c11','-Wall','-Wextra','-Werror','-pedantic']
        reader=w/'libreader.so'
        subprocess.run([*common,'-O2','-DHR_NDR_LIB_ONLY','-fPIC','-shared',src,'-lcrypto','-o',str(reader)],cwd=ROOT,check=True)
        k_cli=k_helper=None
        if a.hyperroot:
            upstream=a.hyperroot.resolve(strict=True);kbuild=w/'kbuild'
            subprocess.run(['sh',str(ROOT/'integrations/hyperroot/build_forest_v1129k.sh'),str(upstream),str(kbuild)],check=True)
            k_cli=kbuild/'hr_ndr_publish_closed';k_helper=kbuild/'lookup'
            subprocess.run([*common,'-O2','-I'+str(upstream/'include'),'tests/forest_handoff_v1129p.c','-L'+str(kbuild),'-lforest','-Wl,-rpath,'+str(kbuild),'-o',str(k_helper)],cwd=ROOT,check=True)
        for mode,flags in MODES.items():
            importer=w/mode
            subprocess.run([*common,*flags,src,'-lcrypto','-o',str(importer)],cwd=ROOT,check=True)
            case=Handoff('test_synthetic_external_proof_transport_and_durable_root')
            case.engine=(a.build/BINARIES[mode]).resolve(strict=True);case.importer=importer;case.reader=reader;case.mode=mode;case.k_cli=k_cli;case.k_helper=k_helper
            result=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite([case]))
            if not result.wasSuccessful():return 1
    print('PASS: 3 actual engine-to-bundled-staging runs; '+('3 actual K native handoffs' if a.hyperroot else 'K native publication not executed'))
    return 0
if __name__=='__main__':raise SystemExit(main())
