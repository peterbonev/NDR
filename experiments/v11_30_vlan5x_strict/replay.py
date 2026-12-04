#!/usr/bin/env python3
import os, pathlib, struct, subprocess, sys, tempfile
HERE=pathlib.Path(__file__).resolve().parent
sys.path.insert(0,str(pathlib.Path(sys.argv[1]).resolve()))
from qualify import fixtures, packets, oracle
from test_decoder import expected
with tempfile.TemporaryDirectory() as td:
    root=pathlib.Path(td);classic,mixed,churn,_=fixtures(root/'fixtures');paths=[*classic,mixed,churn]
    assert oracle(paths)['records']==9216
    data=bytearray();want=[]
    for path in paths:
        for dlt,b,_ in packets(path):
            data+=struct.pack('<HH',dlt,len(b))+b;want.append(expected(dlt,b))
    for cc in ('gcc','clang'):
        for mode,flags in [('native',['-O2']),('asan-ubsan',['-O1','-g','-fsanitize=address,undefined','-fno-sanitize-recover=all','-fno-pie','-no-pie'])]:
            exe=root/'probe';subprocess.run([cc,'-std=c11','-Wall','-Wextra','-Werror','-pedantic',*flags,str(HERE/'probe.c'),'-o',str(exe)],check=True)
            r=subprocess.run([str(exe)],input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True,timeout=30,env=dict(os.environ,ASAN_OPTIONS='detect_leaks=1:halt_on_error=1',UBSAN_OPTIONS='halt_on_error=1'))
            assert r.stdout.decode().splitlines()==want
            print(cc,mode,r.stderr.decode().strip())
