#!/usr/bin/env python3
"""Offline fault qualification of actual engine; test-only linker wrappers."""
import json,os,subprocess,tempfile
from pathlib import Path
from smoke_engine_v1129n import scenarios,pcap,pcapng
ROOT=Path(__file__).resolve().parents[1]
MODES={'native':['-O2'],'ubsan':['-O1','-fsanitize=undefined','-fno-sanitize-recover=all'],'asan':['-O1','-fsanitize=address,undefined','-fno-sanitize-recover=all','-no-pie']}
with tempfile.TemporaryDirectory() as td:
    w=Path(td);frames=scenarios()['http'];p=w/'http.pcap';p.write_bytes(pcap(frames));q=w/'http.pcapng';q.write_bytes(pcapng(frames));t=w/'torn.pcap';t.write_bytes(p.read_bytes()[:-1]);n=w/'empty.pcap';n.write_bytes(pcap([]))
    for name,flags in MODES.items():
        exe=w/name
        subprocess.run([os.environ.get('CC','cc'),'-std=c11','-Wall','-Wextra','-Werror','-pedantic','-pthread',*flags,'src/ndr_live_pools.c','tests/capture_fault_v1129o.c','-lm','-Wl,--wrap=fread,--wrap=ferror,--wrap=clock_gettime','-o',str(exe)],cwd=ROOT,check=True)
        for path,mode,rc,records,errors,clocks in ((p,'none',0,6,0,0),(n,'none',0,0,0,0),(p,'read',1,0,1,0),(p,'clock',1,5,0,1),(q,'clock',1,5,0,1),(t,'none',1,5,1,0)):
            r=subprocess.run([str(exe),'--pcap',str(path),'--l7-memory','--sort-clock','capture'],env={**os.environ,'NDR_TEST_FAULT':mode},capture_output=True,text=True,timeout=20)
            v=json.loads(r.stdout)
            assert (r.returncode,v['recorded'],v['capture_errors'],v['clock_failures'],v['status'])==(rc,records,errors,clocks,'INCOMPLETE' if rc else 'COMPLETE'),(name,path,mode,r.returncode,v,r.stderr)
            assert 'Sanitizer' not in r.stderr and 'runtime error:' not in r.stderr,r.stderr
            print(f'{name} {path.name} fault={mode} exit={rc} recorded={records} capture_errors={errors} clock_failures={clocks} PASS',flush=True)
print('PASS: 18 actual engine cases; injected read and clock errors, torn record, clean EOF, memory cleanup')
