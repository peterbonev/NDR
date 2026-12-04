#!/usr/bin/env python3
"""Independent fixture expectations versus exact current decoder headers; NOT full engine."""
import os, pathlib, struct, subprocess, tempfile
from qualify import HERE, fixtures, packets, blob, require


def expected(dlt,b):
    off,tpos={1:(14,12),113:(16,14),276:(20,0),101:(0,None)}[dlt];tags=[]
    if tpos is not None:
        t=int.from_bytes(b[tpos:tpos+2],'big')
        while t in (0x8100,0x88a8,0x9100):
            c,t2=struct.unpack_from('!HH',b,off);tags.append(f'{t:04x}:{c:04x}:{c&4095}');off+=4;t=t2
    v=b[off]>>4
    if v==4:
        proto=b[off+9];src=b[off+12:off+16];dst=b[off+16:off+20];pos=off+(b[off]&15)*4
    else:
        proto=b[off+6];src=b[off+8:off+24];dst=b[off+24:off+40];pos=off+40
    sport,dport=struct.unpack_from('!HH',b,pos);flags=b[pos+13] if proto==6 else 0
    return ' '.join(map(str,[v,proto,sport,dport,flags,len(tags),src.hex(),dst.hex(),*tags]))


def main():
    src=HERE/'decoder';manifest=dict((name,h) for h,name in (line.split() for line in (HERE/'SOURCE_BLOBS').read_text().splitlines()))
    manifest['packet_record.h']='f817df3fb588b89b4c5b595434a350f38e6c6f13'
    for name in ('direct_core.h','direct_l2.h','ndr_vlan.h','ndr_wire.h','packet_record.h'):
        require(blob((src/name).read_bytes())==manifest[name],'decoder source drift: '+name)
    with tempfile.TemporaryDirectory() as td:
        root=pathlib.Path(td);classic,mixed,churn,_=fixtures(root/'fixtures');data=bytearray();want=[]
        for path in [*classic,mixed,churn]:
            for dlt,b,_ in packets(path):
                data+=struct.pack('<HH',dlt,len(b))+b;want.append(expected(dlt,b))
        require(len(want)==9216,'fixture count mismatch')
        for cc in ('gcc','clang'):
            for mode,flags in [('native',['-O2']),('asan-ubsan',['-O1','-g','-fsanitize=address,undefined','-fno-sanitize-recover=all','-fno-pie','-no-pie'])]:
                exe=root/'probe';subprocess.run([cc,'-std=c11','-Wall','-Wextra','-Werror','-pedantic',*flags,str(src/'probe.c'),'-o',str(exe)],check=True)
                r=subprocess.run([str(exe)],input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True,timeout=30,env=dict(os.environ,ASAN_OPTIONS='detect_leaks=1:halt_on_error=1',UBSAN_OPTIONS='halt_on_error=1'))
                require(r.stdout.decode().splitlines()==want,'decoder field mismatch: '+cc+' '+mode)
                print(cc,mode,r.stderr.decode().strip())
    print('PASS 36864 independent per-record field comparisons; not full engine')


if __name__=='__main__':main()
