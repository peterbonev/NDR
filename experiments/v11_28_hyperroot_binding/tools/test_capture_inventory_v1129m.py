#!/usr/bin/env python3
"""Container fixtures and differential probe of the pinned native PCAPNG reader."""
import argparse
import copy
from pathlib import Path
import struct
import subprocess
import tempfile
from capture_inventory_v1129m import inventory,check_report,InventoryHold

KEYS=('records','wire_bytes','captured_bytes','truncated_records','sections','opaque_blocks')

def classic(endian,ns,frames):
    magic=0xa1b23c4d if ns else 0xa1b2c3d4
    return struct.pack(endian+'IHHIIII',magic,2,4,0,0,65535,1)+b''.join(struct.pack(endian+'IIII',7,1,len(b),wire)+b for b,wire in frames)

def block(e,k,body):
    n=len(body)+12
    assert n%4==0
    return struct.pack(e+'II',k,n)+body+struct.pack(e+'I',n)

def shb(e):return block(e,0x0a0d0d0a,struct.pack(e+'IHHq',0x1a2b3c4d,1,0,-1))
def idb(e,dlt=1,snap=65535):return block(e,1,struct.pack(e+'HHI',dlt,0,snap))
def epb(e,i,data,wire):return block(e,6,struct.pack(e+'IIIII',i,0,1000000,len(data),wire)+data+bytes((-len(data))%4))

def report(s):
    track={'packets':s['records'],'bytes':s['wire_bytes']}
    return {'recorded':s['records'],'source_snaplen_truncated_records':s['truncated_records'],'immediate':dict(track),'tracks':[dict(track),dict(track)],'capture_formats':{'direct_native_pcapng_packets':s['records'] if s['format']=='pcapng' else 0,'native_pcapng_sections':s['sections'],'opaque_blocks':s['opaque_blocks']}}

def reject(fn):
    try:fn()
    except (InventoryHold,OSError):return
    raise AssertionError('unexpected acceptance')

def main():
    p=argparse.ArgumentParser();p.add_argument('--probe',type=Path,action='append',required=True);a=p.parse_args()
    with tempfile.TemporaryDirectory() as td:
        f=Path(td)/'capture';frames=[(b'x'*60,60),(b'y'*48,64)]
        for endian in ('<','>'):
            for ns in (False,True):
                f.write_bytes(classic(endian,ns,frames));s=inventory(f)
                assert tuple(s[k] for k in KEYS)==(2,124,108,1,0,0)
        ng=shb('<')+idb('<')+idb('<',101)+epb('<',0,*frames[0])+epb('<',1,*frames[1])+block('<',4,b'')+shb('>')+idb('>',276)+epb('>',0,b'z'*40,40)
        f.write_bytes(ng);s=inventory(f);assert tuple(s[k] for k in KEYS)==(3,164,148,1,2,1) and s['link_types']==[1,101,276]
        for probe in a.probe:
            assert tuple(map(int,subprocess.check_output([str(probe),str(f)],text=True).split()))==tuple(s[k] for k in KEYS)
        # Nine malformed containers; four are checked against native parser too.
        bad_ng=[ng[:-1],shb('<')+idb('<')+epb('<',1,b'x'*60,60),shb('<')+idb('<')+block('<',3,struct.pack('<I',60)+b'x'*60),shb('<')+idb('<')+epb('<',0,b'x'*60,50)]
        for bad in bad_ng:
            f.write_bytes(bad);reject(lambda:inventory(f))
            for probe in a.probe:assert subprocess.run([str(probe),str(f)],capture_output=True).returncode==1
        raw=classic('<',False,frames)
        for bad in (raw[:-1],raw[:25],raw[:28]+struct.pack('<I',10**6)+raw[32:],b'not capture',shb('<')+idb('<',1,32)+epb('<',0,b'x'*60,60)):
            f.write_bytes(bad);reject(lambda:inventory(f))
        f.write_bytes(ng);v=report(s);check_report(v,s)
        for field in ('recorded','source_snaplen_truncated_records','immediate','tracks','capture_formats'):
            bad=copy.deepcopy(v)
            if field=='immediate':bad[field]['bytes']-=1
            elif field=='tracks':
                for t in bad[field]:t['packets']-=1
            elif field=='capture_formats':bad[field]['native_pcapng_sections']-=1
            else:bad[field]-=1
            reject(lambda:check_report(bad,s))
        link=f.with_name('link');link.symlink_to(f);reject(lambda:inventory(link))
    print('PASS: 4 classic PCAP byte-order/resolution cases; mixed-endian multi-interface PCAPNG; native probe parity; 9 malformed container HOLD; 5 source/report mismatch HOLD; symlink HOLD')
if __name__=='__main__':main()
