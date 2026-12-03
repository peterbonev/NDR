#!/usr/bin/env python3
"""Synthetic offline two-capture lifecycle replay gate; no network I/O."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

BASE=1700000000
TIMES=(0,100,200,300,3000000)  # microseconds relative to BASE
PAYLOAD=100

def checksum(b):
    if len(b)%2:b+=b'\0'
    s=sum(struct.unpack('!'+str(len(b)//2)+'H',b))
    while s>>16:s=(s&65535)+(s>>16)
    return (~s)&65535

def frame(vid):
    src=bytes((10,0,0,1));dst=bytes((10,0,0,2))
    data=b'x'*PAYLOAD
    udp=struct.pack('!HHHH',50000,12345,8+len(data),0)
    c=checksum(src+dst+struct.pack('!BBH',0,17,len(udp)+len(data))+udp+data) or 65535
    udp=udp[:6]+struct.pack('!H',c)+data
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(udp),1,0,64,17,0,src,dst)
    ip=ip[:10]+struct.pack('!H',checksum(ip))+ip[12:]
    return bytes(12)+struct.pack('!HHHHH',0x88a8,100,0x8100,vid,0x0800)+ip+udp

def block(t,b):
    n=12+len(b);assert n%4==0
    return struct.pack('<II',t,n)+b+struct.pack('<I',n)

def write(path,vid,fmt):
    f=frame(vid)
    if fmt=='pcap':
        data=bytearray(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
        for us in TIMES:data+=struct.pack('<IIII',BASE+us//1000000,us%1000000,len(f),len(f))+f
    else:
        data=bytearray(block(0x0a0d0d0a,struct.pack('<IHHq',0x1a2b3c4d,1,0,-1))+block(1,struct.pack('<HHI',1,0,65535)))
        for us in TIMES:
            ticks=BASE*1000000+us
            data+=block(6,struct.pack('<IIIII',0,ticks>>32,ticks&0xffffffff,len(f),len(f))+f+b'\0'*((-len(f))%4))
    path.write_bytes(data)

def verify(path,vid,fmt):
    data=path.read_bytes();observed=[];off=24 if fmt=='pcap' else 0
    while off<len(data):
        if fmt=='pcap':
            sec,us,cap,wire=struct.unpack_from('<IIII',data,off);off+=16
            stamp=(sec-BASE)*1000000+us;f=data[off:off+cap];off+=cap
        else:
            t,n=struct.unpack_from('<II',data,off);assert n>=12 and n%4==0 and off+n<=len(data) and struct.unpack_from('<I',data,off+n-4)[0]==n
            if t!=6:assert t in (0x0a0d0d0a,1);off+=n;continue
            interface,hi,lo,cap,wire=struct.unpack_from('<IIIII',data,off+8);assert interface==0
            stamp=(hi<<32|lo)-BASE*1000000;f=data[off+28:off+28+cap];off+=n
        assert cap==wire==150 and len(f)==cap
        assert struct.unpack_from('!HHHHH',f,12)==(0x88a8,100,0x8100,vid,0x0800)
        ip=f[22:42];udp=f[42:];assert checksum(ip)==0 and struct.unpack_from('!H',ip,2)[0]==128
        assert struct.unpack_from('!HHH',udp)==(50000,12345,108)
        assert checksum(ip[12:20]+struct.pack('!BBH',0,17,len(udp))+udp)==0
        observed.append(stamp)
    assert off==len(data) and tuple(observed)==TIMES

def check_report(r,fmt):
    assert r['status']=='COMPLETE' and r['completion_failures']==0 and r['recorded']==10 and r['equal_track_count'],r
    m=r['attack_monitor'];idx=r['attack_index']
    assert m['schema']=='VLAN.5j-candidate' and m['complete'] and m['allocated_scopes']==2,m
    assert (m['alarm_openings'],m['recoveries'],m['active_scopes_at_end'],m['header_only_packets'],m['normal_packets'])==(2,2,0,2,8),m
    assert m['journal_records_emitted']==2 and m['trigger_stale']==0 and m['binding_errors']==0 and m['trigger_failures']==0,m
    assert m['source_bytes_captured']==1500 and m['source_bytes_captured']==m['source_bytes_fetched']+m['source_bytes_skipped'],m
    assert m['source_bytes_skipped']==(200 if fmt=='pcap' else 0),m
    assert idx['source_observations']==2 and idx['trigger_source_observations']==2 and idx['source_misses']==0,idx
    records=m['journal_records'];assert len(records)==2
    assert {tuple((t['tpid'],t['vid']) for t in e['vlan_domain']['tags']) for e in records}=={((0x88a8,100),(0x8100,200)),((0x88a8,100),(0x8100,201))},records
    for e in records:assert e['end_type']=='QUIET_HOLDDOWN' and e['epoch']==1 and e['header_packets']==1 and e['episode_wire_bytes']==300,e

def main():
    ap=argparse.ArgumentParser(description=__doc__);mode=ap.add_mutually_exclusive_group(required=True);mode.add_argument('--fixtures-only',action='store_true');mode.add_argument('--build',type=Path);a=ap.parse_args()
    with tempfile.TemporaryDirectory(prefix='ndr-vlan5j-') as td:
        root=Path(td)
        for fmt in ('pcap','pcapng'):
            paths=[root/f'vlan{v}.{fmt}' for v in (200,201)]
            for path,vid in zip(paths,(200,201)):write(path,vid,fmt);verify(path,vid,fmt)
            print('FIXTURE PASS',fmt,'two captures, 10 frames, exact VLAN tags/timestamps/checksums')
            if a.fixtures_only:continue
            before=[hashlib.sha256(p.read_bytes()).digest() for p in paths]
            for compiler in ('native','ubsan','asan'):
                for gate in (('--test-alarm-pps','3'),('--candidate-gates','--candidate-pps','3','--candidate-min-bytes','64','--candidate-peer-bits','1')):
                    for l7 in ('--l7','--l7-memory'):
                        exe=a.build.resolve()/('ndr_vlan_'+compiler)
                        cmd=[str(exe),'--mode','fast',*[arg for p in paths for arg in ('--pcap',str(p))],'--shared-l2-domain','--sort-clock','capture','--rate-clock','capture','--history-clock','capture','--slots','1024','--shards','1','--reorder-ms','0','--recover-s','2',l7,*gate]
                        result=subprocess.run(cmd,capture_output=True,text=True,timeout=60)
                        assert result.returncode==0,(cmd,result.returncode,result.stdout,result.stderr)
                        check_report(json.loads(result.stdout),fmt)
                        assert before==[hashlib.sha256(p.read_bytes()).digest() for p in paths]
                        print('ENGINE PASS',fmt,compiler,gate[0],l7,flush=True)
if __name__=='__main__':main()
