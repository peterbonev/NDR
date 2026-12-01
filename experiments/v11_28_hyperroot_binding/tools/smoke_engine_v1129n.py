#!/usr/bin/env python3
"""Synthetic benign offline PCAP/PCAPNG smoke; never uses live interfaces or permits.
Fixture-only mode validates the capture containers, not the NDR engine.
"""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import time
from capture_inventory_v1129m import inventory,check_report

CLIENT=b'\x0a\x01\x00\x01';SERVER=b'\x0a\x01\x00\x02'
BINARIES=('ndr_live_pools','ndr_live_pools_control','ndr_live_pools_control_ubsan','ndr_live_pools_control_asan')

def checksum(b):
    if len(b)%2:b+=b'\0'
    s=sum(struct.unpack('!'+str(len(b)//2)+'H',b))
    while s>>16:s=(s&65535)+(s>>16)
    return (~s)&65535

def ethernet_ip(proto,transport,reverse=False):
    src,dst=(SERVER,CLIENT) if reverse else (CLIENT,SERVER)
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(transport),17,0,64,proto,0,src,dst)
    ip=ip[:10]+struct.pack('!H',checksum(ip))+ip[12:]
    return b'\x11'*6+b'\x22'*6+b'\x08\x00'+ip+transport

def tcp(seq,payload=b'',flags=0x18,reverse=False):
    src,dst=(SERVER,CLIENT) if reverse else (CLIENT,SERVER)
    sport,dport=(8080,42000) if reverse else (42000,8080)
    seg=struct.pack('!HHIIHHHH',sport,dport,seq,0,0x5000|flags,2048,0,0)+payload
    c=checksum(src+dst+struct.pack('!BBH',0,6,len(seg))+seg)
    seg=seg[:16]+struct.pack('!H',c)+seg[18:]
    return ethernet_ip(6,seg,reverse)

def dns(reverse=False):
    flags=0x8180 if reverse else 0x0100
    payload=struct.pack('!HHHHHH',0x1234,flags,1,int(reverse),0,0)+b'\3www\4test\0\0\1\0\1'
    if reverse:payload+=b'\xc0\x0c\0\1\0\1\0\0\0\1\0\4\xc0\0\2\1'
    src,dst=(SERVER,CLIENT) if reverse else (CLIENT,SERVER)
    sport,dport=(53,53000) if reverse else (53000,53)
    seg=struct.pack('!HHHH',sport,dport,8+len(payload),0)+payload
    c=checksum(src+dst+struct.pack('!BBH',0,17,len(seg))+seg) or 65535
    return ethernet_ip(17,seg[:6]+struct.pack('!H',c)+seg[8:],reverse)

def scenarios():
    req=b'GET /abc HTTP/1.1\r\nHost: example.test\r\n\r\n'
    resp=b'HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello'
    return {'http':[tcp(100,flags=2),tcp(400,flags=0x12,reverse=True),tcp(101,req[:8]),tcp(109,req[8:]),tcp(401,resp[:9],reverse=True),tcp(410,resp[9:],reverse=True)],'dns':[dns(),dns(True)]}

def pcap(frames):
    return struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1)+b''.join(struct.pack('<IIII',i+1,0,len(f),len(f))+f for i,f in enumerate(frames))

def block(k,body):
    n=len(body)+12
    assert n%4==0
    return struct.pack('<II',k,n)+body+struct.pack('<I',n)

def pcapng(frames):
    out=block(0x0a0d0d0a,struct.pack('<IHHq',0x1a2b3c4d,1,0,-1))+block(1,struct.pack('<HHI',1,0,65535))
    return out+b''.join(block(6,struct.pack('<IIIII',0,0,(i+1)*1000000,len(f),len(f))+f+bytes((-len(f))%4)) for i,f in enumerate(frames))

def fixtures(out):
    result=[]
    for name,frames in scenarios().items():
        for fmt,encode in (('pcap',pcap),('pcapng',pcapng)):
            path=out/f'{name}.{fmt}';path.write_bytes(encode(frames));source=inventory(path)
            if source['records']!=len(frames) or source['wire_bytes']!=sum(map(len,frames)) or source['truncated_records']!=0:raise ValueError('FIXTURE_ACCOUNTING')
            result.append((name,path,source))
    return result

def check_engine(v,source,name):
    check_report(v,source)
    if v['status']!='COMPLETE' or v['equal_track_count'] is not True:raise ValueError('ENGINE_INCOMPLETE')
    if any(v[k]!=0 for k in ('pool_drops','capture_errors','kernel_drops','invalid_network_headers')):raise ValueError('CAPTURE_ERROR')
    if any(v['retirement'][k]!=0 for k in ('incomplete_slots_at_eof','errors')):raise ValueError('RETIREMENT_ERROR')
    proof=v['proof_admission']
    if proof['live_bridge']!='DISABLED' or proof['proven_attack_windows']!=0 or proof['auto_mitigation'] is not False:raise ValueError('UNEXPECTED_PROOF_MODE')
    l7=v['l7']
    if name=='http':
        if tuple(l7[k] for k in ('sessions','requests','responses','paired','body_bytes','gaps'))!=(1,1,1,1,5,0):raise ValueError('HTTP_PARITY')
    elif tuple(l7['dns'][k] for k in ('queries','responses','matched'))!=(1,1,1):raise ValueError('DNS_PARITY')
    if l7['read_errors']!=0 or l7.get('reference_gaps',0)!=0:raise ValueError('L7_REFERENCE_ERROR')

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);p.add_argument('--build',type=Path);p.add_argument('--fixtures-only',action='store_true');p.add_argument('--timeout',type=int,default=60);a=p.parse_args()
    if not a.fixtures_only and not a.build:p.error('--build required unless --fixtures-only')
    a.output.mkdir(mode=0o700,parents=False,exist_ok=False)
    result=[]
    try:
        caps=fixtures(a.output)
        if a.fixtures_only:
            for name,path,source in caps:print(json.dumps({'fixture':path.name,'records':source['records'],'wire_bytes':source['wire_bytes']},sort_keys=True))
            print('FIXTURE_ONLY_PASS: 4 captures; full engine NOT EXECUTED');return 0
        for binary in BINARIES:
            exe=(a.build/binary).resolve(strict=True)
            for name,path,source in caps:
                for mode in ('--l7','--l7-memory'):
                    args=[str(exe),'--pcap',str(path.resolve()),mode,'--sort-clock','capture','--slots','4096','--frame-slots','512']
                    start=time.monotonic();r=subprocess.run(args,capture_output=True,text=True,timeout=a.timeout);elapsed=time.monotonic()-start
                    stem=f'{binary}_{path.name}_{mode[2:]}'
                    (a.output/(stem+'.json')).write_text(r.stdout);(a.output/(stem+'.stderr')).write_text(r.stderr)
                    if r.returncode!=0:raise ValueError(f'ENGINE_EXIT:{stem}:{r.returncode}')
                    if inventory(path)!=source:raise ValueError('CAPTURE_CHANGED')
                    check_engine(json.loads(r.stdout),source,name)
                    result.append({'case':stem,'status':'PASS','seconds':elapsed})
                    print(json.dumps(result[-1],sort_keys=True),flush=True)
        print(f'SYNTHETIC_OFFLINE_ENGINE_SMOKE_PASS: {len(result)} cases; no real corpus or signed proof qualification');return 0
    except (OSError,ValueError,TypeError,KeyError,subprocess.TimeoutExpired) as e:
        print(json.dumps({'status':'HOLD','passed':len(result),'reason':str(e)},sort_keys=True));return 1
if __name__=='__main__':raise SystemExit(main())
