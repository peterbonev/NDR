#!/usr/bin/env python3
"""Pending full-engine replay gate. All packets are synthetic and offline only."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

A=b'\x0a\x00\x00\x01'
B=b'\x0a\x00\x00\x02'

def checksum(b):
    if len(b)%2:b+=b'\0'
    s=sum(struct.unpack('!'+str(len(b)//2)+'H',b))
    while s>>16:s=(s&65535)+(s>>16)
    return (~s)&65535

def ethernet(tags,protocol,body,src=A,dst=B,ident=1,frag=0):
    eth=bytes(12)
    for tpid,tci in tags:eth+=struct.pack('!HH',tpid,tci)
    eth+=b'\x08\x00'
    h=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(body),ident,frag,64,protocol,0,src,dst)
    h=h[:10]+struct.pack('!H',checksum(h))+h[12:]
    return eth+h+body

def udp(tags,payload=b'x'*32,src=A,dst=B,sport=50000,dport=12345):
    h=struct.pack('!HHHH',sport,dport,8+len(payload),0)
    c=checksum(src+dst+struct.pack('!BBH',0,17,len(h)+len(payload))+h+payload) or 65535
    return ethernet(tags,17,h[:6]+struct.pack('!H',c)+payload,src,dst)

def tcp(tags,seq,ack,flags,payload=b'',reverse=False):
    src,dst=(B,A) if reverse else (A,B)
    sport,dport=(80,50000) if reverse else (50000,80)
    h=struct.pack('!HHIIBBHHH',sport,dport,seq,ack,0x50,flags,4096,0,0)
    c=checksum(src+dst+struct.pack('!BBH',0,6,len(h)+len(payload))+h+payload)
    return ethernet(tags,6,h[:16]+struct.pack('!H',c)+h[18:]+payload,src,dst)

def pcap(path,frames):
    data=bytearray(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
    for i,f in enumerate(frames):data+=struct.pack('<IIII',1700000000,i*100,len(f),len(f))+f
    path.write_bytes(data)

def pcapng(path,frames):
    def block(t,b):
        n=12+len(b);assert n%4==0
        return struct.pack('<II',t,n)+b+struct.pack('<I',n)
    data=block(0x0a0d0d0a,struct.pack('<IHHq',0x1a2b3c4d,1,0,-1))+block(1,struct.pack('<HHI',1,0,65535))
    for i,f in enumerate(frames):
        ticks=1700000000000000+i*100
        data+=block(6,struct.pack('<IIIII',0,ticks>>32,ticks&0xffffffff,len(f),len(f))+f+b'\0'*((-len(f))%4))
    path.write_bytes(data)

def need(ok,msg):
    if not ok:raise AssertionError(msg)

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--build',type=Path,required=True);a=ap.parse_args()
    t100=[(0x8100,100)];t200=[(0x8100,200)]
    with tempfile.TemporaryDirectory(prefix='ndr-vlan-gate-') as td:
        w=Path(td);cap=w/'source.pcap';ng=w/'source.pcapng';other=w/'other.pcap'
        frames=[udp(t100),udp(t200),udp([(0x8100,100|0xf000)]),udp(t200)]
        pcap(cap,frames);pcapng(ng,frames);pcap(other,[udp(t100)])
        for mode in ('native','ubsan','asan'):
            exe=a.build.resolve()/('ndr_vlan_'+mode)
            def run(paths,extra=(),rc=0):
                before=[hashlib.sha256(p.read_bytes()).digest() for p in paths]
                opts=[arg for p in paths for arg in ('--pcap',str(p))]
                r=subprocess.run([str(exe),'--mode','fast',*opts,'--sort-clock','capture','--rate-clock','capture','--history-clock','capture','--slots','1024','--shards','1','--reorder-ms','0',*extra],capture_output=True,text=True,timeout=60)
                need(r.returncode==rc,(r.returncode,r.stdout,r.stderr));need(before==[hashlib.sha256(p.read_bytes()).digest() for p in paths],'source modified')
                return json.loads(r.stdout)
            q=subprocess.run([str(exe),'--pcap',str(cap)],capture_output=True,text=True,timeout=10)
            need(q.returncode==2 and 'HOLD' in q.stderr,'default forensic readiness guard')
            for path in (cap,ng):
                r=run([path],('--l7','--test-alarm-pps','3'))
                need(r['recorded']==4 and r['equal_track_count'] and r['vlan']['tagged_packets']==4 and r['vlan']['rejected_l2']==0,r)
                need(r['l7']['udp_flows']==2 and r['attack_monitor']['allocated_scopes']==2 and r['attack_monitor']['alarm_openings']==0,r)
                need(len(r['service_history']['service_profiles_top'])==2,r)
                need({s['vlan_domain']['tags'][0]['vid'] for s in r['service_history']['service_profiles_top']}=={100,200},r)
            # Same network tuple/VID on independent source capture vs explicitly shared realm.
            r=run([cap,other],('--l7',));need(r['l7']['udp_flows']==3,r)
            r=run([cap,other],('--l7','--shared-l2-domain'));need(r['l7']['udp_flows']==2,r)
            # Same TCP tuple and ISNs on two VLANs, independent HTTP requests.
            stream=[]
            for tag,path in ((t100,b'/a'),(t200,b'/b')):
                request=b'GET '+path+b' HTTP/1.1\r\nHost: local\r\n\r\n'
                stream.extend([tcp(tag,100,0,2),tcp(tag,200,101,0x12,reverse=True),tcp(tag,101,201,0x10),tcp(tag,101,201,0x18,request)])
            tcp_path=w/'tcp.pcap';pcap(tcp_path,stream);r=run([tcp_path],('--l7',))
            need(r['l7']['sessions']==2 and r['l7']['requests']==2 and r['l7']['overlap_conflicts']==0,r)
            need({s['vlan_domain']['tags'][0]['vid'] for s in r['l7']['session_samples']}=={100,200},r)
            # A reserved VID must not become an ordinary untagged flow.
            bad=w/'bad.pcap';pcap(bad,[udp([(0x8100,4095)])]);r=run([bad],('--l7',),rc=1)
            need(r['vlan']['rejected_l2']==1 and r['l7']['flows']==0,r)
            print('PASS',mode,'PCAP/PCAPNG VLAN scope, PCP/DEI independence, separate source realms, TCP sessions, reserved VID, immutable source')
if __name__=='__main__':main()
