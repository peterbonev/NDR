#!/usr/bin/env python3
import struct, ipaddress, sys
from pathlib import Path
D=Path(sys.argv[1]); D.mkdir(parents=True,exist_ok=True)
def ck(b):
    if len(b)%2:b+=b'\0'
    s=sum(struct.unpack('!%dH'%(len(b)//2),b));s=(s&65535)+(s>>16);s=(s&65535)+(s>>16);return (~s)&65535

def frame(ver,src,dst,sport,dport,tags=0,frag=False,udp=False):
    sa=ipaddress.ip_address(src).packed; da=ipaddress.ip_address(dst).packed
    proto=17 if udp else 6
    l4=struct.pack('!HHHH',sport,dport,8,0) if udp else struct.pack('!HHIIBBHHH',sport,dport,0,0,0x50,2,65535,0,0)
    pseudo=sa+da+(struct.pack('!BBH',0,proto,len(l4)) if ver==4 else struct.pack('!I3xB',len(l4),proto))
    checksum=ck(pseudo+l4) or 65535; off=6 if udp else 16;l4=l4[:off]+struct.pack('!H',checksum)+l4[off+2:]
    if ver==4:
        h=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(l4),1,0x2000 if frag else 0,64,proto,0,sa,da);h=h[:10]+struct.pack('!H',ck(h))+h[12:];et=0x800
    else:
        h=struct.pack('!IHBB16s16s',0x60000000,len(l4),proto,64,sa,da);et=0x86dd
    eth=b'\x02'+b'\x00'*5+b'\x02'+b'\x00'*5
    for i in range(tags):eth+=struct.pack('!HH',0x88a8 if i==0 and tags>1 else 0x8100,i+1)
    return eth+struct.pack('!H',et)+h+l4
# label values: 0 skip, 1 miss, 2 candidate, 3 hold (malformed)
a=frame(4,'192.0.2.1','198.51.100.2',443,9000)
b=frame(4,'198.51.100.2','192.0.2.1',9000,443,tags=2,udp=True)
c=frame(6,'2001:db8::1','2001:db8::2',9000,443,tags=1)
d=frame(4,'192.0.2.9','198.51.100.2',443,9000)
e=frame(4,'192.0.2.8','198.51.100.2',443,9000,frag=True)
f=frame(4,'192.0.2.8','198.51.100.2',443,9000)
g=frame(6,'2001:db8::9','2001:db8::2',443,9000)
rows=[(a,15,2),(b,15,2),(c,15,2),(d,15,1),(e,15,1),(f,15,2),(g,15,1),(a,20,1),(a[:25],15,3),(b'\0'*12+b'\x08\x06'+b'\0'*28,15,0)]
with (D/'mixed.pcap').open('wb') as p,(D/'labels.txt').open('w') as labels:
    p.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
    for i,(b,t,label) in enumerate(rows,1):p.write(struct.pack('<IIII',t,0,len(b),len(b)));p.write(b);labels.write(f'{i} {label}\n')
