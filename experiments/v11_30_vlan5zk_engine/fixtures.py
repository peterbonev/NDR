from pathlib import Path
import struct,hashlib,json
P=Path(__file__).parent/'fixtures';P.mkdir(exist_ok=True)
def check16(b):
    if len(b)%2:b+=b'\0'
    s=sum(struct.unpack('!'+str(len(b)//2)+'H',b))
    while s>>16:s=(s&65535)+(s>>16)
    return (~s)&65535
src=bytes((192,0,2,1));dst=bytes((198,51,100,10));eth=bytes.fromhex('020000000002020000000001')
def ip(proto,payload,frag=0):
    h=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(payload),1,frag,64,proto,0,src,dst)
    return h[:10]+struct.pack('!H',check16(h))+h[12:]+payload
def udp():
    data=struct.pack('!HHHH',20000,4242,16,0)+b'VLAN5ZK!'
    cs=check16(src+dst+struct.pack('!BBH',0,17,len(data))+data) or 65535
    return data[:6]+struct.pack('!H',cs)+data[8:]
def tcp():
    data=struct.pack('!HHIIBBHHH',20000,4243,1,0,0x50,2,4096,0,0)+b'abcde'
    cs=check16(src+dst+struct.pack('!BBH',0,6,len(data))+data)
    return data[:16]+struct.pack('!H',cs)+data[18:]
def tagged(vid,body):return eth+struct.pack('!HHH',0x8100,vid,0x0800)+body
u=tagged(100,ip(17,udp())).ljust(60,b'\0');t=(eth+struct.pack('!HHHHH',0x88a8,200,0x8100,101,0x0800)+ip(6,tcp())).ljust(80,b'\0')
arp=(eth+struct.pack('!H',0x0806)+struct.pack('!HHBBH',1,0x0800,6,4,1)+eth[6:]+src+bytes(6)+dst).ljust(60,b'\0')
priority=tagged(0,ip(17,udp())).ljust(60,b'\0');fragment=tagged(100,ip(17,udp(),0x2000)).ljust(60,b'\0')
mal=bytearray(u);mal[18]=0x44;mal=bytes(mal)
records=[(u,60),(t,80),(u[:46],60),(arp,60),(priority,60),(fragment,60),(mal,60)]
def block(k,b):
    n=len(b)+12;assert n%4==0
    return struct.pack('<II',k,n)+b+struct.pack('<I',n)
for w in range(8):
    for fmt in ('pcap','pcapng'):
        out=bytearray(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1) if fmt=='pcap' else block(0x0a0d0d0a,struct.pack('<IHHq',0x1a2b3c4d,1,0,-1))+block(1,struct.pack('<HHI',1,0,65535)))
        for s in range(700):
            sec=20000+s+2*w
            for b,wire in records:
                if fmt=='pcap':out+=struct.pack('<IIII',sec,0,len(b),wire)+b
                else:
                    ts=sec*1000000;out+=block(6,struct.pack('<IIIII',0,ts>>32,ts&0xffffffff,len(b),wire)+b+b'\0'*((-len(b))%4))
        (P/f'{w}.{fmt}').write_bytes(out)
(P/'sha256.json').write_text(json.dumps({p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in P.glob('*.pcap*')},indent=2)+'\n')
