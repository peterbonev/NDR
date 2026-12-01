"""Strict offline PCAPNG intake tests; not NIC qualification or replay."""
import json, struct, subprocess, tempfile, unittest
from pathlib import Path
from test_session_l7_v1117 import frame,CLIENT,SERVER
ROOT=Path(__file__).resolve().parents[1]
CONVERT=ROOT/'build/ndr_pcapng_convert'
NDR=ROOT/'build/ndr_live_pools'

def block(typ,body,fmt='<'):
    n=12+len(body)
    assert n%4==0
    return struct.pack(fmt+'II',typ,n)+body+struct.pack(fmt+'I',n)

def opt(kind,raw=b'',fmt='<'):
    return struct.pack(fmt+'HH',kind,len(raw))+raw+b'\0'*((-len(raw))%4)

def shb(fmt='<'):
    return block(0x0a0d0d0a,struct.pack(fmt+'IHHq',0x1a2b3c4d,1,0,-1),fmt)

def idb(link=1,res=None,offset=None,fmt='<'):
    options=b''
    if res is not None:options+=opt(9,bytes([res]),fmt)
    if offset is not None:options+=opt(14,struct.pack(fmt+'q',offset),fmt)
    if options:options+=opt(0,fmt=fmt)
    return block(1,struct.pack(fmt+'HHI',link,0,65535)+options,fmt)

def epb(payload,stamp,iface=0,fmt='<'):
    pad=b'\0'*((-len(payload))%4)
    return block(6,struct.pack(fmt+'IIIII',iface,(stamp>>32)&0xffffffff,stamp&0xffffffff,len(payload),len(payload))+payload+pad,fmt)

def process(source,extra=()):
    with tempfile.TemporaryDirectory() as td:
        a=Path(td)/'source.pcapng';b=Path(td)/'converted.pcap';a.write_bytes(source)
        r=subprocess.run([str(CONVERT),str(a),str(b)],capture_output=True,text=True,timeout=10)
        if r.returncode:return r,None,None
        data=b.read_bytes()
        p=subprocess.run([str(NDR),'--pcap',str(b),'--l7','--sort-clock','capture','--reorder-ms','3600000','--slots','4096',*extra],capture_output=True,text=True,timeout=25)
        assert p.returncode==0,(p.returncode,p.stderr)
        return r,data,json.loads(p.stdout)

class Pcapng(unittest.TestCase):
    def test_microsecond_headers_and_reverse_stream(self):
        request=b'GET /pcapng HTTP/1.1\r\nHost: local\r\n\r\n'
        response=b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok'
        records=[frame(100,flags=2),frame(101,request),frame(500,response,src=SERVER,dst=CLIENT,sport=8080,dport=42000)]
        src=shb()+idb()+b''.join(epb(pkt,(i+1)*1000000+500000) for i,pkt in enumerate(records))
        r,data,parsed=process(src)
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertEqual(data[:4],b'\x4d\x3c\xb2\xa1')
        self.assertEqual(struct.unpack_from('<I',data,28)[0],500000000)
        self.assertEqual(parsed['recorded'],3)
        self.assertEqual([x['packets'] for x in parsed['tracks']],[3,3])
        self.assertEqual((parsed['l7']['requests'],parsed['l7']['responses'],parsed['l7']['paired']),(1,1,1))

    def test_big_endian_binary_resolution_and_multiple_interfaces(self):
        # 2^-10 ticks: 1024 ticks = 1 second.
        one=frame(5,flags=2);two=frame(6,b'GET / HTTP/1.1\r\n\r\n')
        src=shb('>')+idb(res=0x8a,fmt='>')+idb(res=0x8a,fmt='>')+epb(one,1024,iface=0,fmt='>')+epb(two,2048,iface=1,fmt='>')
        r,data,parsed=process(src)
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertEqual(struct.unpack_from('<II',data,24), (1,0))
        self.assertEqual(parsed['l7']['requests'],1)

    def test_nanosecond_and_negative_offset(self):
        one=frame(100,flags=2)
        src=shb()+idb(res=9,offset=-3)+epb(one,5_600_000_000)
        r,data,parsed=process(src)
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertEqual(struct.unpack_from('<II',data,24),(2,600_000_000))
        self.assertEqual(parsed['recorded'],1)

    def test_reject_mixed_link_types(self):
        src=shb()+idb()+epb(frame(1),1000000)+idb(link=101)
        r,data,parsed=process(src)
        self.assertNotEqual(r.returncode,0)
        self.assertIsNone(data)

    def test_reject_mixed_interfaces_before_any_packet(self):
        src=shb()+idb(link=1)+idb(link=101)+epb(frame(1),1000000,iface=0)
        r,data,parsed=process(src)
        self.assertNotEqual(r.returncode,0);self.assertIsNone(data)

    def test_reject_unsupported_linktype(self):
        src=shb()+idb(link=147)+epb(frame(1),1000000)
        r,data,parsed=process(src)
        self.assertNotEqual(r.returncode,0);self.assertIsNone(data)

    def test_reject_untimestamped_simple_packet(self):
        src=shb()+idb()+block(3,struct.pack('<I',20)+b'X'*20)
        r,data,parsed=process(src)
        self.assertNotEqual(r.returncode,0);self.assertIsNone(data)

    def test_reject_corrupt_trailer_and_truncation(self):
        src=shb()+idb()+epb(frame(1),1000000)
        for bad in [src[:-1],src[:-4]+b'\x7f\x7f\x7f\x7f',src[:8]+b'BAD!'+src[12:]]:
            with self.subTest(length=len(bad)):
                r,data,parsed=process(bad)
                self.assertNotEqual(r.returncode,0);self.assertIsNone(data)

    def test_reject_unrepresentable_timestamp_and_bad_resolution(self):
        cases=[shb()+idb(res=10)+epb(frame(1),100),shb()+idb()+epb(frame(1),0xffffffffffffffff),
               shb()+idb(offset=-10)+epb(frame(1),5000000)]
        for src in cases:
            with self.subTest(n=len(src)):
                r,data,parsed=process(src)
                self.assertNotEqual(r.returncode,0);self.assertIsNone(data)

if __name__=='__main__':unittest.main()
