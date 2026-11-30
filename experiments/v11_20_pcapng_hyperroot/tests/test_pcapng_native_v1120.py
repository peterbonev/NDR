"""V11.20 native PCAPNG parity and strict negative cases (no temp conversion in engine)."""
import json, struct, subprocess, tempfile, unittest
from pathlib import Path
from test_pcapng_v1119 import shb,idb,epb,block,frame,SERVER,CLIENT
ROOT=Path(__file__).resolve().parents[1]
BIN=ROOT/'build/ndr_live_pools'
CONVERTER=ROOT/'build/ndr_pcapng_convert'

def native(data,args=None):
    with tempfile.TemporaryDirectory() as td:
        src=Path(td)/'direct.pcapng';src.write_bytes(data)
        opts=args or []
        cmd=[str(BIN),'--pcap',str(src),'--l7','--sort-clock','capture','--reorder-ms','3600000','--slots','4096',*opts]
        v=subprocess.run(cmd,capture_output=True,text=True,timeout=30)
        return v,json.loads(v.stdout) if v.stdout.startswith('{') else None

def converted(data,args=None):
    with tempfile.TemporaryDirectory() as td:
        src=Path(td)/'from.pcapng';dst=Path(td)/'converted.pcap';src.write_bytes(data)
        c=subprocess.run([str(CONVERTER),str(src),str(dst)],capture_output=True,timeout=10)
        if c.returncode:raise AssertionError(c.stderr)
        cmd=[str(BIN),'--pcap',str(dst),'--l7','--sort-clock','capture','--reorder-ms','3600000','--slots','4096',*(args or [])]
        v=subprocess.run(cmd,capture_output=True,text=True,timeout=30)
        return v,json.loads(v.stdout)

class Native(unittest.TestCase):
    def assert_parity(self,data,args=None):
        a,na=native(data,args);b,co=converted(data,args)
        self.assertEqual(a.returncode,0,a.stderr)
        self.assertEqual(b.returncode,0,b.stderr)
        self.assertEqual(na['recorded'],co['recorded'])
        for k in ('packets','bytes','syn','out_of_order'):
            self.assertEqual([x[k] for x in na['tracks']],[x[k] for x in co['tracks']])
        for k in ('requests','responses','paired','sessions','tcp_packets','ip_fragments_observed','reference_gaps','read_errors','http_events'):
            self.assertEqual(na['l7'][k],co['l7'][k],k)
        return na

    def test_native_split_bidirectional_http(self):
        req=b'GET /native HTTP/1.1\r\nHost: local\r\n\r\n'
        resp=b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok'
        packets=[frame(100,flags=2),frame(101,req),frame(500,resp,src=SERVER,dst=CLIENT,sport=8080,dport=42000)]
        blob=shb()+idb()+b''.join(epb(pkt,(n+1)*1000000+500000) for n,pkt in enumerate(packets))
        self.assertEqual(self.assert_parity(blob)['l7']['paired'],1)

    def test_native_multi_interface_and_endianness(self):
        packets=[frame(5,flags=2),frame(6,b'GET / HTTP/1.1\r\n\r\n')]
        data=shb('>')+idb(res=0x8a,fmt='>')+idb(res=0x8a,fmt='>')+epb(packets[0],1024,iface=0,fmt='>')+epb(packets[1],2048,iface=1,fmt='>')
        self.assertEqual(self.assert_parity(data)['recorded'],2)

    def test_native_memory_leases(self):
        pkt=[frame(100,flags=2),frame(101,b'GET /abc HTTP/1.1\r\nHost: local\r\n\r\n')]
        data=shb()+idb()+b''.join(epb(p,(i+1)*1000000) for i,p in enumerate(pkt))
        x=self.assert_parity(data,['--l7-memory','--frame-slots','16'])
        self.assertEqual(x['frame_pool']['admission_misses'],0)  # leases are released at teardown after JSON snapshot
        self.assertEqual(x['l7']['requests'],1)

    def test_native_reject_bad_blocks(self):
        data=shb()+idb()+epb(frame(1),1000000)
        cases=[data[:-1],data[:-4]+b'\x11\x22\x33\x44',shb()+idb(link=1)+idb(link=101)+epb(frame(1),1000000),
               shb()+idb()+block(3,struct.pack('<I',20)+b'X'*20)]
        for bad in cases:
            with self.subTest(n=len(bad)):
                x,r=native(bad)
                self.assertNotEqual(x.returncode,0,x.stderr)
                self.assertEqual(r['status'],'INCOMPLETE')
                self.assertGreater(r['capture_errors'],0)

    def test_native_offset_and_resolution(self):
        data=shb()+idb(res=9,offset=-3)+epb(frame(100,flags=2),5_600_000_000)
        a=self.assert_parity(data)
        self.assertEqual(a['id_samples'][0]['original_capture_ns'],2_600_000_000)

if __name__=='__main__':unittest.main()
