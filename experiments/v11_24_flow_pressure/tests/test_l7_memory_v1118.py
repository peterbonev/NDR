"""V11.18: memory-backed L7 parity, generation leases and fail-visible pressure.
No physical NIC or network stack replay. Synthetic classic PCAP ingestion only.
"""
import json, struct, subprocess, tempfile, unittest
from pathlib import Path
from test_session_l7_v1117 import frame,pcap,CLIENT,SERVER

ROOT=Path(__file__).resolve().parents[1]
BIN=ROOT/'build/ndr_live_pools'
BINU=ROOT/'build/ndr_live_pools_ubsan'

def run(items, memory=True, slots=256, reorder=0, binary=BIN):
    with tempfile.TemporaryDirectory() as td:
        f=Path(td)/'frames.pcap';f.write_bytes(pcap(items))
        cmd=[str(binary),'--pcap',str(f),'--l7-memory' if memory else '--l7',
             '--sort-clock','capture','--reorder-ms',str(reorder),
             '--slots','4096','--frame-slots',str(slots)]
        p=subprocess.run(cmd,capture_output=True,text=True,timeout=40)
        assert p.returncode==0,(p.returncode,p.stderr,p.stdout[-1000:])
        return json.loads(p.stdout)

def check_parity(items):
    a=run(items,False)['l7'];b=run(items,True)['l7']
    fields=('sessions','requests','responses','paired','http_events','gaps',
            'overlaps','retrans','overlap_conflicts','fragments_hold','read_errors')
    assert {k:a[k] for k in fields}=={k:b[k] for k in fields},(a,b)
    return b

class LiveFrameMemory(unittest.TestCase):
    def test_reverse_direction_split_headers_and_body(self):
        req=b'GET /abc HTTP/1.1\r\nHost: local.example\r\n\r\n'
        resp=b'HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntest'
        rsp=lambda seq,body=b'',flags=0x18:frame(seq,body,flags,src=SERVER,dst=CLIENT,sport=8080,dport=42000)
        items=[(1,frame(100,flags=2)),(2,rsp(500,flags=0x12)),
               (3,frame(101,req[:10])),(4,frame(111,req[10:])),
               (5,rsp(501,resp[:12])),(6,rsp(513,resp[12:]))]
        v=check_parity(items)
        self.assertEqual((v['requests'],v['responses'],v['paired'],v['body_bytes']),(1,1,1,4))

    def test_future_reorder_retrans_and_two_sessions(self):
        req=b'GET /test HTTP/1.1\r\nHost: x\r\n\r\n'
        a=req[:10];b=req[10:]
        items=[(1,frame(100,flags=2)),(2,frame(101+len(a),b)),
               (3,frame(101,a)),(4,frame(101,a)),
               (5,frame(1000,flags=2)),(6,frame(1001,req))]
        v=check_parity(items)
        self.assertEqual(v['requests'],2)
        self.assertGreaterEqual(v['gaps'],1)

    def test_ipv4_fragments_retained_until_completion(self):
        msg=b'GET /fragments HTTP/1.1\r\nHost: x\r\n\r\n'
        th=struct.pack('!HHIIHHHH',42000,8080,501,0,0x5018,2048,0,0)
        whole=th+msg
        packets=[]
        for off,chunk in [(0,whole[:24]),(24,whole[24:])]:
            flags=(0x2000 if off==0 else 0)|(off//8)
            ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(chunk),0xa001,flags,64,6,0,CLIENT,SERVER)
            packets.append(b'\x11'*6+b'\x22'*6+b'\x08\x00'+ip+chunk)
        v=check_parity([(1,packets[1]),(2,packets[0])])
        self.assertEqual(v['requests'],1)
        self.assertEqual(v['fragment_reassembly']['completed_tcp_datagrams'],1)

    def test_saturated_pool_is_explicit_l7_gap_not_fake_http(self):
        request=b'GET /saturation HTTP/1.1\r\nHost: x\r\n\r\n'
        items=[(i+1,frame(101+i*len(request),request)) for i in range(12)]
        v=run(items,True,slots=1,reorder=60000)
        fp=v['frame_pool']
        self.assertEqual(v['recorded'],12)
        self.assertGreater(fp['admission_misses'],0)
        self.assertGreater(v['l7']['reference_gaps'],0)
        self.assertEqual(v['l7']['header_only_skipped'],0)
        self.assertLess(v['l7']['requests'],12)
        self.assertEqual(v['l7']['read_errors'],0)
        self.assertEqual(v['pool_drops'],0)

    def test_paced_receive_clock_capture_sort_analysis_overlap(self):
        request=b'GET /paced HTTP/1.1\r\nHost: local\r\n\r\n'
        items=[(1,frame(100,flags=2))]+[(i+2,frame(101+i*len(request),request)) for i in range(120)]
        with tempfile.TemporaryDirectory() as td:
            f=Path(td)/'paced.pcap';f.write_bytes(pcap(items))
            cmd=[str(BIN),'--pcap',str(f),'--l7-memory','--sort-clock','receive',
                 '--reorder-ms','0','--slots','4096','--frame-slots','64','--pace-us','1000']
            p=subprocess.run(cmd,capture_output=True,text=True,timeout=40)
            self.assertEqual(p.returncode,0,p.stderr)
            v=json.loads(p.stdout)
            self.assertEqual(v['recorded'],121)
            self.assertEqual(v['l7']['requests'],120)
            self.assertEqual(v['frame_pool']['admission_misses'],0)
            self.assertEqual(v['l7']['reference_gaps'],0)
            self.assertTrue(all(t['sort_started_before_last_ingest'] and
                                t['analyze_started_before_last_ingest'] for t in v['overlap']['tracks']))

    def test_full_frame_state_and_synthetic_tcp_parity_ubsan(self):
        msg=b'GET /ubsan HTTP/1.1\r\nHost: x\r\n\r\n'
        v=run([(1,frame(100,flags=2)),(2,frame(101,msg))],True,binary=BINU)
        self.assertEqual(v['l7']['requests'],1)
        self.assertEqual(v['frame_pool']['admission_misses'],0)
        self.assertEqual(v['frame_pool']['read_failures'],0)

if __name__=='__main__':unittest.main()
