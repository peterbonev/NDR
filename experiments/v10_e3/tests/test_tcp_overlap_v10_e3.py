import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
from tcp_overlap_evidence_v10_e3 import analyze

H='10.0.0.10';SERVER='203.0.113.1'

def tcp(src,dst,sport,dport,seq,body=b'',flags=0x18):
    ip=lambda s:bytes(map(int,s.split('.')))
    th=struct.pack('!HHIIHHHH',sport,dport,seq,7,(5<<12)|flags,8192,0,0)
    plen=len(th)+len(body)
    iph=b'\x45\x00'+struct.pack('!H',20+plen)+b'\x00'*4+b'\x40\x06'+b'\x00\x00'+ip(src)+ip(dst)
    return b'\x00'*12+b'\x08\x00'+iph+th+body


def capture(path,packets):
    with open(path,'wb') as f:
        f.write(b'\xd4\xc3\xb2\xa1'+struct.pack('<HHiIII',2,4,0,0,65535,1))
        for i,body in enumerate(packets):
            f.write(struct.pack('<IIII',100,i*100000,len(body),len(body)))
            f.write(body)

class OverlapTests(unittest.TestCase):
    def test_conflicting_overlapping_payload_and_http_status(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'v.pcap'
            capture(p,[tcp(H,SERVER,50200,80,100,b'',flags=2),
                       tcp(SERVER,H,80,50200,300,b'HTTP/1.1 200 OK\r\n'),
                       tcp(SERVER,H,80,50200,300,b'HTTP/1.1 403 Forbidden\r\n')])
            a=analyze(p,H)
            self.assertEqual(len(a['conflicts']),1)
            conflict=a['conflicts'][0]
            self.assertEqual(conflict['service_port'],80)
            self.assertTrue(conflict['same_sequence_start'])
            self.assertEqual((conflict['http_status_first'],conflict['http_status_second']),(200,403))
            self.assertGreater(conflict['conflicting_bytes'],0)
            self.assertIsNone(a['recall'])

    def test_identical_retransmission_not_conflict(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'v.pcap';body=b'HTTP/1.1 200 OK\r\n'
            capture(p,[tcp(SERVER,H,80,50200,300,body),tcp(SERVER,H,80,50200,300,body)])
            a=analyze(p,H)
            self.assertEqual(a['conflicts'],[])
            self.assertEqual(a['counters']['identical_overlap_segments'],1)

    def test_disjoint_segments_not_conflict(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'v.pcap'
            capture(p,[tcp(SERVER,H,80,50200,300,b'ABC'),tcp(SERVER,H,80,50200,303,b'DEF')])
            self.assertEqual(analyze(p,H)['conflicts'],[])

if __name__=='__main__':unittest.main()
