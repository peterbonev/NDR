#!/usr/bin/env python3
"""Local-only deterministic tests. Fixtures are generated in memory and never trained on."""
import json, os, struct, subprocess, tempfile, unittest
from pathlib import Path
BIN=Path(__file__).resolve().parents[1]/'build/ndr_stage1'

def ip4(proto,body,src=b'\x0a\x00\x00\x01',dst=b'\x0a\x00\x00\x02',frag=0):
    n=20+len(body)
    return bytes([0x45,0])+struct.pack('!HHHBBH',n,1,frag,64,proto,0)+src+dst+body

def tcp(src_port=41000,dst_port=80,flags=2):
    return struct.pack('!HHIIHHHH',src_port,dst_port,10,11,0x5000|flags,65535,0,0)

def eth(typ,body):return b'\x00'*12+struct.pack('!H',typ)+body

def rec(t,p):
    return struct.pack('<IIII',t,0,len(p),len(p))+p

def pcap(records,magic=b'\xd4\xc3\xb2\xa1',le=True,dlt=1):
    return magic+struct.pack(('<' if le else '>')+'HHIIII',2,4,0,0,65535,dlt)+b''.join(records)

def run(data):
    with tempfile.TemporaryDirectory() as d:
        f=Path(d)/'data.pcap';f.write_bytes(data)
        q=subprocess.run([str(BIN),str(f),'fixture'],capture_output=True,check=False,text=True)
        if q.returncode:return q.returncode,q.stderr
        return 0,json.loads(q.stdout)

class Stage1(unittest.TestCase):
    def test_synonly_oneway(self):
        x=eth(0x800,ip4(6,tcp()))
        code,r=run(pcap([rec(1,x),rec(2,x)]))
        self.assertEqual(code,0)
        self.assertEqual(r['tcp_flags']['syn_noack'],2)
        self.assertEqual(r['sessions']['observed_handshake_pending'],1)
        self.assertEqual(r['sessions']['bidirectional'],0)
    def test_complete_handshake(self):
        a=b'\x0a\x00\x00\x01';b=b'\x0a\x00\x00\x02'
        req=eth(0x800,ip4(6,tcp(41000,80,2),a,b))
        synack=eth(0x800,ip4(6,tcp(80,41000,18),b,a))
        ack=eth(0x800,ip4(6,tcp(41000,80,16),a,b))
        code,r=run(pcap([rec(1,req),rec(2,synack),rec(3,ack)]))
        self.assertEqual(code,0)
        self.assertEqual(r['sessions']['observed_handshake_complete'],1)
        self.assertEqual(r['sessions']['bidirectional'],1)
    def test_out_of_order_watermark(self):
        x=eth(0x800,ip4(17,b'\x00'*8))
        code,r=run(pcap([rec(100,x),rec(111,x),rec(98,x)]))
        self.assertEqual(code,0)
        self.assertEqual(r['file_order_watermarks']['late10'],1)
        self.assertEqual(r['file_order_watermarks']['late15'],0)
    def test_response_hint_not_truth(self):
        x=eth(0x800,ip4(17,struct.pack('!HHHH',53,20000,8,0)))
        code,r=run(pcap([rec(9,x)]))
        self.assertEqual(code,0)
        self.assertEqual(r['responses_by_source_port_hint'],1)
        self.assertEqual(r['ground_truth'],'UNVERIFIED')
    def test_synack_response_asymmetry(self):
        x=eth(0x800,ip4(6,tcp(80,41000,18)))
        code,r=run(pcap([rec(1,x) for _ in range(1200)]))
        self.assertEqual(code,0)
        self.assertTrue(r['candidate_flags']['g04_synack_dominance'])
        self.assertFalse(r['candidate_flags']['g02_syn_dominance'])
    def test_fragment_first_nonfirst(self):
        a=eth(0x800,ip4(17,struct.pack('!HHHH',50000,53,8,0),frag=0x2000))
        b=eth(0x800,ip4(17,b'\x00'*8,frag=1))
        code,r=run(pcap([rec(1,a),rec(2,b)]))
        self.assertEqual(code,0)
        self.assertEqual(r['capture_quality']['first_mf'],1)
        self.assertEqual(r['capture_quality']['nonfirst_fragments'],1)
        self.assertEqual(r['capture_quality']['missing_l4_ports'],1)
    def test_nonip_skipped(self):
        code,r=run(pcap([rec(1,eth(0x806,b'\x00'*30))]))
        self.assertEqual(code,0)
        self.assertEqual(r['parsed'],0)
        self.assertEqual(r['capture_quality']['non_ip'],1)
    def test_invalid_length(self):
        raw=pcap([])+struct.pack('<IIII',5,0,66_000,1)
        code,r=run(raw)
        self.assertNotEqual(code,0)
    def test_bad_magic(self):
        code,r=run(b'\x00'*24)
        self.assertNotEqual(code,0)
    def test_big_endian_pcap(self):
        x=eth(0x800,ip4(1,b'\x08'+b'\x00'*7))
        code,r=run(pcap([struct.pack('>IIII',5,0,len(x),len(x))+x],magic=b'\xa1\xb2\xc3\xd4',le=False))
        self.assertEqual(code,0)
        self.assertEqual(r['protocols']['icmp'],1)
    def test_exact_rolling_window(self):
        x=eth(0x800,ip4(1,b'\x08'+b'\x00'*7))
        code,r=run(pcap([rec(0,x),rec(1,x),rec(2,x),rec(20,x)]))
        self.assertEqual(code,0)
        windows={v['seconds']:v['packets'] for v in r['rolling_peaks']}
        self.assertEqual(windows[1],1)
        self.assertEqual(windows[5],3)
        self.assertEqual(windows[10],3)
        self.assertEqual(windows[60],4)
    def test_raw_ip(self):
        p=ip4(1,b'\x08'+b'\x00'*7)
        code,r=run(pcap([rec(5,p)],dlt=101))
        self.assertEqual(code,0)
        self.assertEqual(r['protocols']['icmp'],1)
    def test_capture_truncation(self):
        p=eth(0x800,ip4(6,tcp()))[:40]
        code,r=run(pcap([struct.pack('<IIII',1,0,len(p),100)+p]))
        self.assertEqual(code,0)
        self.assertEqual(r['capture_quality']['cap_truncated'],1)
        self.assertEqual(r['capture_quality']['missing_l4_ports'],1)

if __name__=='__main__':unittest.main(verbosity=2)
