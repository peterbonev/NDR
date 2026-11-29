"""Offline deterministic tests; no sockets or packet replay."""
import json, struct, subprocess, tempfile, unittest
from pathlib import Path
BIN=Path(__file__).resolve().parents[1]/'build/ndr_stage1_lifecycle'
A=b'\x0a\x00\x00\x01'
B=b'\x0a\x00\x00\x02'
C=b'\x0a\x00\x00\x03'

def ip(proto,body,src=A,dst=B,frag=0):
    n=20+len(body)
    return bytes([0x45,0])+struct.pack('!HHHBBH',n,1,frag,64,proto,0)+src+dst+body

def tcp(src_port=41000,dst_port=8080,flags=2):
    return struct.pack('!HHIIHHHH',src_port,dst_port,10,11,0x5000|flags,65535,0,0)

def udp(src_port=41000,dst_port=53):
    return struct.pack('!HHHH',src_port,dst_port,8,0)

def eth(body,typ=0x800):return b'\x00'*12+struct.pack('!H',typ)+body

def rec(t,p,sub=0,orig=None):
    return struct.pack('<IIII',t,sub,len(p),len(p) if orig is None else orig)+p

def pcap(records):return b'\xd4\xc3\xb2\xa1'+struct.pack('<HHIIII',2,4,0,0,65535,1)+b''.join(records)

def run(data,*args):
    with tempfile.TemporaryDirectory() as d:
        f=Path(d)/'data.pcap';f.write_bytes(data)
        q=subprocess.run([str(BIN),str(f),'--id','fixture','--top','2048',*args],capture_output=True,check=False,text=True,timeout=10)
        if q.returncode: return q.returncode,q.stderr
        return 0,json.loads(q.stdout)

def scopes(out,kind):return [s for s in out['scopes'] if s['kind']==kind]

def window(scope,delay,period,field='packets'):
    return next(x['metric'][field] for x in scope['peaks'][f'{delay}s'] if x['window']==period)

class Stage1Service(unittest.TestCase):
    def test_isolate_protected_host_and_services(self):
        x=eth(ip(6,tcp(41000,25565,2)))
        y=eth(ip(6,tcp(41000,3389,2)))
        z=eth(ip(6,tcp(41000,25565,2),A,C))
        code,r=run(pcap([rec(1,x),rec(2,y),rec(2,z)]),'--protect','10.0.0.2')
        self.assertEqual(code,0,r)
        self.assertEqual(r['scope_quality']['unassigned_packets'],1)
        self.assertEqual([s['port'] for s in scopes(r,'service')],[25565,3389])
        self.assertEqual(scopes(r,'host')[0]['accepted_10']['packets'],2)
        self.assertEqual(r['ground_truth'],'UNVERIFIED')
    def test_response_in_service_scope(self):
        x=eth(ip(6,tcp(40000,8080,2)))
        y=eth(ip(6,tcp(8080,40000,18),B,A))
        code,r=run(pcap([rec(1,x),rec(2,y)]),'--protect','10.0.0.2')
        self.assertEqual(code,0,r)
        sc=scopes(r,'service')[0]
        self.assertEqual((sc['accepted_10']['in'],sc['accepted_10']['out']),(1,1))
        self.assertEqual(sc['port'],8080)
        self.assertEqual(sc['accepted_10']['synack'],1)
    def test_10_and_15_watermark_acceptance(self):
        x=eth(ip(6,tcp()))
        code,r=run(pcap([rec(100,x),rec(116,x),rec(104,x)]),'--protect','10.0.0.2')
        self.assertEqual(code,0,r)
        h=scopes(r,'host')[0]
        self.assertEqual(h['accepted_10']['packets'],2)
        self.assertEqual(h['accepted_15']['packets'],3)
        self.assertEqual(h['late10'],1)
        self.assertEqual(h['late15'],0)
        self.assertEqual(window(h,10,600),2)
        self.assertEqual(window(h,15,600),3)
    def test_more_than_15_late_rejected(self):
        x=eth(ip(6,tcp()))
        code,r=run(pcap([rec(100,x),rec(120,x),rec(100,x)]),'--protect','10.0.0.2')
        self.assertEqual(code,0,r)
        self.assertEqual(scopes(r,'host')[0]['accepted_15']['packets'],2)
        self.assertEqual(scopes(r,'host')[0]['late15'],1)
    def test_boundaries_10_and_15_exact(self):
        x=eth(ip(6,tcp()))
        for sep,d10,d15 in ((10,3,3),(11,2,3),(15,2,3),(16,2,2)):
            with self.subTest(sep=sep):
                _,r=run(pcap([rec(100,x),rec(100+sep,x),rec(100,x)]),'--protect','10.0.0.2')
                h=scopes(r,'host')[0]
                self.assertEqual(h['accepted_10']['packets'],d10)
                self.assertEqual(h['accepted_15']['packets'],d15)
    def test_window_expiration_600s(self):
        x=eth(ip(6,tcp()))
        code,r=run(pcap([rec(0,x),rec(599,x),rec(600,x),rec(1201,x)]),'--protect','10.0.0.2')
        self.assertEqual(code,0,r)
        h=scopes(r,'host')[0]
        self.assertEqual(window(h,15,600),2)
        self.assertEqual(window(h,15,1),1)
        self.assertEqual(h['accepted_15']['packets'],4)
    def test_gap_of_millions_of_seconds_bounded(self):
        x=eth(ip(6,tcp()))
        code,r=run(pcap([rec(5,x),rec(2_500_005,x)]),'--protect','10.0.0.2')
        self.assertEqual(code,0,r)
        self.assertEqual(window(scopes(r,'host')[0],15,600),1)
        self.assertEqual(r['scope_quality']['invariant_failures'],0)
    def test_scope_limit_reports_overflow(self):
        x=eth(ip(6,tcp()))
        code,r=run(pcap([rec(5,x)]),'--max-scopes','1')
        self.assertEqual(code,0,r)
        self.assertEqual(r['scope_quality']['count'],1)
        self.assertGreater(r['scope_quality']['overflow_service'],0)
    def test_reflection_channel_and_no_attack_label(self):
        x=eth(ip(17,udp(53,49000)))
        code,r=run(pcap([rec(1,x)]),'--protect','10.0.0.2')
        self.assertEqual(code,0,r)
        refs=scopes(r,'reflection_channel')
        self.assertEqual(refs[0]['port'],53)
        self.assertEqual(refs[0]['accepted_10']['response_hints'],1)
        self.assertEqual(r['ssm_admission'],'HOLD')
    def test_fragment_metadata_in_host_scope(self):
        x=eth(ip(17,udp(),frag=0x2000))
        y=eth(ip(17,b'abcdefgh',frag=1))
        code,r=run(pcap([rec(1,x),rec(2,y)]),'--protect','10.0.0.2')
        self.assertEqual(code,0,r)
        h=scopes(r,'host')[0]
        self.assertEqual(h['accepted_15']['first_frag'],1)
        self.assertEqual(h['accepted_15']['nonfirst_frag'],1)
        self.assertEqual(r['capture_quality']['missing_l4_ports'],1)
    def test_no_ip_addresses_in_output(self):
        x=eth(ip(6,tcp()))
        code,r=run(pcap([rec(1,x)]),'--protect','10.0.0.2')
        self.assertEqual(code,0,r)
        self.assertNotIn('10.0.0.',json.dumps(r))
    def test_reject_corrupt_capture(self):
        x=eth(ip(6,tcp()))
        code,msg=run(pcap([rec(1,x)])[:-3])
        self.assertNotEqual(code,0)
    def test_gap_and_peak_1s(self):
        x=eth(ip(6,tcp()))
        data=pcap([rec(10,x) for _ in range(10)]+[rec(11,x) for _ in range(20)]+[rec(50,x)])
        code,r=run(data,'--protect','10.0.0.2')
        self.assertEqual(code,0,r)
        h=scopes(r,'host')[0]
        self.assertEqual(window(h,10,1),20)
        self.assertEqual(window(h,15,5),30)
    def test_scope_recycling_after_retention(self):
        data=[]
        for i in range(8):
            dst=bytes((10,0,1,i+1))
            data.append(rec(i*700,eth(ip(6,tcp(41000,8000+i,2),A,dst))))
        code,r=run(pcap(data),'--max-scopes','2')
        self.assertEqual(code,0,r)
        q=r['scope_quality']
        self.assertEqual(q['overflow_service'],0)
        self.assertEqual(q['overflow_host'],0)
        self.assertEqual(q['count'],2)
        self.assertEqual(q['retired_scopes'],14)
        self.assertEqual(q['generations'],16)
        self.assertEqual(q['invariant_failures'],0)
        self.assertEqual(scopes(r,'host')[0]['accepted_15']['packets'],1)
    def test_fractional_second_reordering(self):
        x=eth(ip(6,tcp()))
        data=pcap([rec(100,x,0),rec(110,x,200000),rec(100,x,0)])
        code,r=run(data,'--protect','10.0.0.2')
        self.assertEqual(code,0,r)
        h=scopes(r,'host')[0]
        self.assertEqual(h['accepted_10']['packets'],2)
        self.assertEqual(h['accepted_15']['packets'],3)
        self.assertEqual(r['watermark_file_order']['late10_us'],1)
        self.assertEqual(r['watermark_file_order']['late15_us'],0)
    def test_byte_peak_independent_from_packet_peak(self):
        small=eth(ip(17,udp()+b'x'*2))
        big=eth(ip(17,udp()+b'x'*1000))
        data=pcap([rec(1,small) for _ in range(4)]+[rec(5,big)])
        code,r=run(data,'--protect','10.0.0.2')
        self.assertEqual(code,0,r)
        h=scopes(r,'host')[0]
        w=next(x for x in h['peaks']['15s'] if x['window']==1)
        self.assertEqual(w['metric']['packets'],4)
        self.assertGreater(w['peak_bytes'],w['metric']['bytes'])
    def test_no_verdict_in_output(self):
        x=eth(ip(6,tcp()))
        _,r=run(pcap([rec(1,x)]))
        self.assertEqual(r['ground_truth'],'UNVERIFIED')
        self.assertEqual(r['ssm_admission'],'HOLD')
        self.assertNotIn('attack_verdict',r)
    def test_empty_pcap(self):
        code,r=run(pcap([]))
        self.assertEqual(code,0,r)
        self.assertEqual(r['records'],0)
        self.assertEqual(r['scopes'],[])

if __name__=='__main__':unittest.main(verbosity=2)
