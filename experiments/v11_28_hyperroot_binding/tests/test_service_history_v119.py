"""V11.9: independent packet/window tests and native lock-free atomic tests."""
import json
import struct
import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from test_live_pools import BIN, BIN_UB, tcp, run

ROOT=Path(__file__).resolve().parents[1]

def frame(port, fragmented=False):
    ethernet=b'\x11'*6+b'\x22'*6+b'\x08\x00'
    udp=struct.pack('!HHHH',5353,port,8,0)
    frag=0x2001 if fragmented else 0
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(udp),1,frag,64,17,0,
                   b'\x0a\x00\x00\x01',b'\x0a\x00\x00\x02')
    return ethernet+ip+udp

def trace(events):
    gh=struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1)
    return gh+b''.join(struct.pack('<IIII',t,i%1000000,len(f),len(f))+f for i,(t,f) in enumerate(events))

class HistoryE2E(unittest.TestCase):
    def run_trace(self, events, *flags, binary=BIN):
        with TemporaryDirectory() as d:
            p=Path(d)/'history.pcap';p.write_bytes(trace(events))
            args=['--history-clock','capture','--sort-clock','capture','--slots','16384',*flags]
            proc=run(binary,[p],args)
            self.assertEqual(proc.returncode,0,proc.stderr)
            result=json.loads(proc.stdout)
            self.assertEqual(result['recorded'],len(events))
            self.assertTrue(result['equal_track_count'])
            return result
    def test_exact_600_second_boundary(self):
        ev=[(10,frame(443)),(11,frame(443)),(610,frame(443))]
        j=self.run_trace(ev)
        hist=j['service_history']
        self.assertEqual(hist['host_packets'],3)
        self.assertEqual(hist['service_packets'],3)
        self.assertEqual(hist['service_missed_packets'],0)
        svc=hist['service_profiles_top'][0]
        self.assertEqual(svc['packets'],[1,1,1,1,2])
        host=hist['host_profiles_top'][0]
        self.assertEqual(host['packets'],[1,1,1,1,2])
    def test_highfanout_host_conserves_packet_counts(self):
        events=[(1234,frame(1000+i)) for i in range(3300)]
        j=self.run_trace(events)
        h=j['service_history']
        self.assertEqual(h['host_packets']+h['host_missed_packets'],3300)
        self.assertEqual(h['host_packets'],3300)
        self.assertEqual(h['service_packets']+h['service_missed_packets'],3300)
        self.assertGreater(h['service_missed_packets'],1000)
        parent=h['host_profiles_top'][0]
        self.assertEqual(parent['packets'][4],3300)
        self.assertGreater(parent['distinct_dst_ports_hll64_est_600'],2400)
        self.assertLess(parent['distinct_dst_ports_hll64_est_600'],4400)
    def test_unportioned_fragments_remain_in_host(self):
        j=self.run_trace([(100,frame(8080,fragmented=True)) for _ in range(9)])
        h=j['service_history']
        self.assertEqual(h['host_packets'],9)
        self.assertEqual(h['service_packets'],0)
        self.assertEqual(h['missing_port_headers'],9)
    def test_receive_clock_rejects_live_capture_clock_flag(self):
        p=subprocess.run([str(BIN),'--iface','lo','--history-clock','capture'],capture_output=True,text=True)
        self.assertNotEqual(p.returncode,0)
    def test_ubsan_600_boundary(self):
        j=self.run_trace([(2,frame(5353)),(602,frame(5353))],binary=BIN_UB)
        self.assertEqual(j['service_history']['service_profiles_top'][0]['packets'][-1],1)
    def test_native_concurrency_unsafe_reuse_gate(self):
        for name in ('history_unit','history_unit_ubsan'):
            q=subprocess.run([str(ROOT/'build'/name)],capture_output=True,text=True,timeout=30)
            self.assertEqual(q.returncode,0,q.stderr)
            self.assertIn('HFX_HISTORY_LOCKFREE_FANOUT_600S_PASS',q.stdout)

if __name__=='__main__':unittest.main()
