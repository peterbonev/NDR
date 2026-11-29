"""Deterministic header-evidence candidate tests. No claims of maliciousness or real labels."""
import struct, unittest
from test_attack_monitor import udp_frame, tcp_frame

class CandidateEvidence(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        from pathlib import Path
        self.base=Path(self.tmp.name)
    def execute(self,rows,opts=(),binary=None):
        import json
        from test_attack_monitor import BIN,pcap_timed
        from test_live_pools import run
        binary=binary or BIN
        path=self.base/'test.pcap';path.write_bytes(pcap_timed(rows))
        proc=run(binary,[path],['--slots','4096','--reorder-ms','0','--rate-clock','capture',*opts])
        self.assertEqual(proc.returncode,0,proc.stderr[:2000]+proc.stdout[:1000])
        return json.loads(proc.stdout)
    def opts(self,pps=6,bytes_per_s=4000,peers=2):
        return ('--candidate-gates','--candidate-pps',str(pps),
                '--candidate-min-bytes',str(bytes_per_s),
                '--candidate-peer-bits',str(peers))
    @staticmethod
    def with_src(frame,i):
        x=bytearray(frame);x[26:30]=bytes((10,20,1,(i%253)+1));return bytes(x)
    def test_candidate_g01_needs_rate_and_volume_and_peer_signal(self):
        heavy=[(100,self.with_src(udp_frame(payload_len=740),i)) for i in range(16)]
        x=self.execute(heavy,self.opts())
        self.assertEqual(x['attack_monitor']['gate'],'MULTI_SIGNAL_EVIDENCE_CANDIDATE_NOT_QUALIFIED')
        self.assertEqual(x['attack_monitor']['alarm_openings'],1)
        self.assertGreater(x['attack_monitor']['header_only_packets'],0)
        self.assertEqual(x['attack_monitor']['candidate_config']['candidate_openings'],1)
        small=[(100,self.with_src(udp_frame(payload_len=0),i)) for i in range(16)]
        y=self.execute(small,self.opts(bytes_per_s=5000))
        self.assertEqual(y['attack_monitor']['alarm_openings'],0)
        self.assertGreater(y['attack_monitor']['candidate_config']['candidate_rejected'],0)
    def test_candidate_g01_single_source_only_at_extreme_rate(self):
        rows=[(100,udp_frame(payload_len=740))]*19
        x=self.execute(rows,self.opts(pps=6,bytes_per_s=4000,peers=10))
        self.assertEqual(x['attack_monitor']['alarm_openings'],0)
        y=self.execute(rows+[(100,udp_frame(payload_len=740))]*10,self.opts(pps=6,bytes_per_s=4000,peers=10))
        self.assertEqual(y['attack_monitor']['alarm_openings'],1) # 4x packet-rate alternate
    def test_candidate_g02_requires_syn_dominance(self):
        ack=[(100,self.with_src(tcp_frame(flags=16),i)) for i in range(15)]
        syn=[(100,self.with_src(tcp_frame(flags=2),i)) for i in range(16)]
        x=self.execute(ack+syn,self.opts(pps=8,peers=2))
        self.assertEqual(x['attack_monitor']['alarm_openings'],0)
        y=self.execute(syn,self.opts(pps=8,peers=2))
        self.assertEqual(y['attack_monitor']['alarm_openings'],1)
    def test_candidate_g04_requires_header_response_evidence_not_tcp_ack(self):
        synack=[];ack=[]
        for i in range(16):
            a=bytearray(self.with_src(tcp_frame(flags=16),i));a[34:36]=struct.pack('!H',80)
            b=bytearray(self.with_src(tcp_frame(flags=18),i));b[34:36]=struct.pack('!H',80)
            ack.append((100,bytes(a)));synack.append((100,bytes(b)))
        x=self.execute(ack,self.opts(pps=6))
        self.assertEqual(x['attack_monitor']['alarm_openings'],0)
        y=self.execute(synack,self.opts(pps=6))
        self.assertEqual(y['attack_monitor']['alarm_openings'],1)
    def test_candidate_g04_dns_ports_grouped(self):
        frames=[]
        for i in range(20):
            b=bytearray(self.with_src(udp_frame(dst_port=41000+i),i))
            b[34:36]=struct.pack('!H',53)
            frames.append((100,bytes(b)))
        x=self.execute(frames,self.opts(pps=8))
        self.assertEqual(x['attack_monitor']['scope_counts']['g04'],1)
        self.assertEqual(x['attack_monitor']['alarm_openings'],1)
    def test_unlabeled_high_throughput_lookalike_is_not_certified_benign(self):
        # An authorized stress test can resemble a flood in header statistics.
        # The candidate MUST NOT be interpreted as a verified malicious verdict.
        rows=[(100,self.with_src(udp_frame(payload_len=740),i)) for i in range(32)]
        x=self.execute(rows,self.opts(pps=8))
        self.assertEqual(x['attack_monitor']['alarm_openings'],1)
        self.assertIn('NOT_QUALIFIED',x['attack_monitor']['gate'])
    def test_concurrent_sources_candidate_and_accounting(self):
        import json
        from test_attack_monitor import pcap_timed,ROOT,BIN
        from test_live_pools import run
        samples=[(100,self.with_src(udp_frame(payload_len=740),i)) for i in range(32)]
        a=self.base/'worker_a.pcap';b=self.base/'worker_b.pcap'
        a.write_bytes(pcap_timed(samples));b.write_bytes(pcap_timed(samples))
        p=run(BIN,[a,b],['--slots','4096','--reorder-ms','0','--rate-clock','capture',
                         '--history-clock','capture','--pace-us','100',*self.opts(pps=12)])
        self.assertEqual(p.returncode,0,p.stderr)
        x=json.loads(p.stdout)
        self.assertEqual(x['recorded'],64)
        self.assertEqual([t['packets'] for t in x['tracks']],[64,64])
        self.assertEqual(x['pool_drops'],0)
        self.assertEqual(x['attack_monitor']['alarm_openings'],1)
        self.assertGreater(x['attack_monitor']['header_only_packets'],0)
    def test_candidate_ubsan_path(self):
        from test_attack_monitor import BIN_UB
        rows=[(100,self.with_src(udp_frame(payload_len=740),i)) for i in range(20)]
        x=self.execute(rows,self.opts(pps=8),binary=BIN_UB)
        self.assertEqual(x['attack_monitor']['alarm_openings'],1)
        self.assertEqual(x['pool_drops'],0)
    def test_candidate_flag_mutually_exclusive_with_legacy_test_alarm(self):
        import subprocess
        from test_attack_monitor import pcap_timed,ROOT,BIN
        f=self.base/'x.pcap';f.write_bytes(pcap_timed([(100,udp_frame())]))
        r=subprocess.run([str(BIN),'--pcap',str(f),'--candidate-gates',
                         '--test-alarm-pps','5'],capture_output=True,text=True)
        self.assertNotEqual(r.returncode,0)

if __name__=='__main__':unittest.main()
