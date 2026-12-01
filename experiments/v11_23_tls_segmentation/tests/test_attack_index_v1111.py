"""V11.11: target-first indexing; packet-aligned labels absent. No provenance claims."""
import json, tempfile, struct, unittest
from pathlib import Path
from test_candidate_gates_v1110 import CandidateEvidence
from test_attack_monitor import udp_frame, tcp_frame, pcap_timed, BIN
from test_live_pools import run

class AttackIndexIntegration(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)
        self.helper=CandidateEvidence()
    def execute(self,rows,opts):
        p=self.path/'traffic.pcap';p.write_bytes(pcap_timed(rows))
        r=run(BIN,[p],['--slots','4096','--reorder-ms','0','--rate-clock','capture',*opts])
        self.assertEqual(r.returncode,0,r.stderr[:3000]);return json.loads(r.stdout)
    @staticmethod
    def opts(pp=6):return ('--candidate-gates','--candidate-pps',str(pp),'--candidate-min-bytes','4000','--candidate-peer-bits','2')
    def test_candidate_target_and_temporary_source(self):
        rows=[(100,self.helper.with_src(udp_frame(payload_len=740),i)) for i in range(25)]
        x=self.execute(rows,self.opts())
        t=x['attack_index'];m=x['attack_monitor']
        self.assertEqual(m['alarm_openings'],1)
        self.assertEqual(t['proven_attacker_count'],0)
        self.assertEqual(t['pattern_qualified_count'],0)
        self.assertEqual(t['target_allocated'],1)
        self.assertEqual(t['candidate_openings'],1)
        self.assertGreater(t['source_allocated'],0)
        self.assertGreater(t['source_observations'],0)
        self.assertEqual(t['target_overflows'],0)
        self.assertEqual(t['pattern_checks']['g01'],t['candidate_checks'])
        self.assertEqual(x['recorded'],25)
    def test_source_changes_do_not_change_target_identity(self):
        rows=[(100,self.helper.with_src(tcp_frame(flags=2),i)) for i in range(25)]
        x=self.execute(rows,self.opts())
        self.assertEqual(x['attack_monitor']['alarm_openings'],1)
        self.assertEqual(x['attack_index']['target_allocated'],1)
        self.assertGreater(x['attack_index']['source_allocated'],1)
        self.assertEqual(x['attack_index']['pattern_checks']['g02'],x['attack_index']['candidate_checks'])
    def test_reflection_ports_group_ephemeral_destinations(self):
        rows=[]
        for i in range(24):
            b=bytearray(self.helper.with_src(udp_frame(dst_port=45000+i,payload_len=740),i))
            b[34:36]=struct.pack('!H',53)
            rows.append((100,bytes(b)))
        x=self.execute(rows,self.opts())
        self.assertEqual(x['attack_monitor']['alarm_openings'],1)
        self.assertEqual(x['attack_index']['target_allocated'],1)
        self.assertEqual(x['attack_index']['pattern_checks']['g04'],x['attack_index']['candidate_checks'])
        self.assertEqual(x['attack_index']['proven_attacker_count'],0)
    def test_no_candidate_index_when_disabled(self):
        x=self.execute([(100,udp_frame(payload_len=740))]*20,())
        self.assertFalse(x['attack_index']['enabled'])
        self.assertEqual(x['attack_monitor']['alarm_openings'],0)
    def test_empty_trust_pool_does_not_block_known_vector_evidence(self):
        rows=[(100,self.helper.with_src(udp_frame(payload_len=740),i)) for i in range(25)]
        x=self.execute(rows,self.opts())
        self.assertEqual(x['attack_monitor']['alarm_openings'],1)
        self.assertEqual(x['attack_index']['proven_attacker_count'],0)
    def test_two_captures_concurrent_one_target(self):
        a=self.path/'a.pcap';b=self.path/'b.pcap'
        rows=[(100,self.helper.with_src(udp_frame(payload_len=740),i)) for i in range(28)]
        a.write_bytes(pcap_timed(rows));b.write_bytes(pcap_timed(rows))
        r=run(BIN,[a,b],['--slots','4096','--reorder-ms','0','--rate-clock','capture','--pace-us','100',*self.opts()])
        self.assertEqual(r.returncode,0,r.stderr)
        x=json.loads(r.stdout)
        self.assertEqual(x['recorded'],56)
        self.assertEqual([z['packets'] for z in x['tracks']],[56,56])
        self.assertEqual(x['attack_index']['target_allocated'],1)
        self.assertEqual(x['attack_index']['proven_attacker_count'],0)

if __name__=='__main__':unittest.main()
