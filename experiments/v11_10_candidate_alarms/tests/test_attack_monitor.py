"""V11.7 concurrent scope monitor tests — controlled rate triggers, never maliciousness verdicts."""
import json, struct, unittest
from pathlib import Path
from test_live_pools import run

ROOT=Path(__file__).resolve().parents[1]
BIN=ROOT/'build/ndr_live_pools'
BIN_UB=ROOT/'build/ndr_live_pools_ubsan'


def udp_frame(dst_port=9999,src_port=40001,payload_len=750,ipdst=b'\x0a\x00\x00\x02'):
    payload=b'B'*payload_len
    udp=struct.pack('!HHHH',src_port,dst_port,8+len(payload),0)+payload
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(udp),0,0,64,17,0,b'\x0a\x00\x00\x01',ipdst)
    return b'\x11'*6+b'\x22'*6+b'\x08\x00'+ip+udp

def tcp_frame(dst_port=25565,flags=2,payload_len=720):
    p=b'C'*payload_len
    t=struct.pack('!HHIIHHHH',40001,dst_port,0,0,0x5000|flags,4096,0,0)+p
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(t),0,0,64,6,0,b'\x0a\x00\x00\x01',b'\x0a\x00\x00\x02')
    return b'\x11'*6+b'\x22'*6+b'\x08\x00'+ip+t

def pcap_timed(rows):
    b=bytearray(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
    for i,(sec,frame) in enumerate(rows):
        b+=struct.pack('<IIII',sec,i%1000000,len(frame),len(frame))+frame
    return bytes(b)

class MonitorTestCases(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.base=Path(self.tmp.name)
    def execute(self,rows,opts=(),binary=BIN):
        path=self.base/'test.pcap'; path.write_bytes(pcap_timed(rows))
        proc=run(binary,[path],['--slots','4096','--reorder-ms','0','--rate-clock','capture',*opts])
        self.assertEqual(proc.returncode,0,proc.stderr[:2000]+proc.stdout[:1000])
        return json.loads(proc.stdout)

    def test_scoped_alarm_switches_only_targeted_service(self):
        attacked=udp_frame(dst_port=9050)
        other=udp_frame(dst_port=8050)
        rows=[(100,attacked)]*12+[(100,other)]*4
        x=self.execute(rows,('--test-alarm-pps','5',))
        m=x['attack_monitor']
        self.assertEqual(m['alarm_openings'],1)
        self.assertEqual(m['header_only_packets'],7)
        self.assertEqual(m['normal_packets'],9)
        self.assertEqual(m['scope_counts']['g01'],2)
        self.assertEqual(m['source_bytes_skipped'],7*(len(attacked)-256))
        self.assertEqual(m['source_bytes_fetched'],9*len(attacked)+7*256)
        self.assertEqual(m['episodes_sample'][0]['header_packets'],7)
        self.assertEqual(m['episodes_sample'][0]['header_wire_bytes'],7*len(attacked))
        self.assertTrue(x['equal_track_count'])
        self.assertEqual(x['recorded'],16)
        self.assertEqual(x['pool_index'],'sparse_64_second_time_wheel_with_fallback')

    def test_no_alarm_default_gate(self):
        attack=udp_frame();rows=[(100,attack)]*20
        x=self.execute(rows)
        m=x['attack_monitor'];self.assertEqual(m['test_threshold_pps'],0)
        self.assertEqual(m['alarm_openings'],0)
        self.assertEqual(m['header_only_packets'],0)
        self.assertEqual(m['source_bytes_skipped'],0)

    def test_tcp_syn_qualifier_not_any_tcp_rate(self):
        ack=tcp_frame(flags=16);syn=tcp_frame(flags=2)
        rows=[(100,ack)]*10+[(100,syn)]*6
        x=self.execute(rows,('--test-alarm-pps','5',))
        m=x['attack_monitor'];self.assertEqual(m['alarm_openings'],1)
        self.assertEqual(m['header_only_packets'],1)
        self.assertEqual(m['scope_counts']['g02'],1)

    def test_reflection_channel_groups_variable_destination_ports(self):
        rows=[(100,udp_frame(dst_port=40000+i,src_port=53)) for i in range(10)]
        x=self.execute(rows,('--test-alarm-pps','5',))
        m=x['attack_monitor']
        self.assertEqual(m['scope_counts']['g04'],1)
        self.assertEqual(m['alarm_openings'],1)
        self.assertEqual(m['header_only_packets'],5)

    def test_idle_episode_closes_then_can_open_again(self):
        f=udp_frame()
        rows=[(100,f)]*7+[(107,f)]+[(107,f)]*7
        x=self.execute(rows,('--test-alarm-pps','3','--recover-s','5'))
        m=x['attack_monitor']
        self.assertEqual(m['alarm_openings'],2)
        self.assertEqual(m['recoveries'],1)
        self.assertEqual(m['episode_count'],2)
        self.assertEqual(m['active_scopes_at_end'],1)
        self.assertEqual(m['header_only_packets'],4+5)
        self.assertEqual(len(m['episodes_sample']),2)
        self.assertEqual([e['end_type'] for e in m['episodes_sample']],['QUIET_HOLDDOWN','OPEN_AT_EOF'])
        self.assertEqual([e['header_packets'] for e in m['episodes_sample']],[4,5])
        self.assertTrue(all(e['last_observed_ns']>=e['start_ns'] for e in m['episodes_sample']))

    def test_original_timestamp_does_not_replace_local_packet_identity(self):
        f=udp_frame();rows=[(100,f)]*7
        x=self.execute(rows,('--test-alarm-pps','3',))
        ids=x['id_samples'];self.assertEqual(len(ids),3)
        self.assertTrue(all(i['utc_ns']!=i['original_capture_ns'] for i in ids))
        self.assertEqual(len({i['sequence'] for i in ids}),3)
        self.assertEqual(x['attack_monitor']['rate_clock'],'original_pcap_timestamp')
        self.assertEqual(x['ordering_clock'],'local_receive_monotonic')

    def test_concurrent_two_sources_one_target(self):
        f=udp_frame();frames=pcap_timed([(100,f)]*60)
        a=self.base/'a.pcap';b=self.base/'b.pcap';a.write_bytes(frames);b.write_bytes(frames)
        p=run(BIN,[a,b],['--slots','4096','--reorder-ms','0','--rate-clock','capture',
                         '--test-alarm-pps','8','--pace-us','100'])
        self.assertEqual(p.returncode,0,p.stderr)
        x=json.loads(p.stdout)
        self.assertEqual(x['recorded'],120)
        self.assertEqual([t['packets'] for t in x['tracks']],[120,120])
        self.assertEqual(x['attack_monitor']['scope_counts']['g01'],1)
        self.assertEqual(x['attack_monitor']['alarm_openings'],1)
        self.assertGreater(x['attack_monitor']['header_only_packets'],70)
        self.assertEqual(x['attack_monitor']['scope_overflows'],0)

    def test_alarm_emitted_while_capture_is_still_ingesting(self):
        f=udp_frame()
        p=self.base/'paced.pcap';p.write_bytes(pcap_timed([(100,f)]*60))
        proc=run(BIN,[p],['--slots','4096','--reorder-ms','0','--rate-clock','capture',
                              '--test-alarm-pps','5','--pace-us','1000'])
        self.assertEqual(proc.returncode,0,proc.stderr)
        result=json.loads(proc.stdout)
        self.assertTrue(result['attack_monitor']['alarm_before_last_ingest'])
        self.assertTrue(result['equal_track_count'])
        self.assertEqual(result['attack_monitor']['alarm_openings'],1)

    def test_scope_capacity_overflow_is_reported_without_packet_loss(self):
        rows=[(100,udp_frame(dst_port=1500+i,payload_len=0)) for i in range(32775)]
        p=self.base/'fanout.pcap';p.write_bytes(pcap_timed(rows))
        proc=run(BIN,[p],['--slots','65536','--reorder-ms','0','--rate-clock','capture',
                              '--test-alarm-pps','100000'])
        self.assertEqual(proc.returncode,0,proc.stderr)
        x=json.loads(proc.stdout)
        self.assertEqual(x['recorded'],32775)
        self.assertEqual(x['attack_monitor']['allocated_scopes'],32768)
        self.assertGreaterEqual(x['attack_monitor']['scope_overflows'],7)
        self.assertEqual(x['pool_drops'],0)
        self.assertEqual([t['packets'] for t in x['tracks']],[32775,32775])

    def test_ubsan_scoped_mode(self):
        f=udp_frame()
        x=self.execute([(100,f)]*15,('--test-alarm-pps','4',),binary=BIN_UB)
        self.assertEqual(x['attack_monitor']['header_only_packets'],11)

    def test_zero_seconds_recovery_does_not_break_packet_accounting(self):
        f=udp_frame()
        rows=[(100,f)]*6+[(101,f)]*6
        x=self.execute(rows,('--test-alarm-pps','3','--recover-s','0'))
        self.assertEqual(x['recorded'],12)
        self.assertEqual(x['tracks'][0]['packets'],12)
        self.assertEqual(x['tracks'][1]['packets'],12)

if __name__=='__main__':unittest.main()
