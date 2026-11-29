"""Offline lifecycle test-gate checks; no attack ground truth is implied."""
import json, struct, subprocess, unittest
from pathlib import Path
from test_service import A,B,C,ip,tcp,udp,eth,rec,pcap,run,scopes
BIN=Path(__file__).resolve().parents[1]/'build/ndr_stage1_lifecycle'

def large_udp(port=9090,src=A,dst=B,reply=False):
    body=udp(9090,41000) if reply else udp(41000,port)
    return eth(ip(17,body+b'X'*1000,src,dst))

def large_tcp(port=8080,flags=2,src=A,dst=B):
    return eth(ip(6,tcp(41000,port,flags)+b'Y'*1000,src,dst))

class Lifecycle(unittest.TestCase):
    def test_default_no_probe_avoids_payload_skip(self):
        x=large_udp()
        _,r=run(pcap([rec(1,x) for _ in range(10)]),'--protect','10.0.0.2')
        q=r['high_speed_lifecycle']
        self.assertEqual(q['episodes'],0)
        self.assertEqual(q['header_only_frames'],0)
        self.assertEqual(q['full_frames'],10)
        self.assertEqual(q['gate'],'EXTERNAL_ALARM_NOT_WIRED')

    def test_g01_alarm_then_header_only_and_recovery(self):
        x=large_udp(); y=large_udp(7070)
        data=pcap([rec(100,x) for _ in range(20)]+[rec(101,y) for _ in range(4)]+[rec(110,x)])
        code,r=run(data,'--protect','10.0.0.2','--test-alarm-pps','5','--recover-s','5')
        self.assertEqual(code,0,r)
        q=r['high_speed_lifecycle'];self.assertEqual(q['episodes'],1)
        self.assertGreaterEqual(q['header_only_frames'],15)
        self.assertGreater(q['payload_bytes_skipped'],0)
        e=q['events'][0];self.assertEqual(e['end_type'],'QUIET_HOLDDOWN')
        self.assertEqual(e['header_only_packets'],15)
        self.assertEqual(e['raised_us'],100_000_000)
        self.assertEqual(e['finalization_us'],105_000_000)
        # Only protected-service 9090 skipped; unselected 7070 stayed full.
        self.assertEqual(q['full_frames'],4+5+1)
        self.assertEqual(scopes(r,'host')[0]['accepted_15']['packets'],25)
        self.assertEqual(r['capture_quality']['ip_truncated'],0)

    def test_g02_syn_dominance_required(self):
        x=large_tcp(flags=2); y=large_tcp(flags=16)
        code,r=run(pcap([rec(5,y) for _ in range(20)]),'--protect','10.0.0.2','--test-alarm-pps','5','--test-vector','g02')
        self.assertEqual(code,0,r)
        self.assertEqual(r['high_speed_lifecycle']['episodes'],0)
        code,r=run(pcap([rec(5,x) for _ in range(12)]),'--protect','10.0.0.2','--test-alarm-pps','5','--test-vector','g02')
        self.assertEqual(code,0,r)
        self.assertEqual(r['high_speed_lifecycle']['episodes'],1)
        self.assertEqual(r['high_speed_lifecycle']['events'][0]['end_type'],'OPEN_AT_EOF')
        self.assertGreater(r['high_speed_lifecycle']['events'][0]['syn'],0)

    def test_g04_response_channel_only(self):
        # Source UDP/53 => incoming response channel, destination is protected host.
        x=eth(ip(17,udp(53,49000)+b'Z'*1000))
        code,r=run(pcap([rec(7,x) for _ in range(11)]),'--protect','10.0.0.2','--test-alarm-pps','4','--test-vector','g04')
        self.assertEqual(code,0,r)
        q=r['high_speed_lifecycle']
        self.assertEqual(q['episodes'],1)
        self.assertEqual(q['events'][0]['kind'],3)
        self.assertEqual(q['events'][0]['header_only_packets'],7)

    def test_two_episodes_and_unaffected_service(self):
        x=large_udp();other=large_udp(port=7070)
        data=pcap([rec(1,x) for _ in range(7)]+[rec(2,other)] +
                  [rec(12,x)]+[rec(13,x) for _ in range(7)])
        code,r=run(data,'--protect','10.0.0.2','--test-alarm-pps','3','--recover-s','5')
        self.assertEqual(code,0,r)
        q=r['high_speed_lifecycle']
        self.assertEqual(q['episodes'],2)
        self.assertEqual([e['end_type'] for e in q['events']],['QUIET_HOLDDOWN','OPEN_AT_EOF'])
        self.assertEqual(q['full_frames'],8)

    def test_nonfirst_fragments_g01_protocol_channel(self):
        raw=eth(ip(1,b'Z'*1000))
        code,r=run(pcap([rec(8,raw) for _ in range(8)]),'--protect','10.0.0.2','--test-alarm-pps','3','--test-vector','g01')
        self.assertEqual(code,0,r)
        q=r['high_speed_lifecycle']
        self.assertEqual(q['episodes'],1)
        self.assertEqual(q['events'][0]['kind'],4)
        self.assertEqual(q['header_only_frames'],5)

    def test_short_file_after_alarm_rejected_even_on_skip(self):
        x=large_udp()
        data=pcap([rec(10,x) for _ in range(7)])
        # Truncate payload of final header-only frame: fseek alone must not silently pass.
        data=data[:-10]
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/'trunc.pcap';path.write_bytes(data)
            cmd=[str(BIN),str(path),'--protect','10.0.0.2','--test-alarm-pps','3']
            v=subprocess.run(cmd,capture_output=True,text=True)
            self.assertNotEqual(v.returncode,0)

    def test_stdin_header_discard(self):
        x=large_udp()
        data=pcap([rec(1,x) for _ in range(7)])
        q=subprocess.run([str(BIN),'-','--protect','10.0.0.2','--test-alarm-pps','3'],input=data,capture_output=True)
        self.assertEqual(q.returncode,0,q.stderr)
        obj=json.loads(q.stdout)
        self.assertEqual(obj['high_speed_lifecycle']['header_only_frames'],4)

if __name__=='__main__':unittest.main()
