"""V11.19 bounded-frame pressure and recovery evidence; offline PCAP only."""
import unittest
from test_l7_memory_v1118 import run
from test_session_l7_v1117 import frame

class FramePressure(unittest.TestCase):
    def test_saturated_pool_rejects_without_scanning_slots(self):
        request=b'GET /pressure HTTP/1.1\r\nHost: local\r\n\r\n'
        items=[(i+1,frame(101+i*len(request),request)) for i in range(40)]
        v=run(items,True,slots=1,reorder=60000)
        fp=v['frame_pool']
        self.assertEqual(v['recorded'],40)
        self.assertEqual([x['packets'] for x in v['tracks']],[40,40])
        self.assertEqual(v['pool_drops'],0)
        self.assertGreater(fp['admission_misses'],0)
        self.assertEqual(fp['fast_full_rejects'],fp['admission_misses'])
        self.assertGreaterEqual(fp['saturation_events'],1)
        self.assertGreaterEqual(fp['recovery_events'],1)
        self.assertLess(fp['claim_word_visits'],40)
        self.assertEqual(fp['remaining_live'],0)
        self.assertEqual(fp['free_slots'],1)
        self.assertEqual(v['l7']['evidence_status'],'PARTIAL_HOLD')
        self.assertEqual(v['l7']['header_only_skipped'],0)
        self.assertEqual(v['l7']['reference_gaps'],fp['admission_misses'])

    def test_paced_reuse_preserves_http_without_reference_gaps(self):
        # The paced test is an offline concurrency/recycling fixture,
        # not a measured physical-NIC latency or pps qualification.
        from tempfile import TemporaryDirectory
        from pathlib import Path
        import subprocess,json
        from test_session_l7_v1117 import pcap
        from test_l7_memory_v1118 import BIN
        request=b'GET /recover HTTP/1.1\r\nHost: local\r\n\r\n'
        items=[(1,frame(100,flags=2))]+[(i+2,frame(101+i*len(request),request)) for i in range(600)]
        with TemporaryDirectory() as td:
            path=Path(td)/'pcap.pcap';path.write_bytes(pcap(items))
            args=[str(BIN),'--pcap',str(path),'--l7-memory','--sort-clock','receive','--reorder-ms','0',
                  '--slots','8192','--frame-slots','64','--pace-us','1000']
            r=subprocess.run(args,capture_output=True,text=True,timeout=60)
            self.assertEqual(r.returncode,0,r.stderr)
            v=json.loads(r.stdout)
        self.assertEqual(v['recorded'],601)
        self.assertEqual(v['pool_drops'],0)
        self.assertEqual(v['frame_pool']['admission_misses'],0)
        self.assertLessEqual(v['frame_pool']['remaining_live'],64)
        self.assertEqual(v['frame_pool']['free_slots']+v['frame_pool']['remaining_live'],64)
        # JSON is emitted before final parser teardown; successful process exit
        # already verifies that all remaining leases were eventually returned.
        self.assertGreater(v['frame_pool']['stored'],64) # generations reused
        self.assertEqual(v['l7']['requests'],600)
        self.assertEqual(v['l7']['reference_gaps'],0)
        self.assertTrue(all(x['analyze_started_before_last_ingest'] for x in v['overlap']['tracks']))

if __name__=='__main__':unittest.main()
