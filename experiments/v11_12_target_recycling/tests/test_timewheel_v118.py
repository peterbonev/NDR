import json, subprocess, unittest
from pathlib import Path
from test_live_pools import tcp, udp, pcaps, run, BIN, BIN_UB
from tempfile import TemporaryDirectory
ROOT=Path(__file__).resolve().parents[1]
class WheelQualification(unittest.TestCase):
    def test_epoch_reuse_guard_native(self):
        q=subprocess.run([str(ROOT/'build/timewheel_unit')],text=True,capture_output=True,timeout=10)
        self.assertEqual(q.returncode,0,q.stderr)
        self.assertIn('TIMEWHEEL_ATOMIC_RECYCLING_PASS',q.stdout)
    def test_epoch_reuse_guard_ubsan(self):
        q=subprocess.run([str(ROOT/'build/timewheel_unit_ubsan')],text=True,capture_output=True,timeout=10)
        self.assertEqual(q.returncode,0,q.stderr)
    def test_time_indexed_counts(self):
        with TemporaryDirectory() as td:
            p=Path(td)/'w.pcap';p.write_bytes(pcaps([tcp()]*300+[udp()]*300))
            v=run(BIN,[p],['--slots','2048'])
            self.assertEqual(v.returncode,0,v.stderr)
            r=json.loads(v.stdout)
            d=r['time_directory']
            self.assertEqual(d['assigned'],600)
            self.assertEqual(d['fallback_assignments'],0)
            self.assertEqual(r['pool_bitmap_words_scanned'],0)
            self.assertEqual([x['packets'] for x in r['tracks']],[600,600])
            self.assertTrue(all(x['out_of_order']==0 for x in r['tracks']))

    def test_sorted_more_than_one_batch(self):
        with TemporaryDirectory() as td:
            p=Path(td)/'many.pcap';p.write_bytes(pcaps([tcp()]*3500+[udp()]*3500))
            v=run(BIN,[p],['--slots','16384'])
            self.assertEqual(v.returncode,0,v.stderr)
            r=json.loads(v.stdout)
            self.assertEqual([x['packets'] for x in r['tracks']],[7000,7000])
            self.assertTrue(all(x['out_of_order']==0 for x in r['tracks']))

    def test_saturated_pool_is_explicit(self):
        with TemporaryDirectory() as td:
            p=Path(td)/'saturated.pcap';p.write_bytes(pcaps([tcp()]*5000))
            v=run(BIN,[p],['--slots','1024'])
            self.assertNotEqual(v.returncode,0)
            r=json.loads(v.stdout)
            self.assertGreater(r['pool_drops'],0)
            self.assertEqual([x['packets'] for x in r['tracks']],[r['recorded']]*2)

if __name__=='__main__':unittest.main()
