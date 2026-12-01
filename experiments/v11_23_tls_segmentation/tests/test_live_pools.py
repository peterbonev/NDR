import json, os, struct, subprocess, tempfile, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
BIN=Path(os.environ.get('NDR_BIN',ROOT/'build/ndr_live_pools'))
BIN_UB=ROOT/'build/ndr_live_pools_ubsan'

def pcaps(frames, ipv6=False):
    gh=struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1)
    data=bytearray(gh)
    for i,f in enumerate(frames):
        data+=struct.pack('<IIII',1600000000,i%1000000,len(f),len(f))+f
    return bytes(data)
def tcp(sport=40000,dport=25565,flags=2):
    eth=b'\x11'*6+b'\x22'*6+b'\x08\x00'
    t=struct.pack('!HHIIHHHH',sport,dport,0,0,0x5000|flags,4096,0,0)
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(t),1,0,64,6,0,b'\x0a\x00\x00\x01',b'\x0a\x00\x00\x02')
    return eth+ip+t
def udp():
    eth=b'\x11'*6+b'\x22'*6+b'\x08\x00'
    body=struct.pack('!HHHH',12345,53,8,0)
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,28,2,0,64,17,0,b'\x0a\x00\x00\x01',b'\x0a\x00\x00\x02')
    return eth+ip+body

def run(binfile,inputs,extra=()):
    return subprocess.run([str(binfile),*[x for v in inputs for x in ('--pcap',str(v))],*extra],capture_output=True,text=True,timeout=45)

class LivePools(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)
    def write(self,name,data):
        p=self.path/name;p.write_bytes(data);return p
    def test_exact_metadata_and_collision_breaker(self):
        p=self.write('same.pcap',pcaps([tcp()]*100))
        x=run(BIN,[p],['--slots','2048'])
        self.assertEqual(x.returncode,0,x.stderr)
        r=json.loads(x.stdout)
        self.assertEqual(r['recorded'],100)
        self.assertEqual([t['packets'] for t in r['tracks']],[100,100])
        self.assertEqual([t['syn'] for t in r['tracks']],[100,100])
        ids=r['id_samples'];self.assertEqual(len(ids),3)
        self.assertEqual(len({i['sequence'] for i in ids}),3)
        self.assertEqual({i['src'] for i in ids},{'10.0.0.1'})
        self.assertEqual({i['dport'] for i in ids},{25565})
        self.assertTrue(all(i['utc_ns']>0 and i['monotonic_ns']>0 for i in ids))
        self.assertEqual(len(r['run_nonce']),32)
    def test_multifile_capture_sort_analysis_overlap(self):
        p=self.write('a.pcap',pcaps([tcp()]*300))
        q=self.write('b.pcap',pcaps([udp()]*300))
        r=run(BIN,[p,q],['--slots','4096','--reorder-ms','0','--pace-us','500'])
        self.assertEqual(r.returncode,0,r.stderr)
        x=json.loads(r.stdout)
        self.assertEqual(x['capture_workers'],2)
        self.assertEqual(x['sort_workers'],4)
        self.assertEqual(x['analyze_workers'],4)
        self.assertTrue(x['equal_track_count'])
        self.assertEqual(x['recorded'],600)
        self.assertTrue(all(t['sort_started_before_last_ingest'] and t['analyze_started_before_last_ingest'] for t in x['overlap']['tracks']))
    def test_watermark_defaults_10_and_15_seconds(self):
        p=self.write('test.pcap',pcaps([udp()]*20))
        x=run(BIN,[p],['--slots','2048'])
        self.assertEqual(x.returncode,0,x.stderr)
        self.assertEqual([t['reorder_ms'] for t in json.loads(x.stdout)['tracks']],[10000,15000])
    def test_invalid_magic_not_success(self):
        p=self.write('bad.pcap',b'not a pcap header!')
        x=run(BIN,[p])
        self.assertNotEqual(x.returncode,0)
        self.assertEqual(json.loads(x.stdout)['capture_errors'],1)
    def test_truncated_record_detected(self):
        p=self.write('bad.pcap',pcaps([tcp()]*2)[:-1])
        x=run(BIN,[p])
        self.assertNotEqual(x.returncode,0)
        self.assertEqual(json.loads(x.stdout)['capture_errors'],1)
    def test_undersized_pool_never_falsely_succeeds(self):
        p=self.write('pressure.pcap',pcaps([udp()]*5000))
        x=run(BIN,[p],['--slots','1024'])
        self.assertNotEqual(x.returncode,0)
        r=json.loads(x.stdout)
        self.assertGreater(r['pool_drops'],0)
        self.assertEqual(r['tracks'][0]['packets'],r['recorded'])
    def test_ubsan_valid_trace(self):
        p=self.write('valid.pcap',pcaps([tcp()]*100+[udp()]*100))
        x=run(BIN_UB,[p],['--slots','2048','--reorder-ms','1'])
        self.assertEqual(x.returncode,0,x.stderr)
        self.assertEqual(json.loads(x.stdout)['tracks'][0]['packets'],200)
    def test_multithreaded_stress_repeat(self):
        p=self.write('a.pcap',pcaps([tcp()]*2000))
        q=self.write('b.pcap',pcaps([udp()]*2000))
        for _ in range(3):
            x=run(BIN,[p,q],['--reorder-ms','0','--slots','8192'])
            self.assertEqual(x.returncode,0,x.stderr)
            r=json.loads(x.stdout)
            self.assertEqual(r['tracks'][0]['packets'],4000)
            self.assertEqual(r['tracks'][1]['packets'],4000)
            self.assertEqual(r['tracks'][0]['checksum'],r['tracks'][1]['checksum'])

if __name__=='__main__':unittest.main()

# Additional tests are loaded by unittest discovery from this separate class.
class HistoricalOrdering(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)
    def test_capture_time_10_vs_15_watermark(self):
        # Arrival order (PCAP file order): 118s, 130s, 100s.
        # At time 130s, 10s track may finalize 118; 15s must retain it.
        # This is controlled retrospective event-time reordering, NOT measured live NIC jitter.
        f=tcp(); header=struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1)
        data=header+b''.join(struct.pack('<IIII',t,0,len(f),len(f))+f for t in (118,130,100))
        path=self.path/'late.pcap';path.write_bytes(data)
        r=run(BIN,[path],['--sort-clock','capture','--pace-us','100000','--slots','2048'])
        self.assertEqual(r.returncode,0,r.stderr)
        result=json.loads(r.stdout)
        self.assertEqual(result['ordering_clock'],'original_pcap_timestamp')
        self.assertEqual(result['tracks'][0]['packets'],3)
        self.assertEqual(result['tracks'][1]['packets'],3)
        self.assertGreater(result['tracks'][0]['out_of_order'],result['tracks'][1]['out_of_order'])
    def test_live_sort_rejects_source_clock(self):
        r=subprocess.run([str(BIN),'--iface','lo','--sort-clock','capture'],capture_output=True,text=True)
        self.assertNotEqual(r.returncode,0)
