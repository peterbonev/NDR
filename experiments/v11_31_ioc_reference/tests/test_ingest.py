import ctypes as C, importlib.util, json, pathlib, struct, unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('ingest', ROOT/'tools/ingest.py'); m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
NOW=m.stamp('2026-12-09T08:01:00Z')
class View(C.Structure): _fields_=[('bytes',C.c_void_p),('count',C.c_uint32)]
class Hits(C.Structure): _fields_=[('n',C.c_uint32),('record_offsets',C.c_uint64*64)]
lib=C.CDLL(str(ROOT/'tests/libioc.so')); lib.ioc_open.argtypes=[C.POINTER(View),C.c_void_p,C.c_size_t]; lib.ioc_lookup.argtypes=[C.POINTER(View),C.c_void_p,C.c_uint64,C.POINTER(Hits)]
def record(kind='domain',value='example.invalid',**kw):
    return dict(dict(kind=kind,value=value,valid_from='2026-12-01T00:00:00Z',expires='2026-12-10T00:00:00Z',malware='synthetic',provider_status='reported'),**kw)
def build(rs): return m.build(json.dumps(rs).encode(),'normalized','test','https://example.invalid/',NOW)
def opened(blob):
    buf=C.create_string_buffer(blob); v=View(); ok=lib.ioc_open(C.byref(v),buf,len(blob)); return ok,v,buf
class Test(unittest.TestCase):
    def test_real_projection(self):
        blob,obs,manifest=m.build((ROOT/'fixtures/feodo_projection.json').read_bytes(),'feodo','feodo-projection','https://feodotracker.abuse.ch/downloads/ipblocklist.json',NOW)
        self.assertEqual((len(obs),manifest['expired_records'],manifest['active_records']),(5,5,0)); self.assertEqual(opened(blob)[0],1)
    def test_kinds(self):
        for k,v in [('ip','192.0.2.1'),('ip','2001:db8::1'),('ip-port','192.0.2.1:443'),('ip-port','[2001:db8::1]:443'),('domain','Example.Invalid.'),('url','https://example.invalid/A?q=X'),('sha256','ab'*32),('sha1','ab'*20),('md5','ab'*16)]:
            with self.subTest(k=k,v=v):
                b,_,_=build([record(k,v)]); ok,view,buf=opened(b); self.assertEqual(ok,1); hits=Hits(); self.assertEqual(lib.ioc_lookup(C.byref(view),m.canonical(k,v),NOW,C.byref(hits)),1); self.assertEqual((hits.n,hits.record_offsets[0]),(1,16))
    def test_invalid(self):
        for k,v in [('ip','999.0.0.1'),('ip','fe80::1%eth0'),('ip-port','192.0.2.1:0'),('ip-port','2001:db8::1:443'),('domain','a..b'),('domain','a_b'),('domain','192.0.2.1'),('url','file:///etc/passwd'),('url','https://user@example.invalid/'),('url','https://example.invalid/#a'),('sha256','zz'*32),('md5','a'*33),('url','https://example.invalid/'+'x'*512)]:
            with self.subTest(k=k,v=v),self.assertRaises(ValueError):build([record(k,v)])
    def test_expiry(self):
        b,_,_=build([record()]); ok,v,buf=opened(b); self.assertEqual(ok,1); h=Hits(); k=m.canonical('domain','example.invalid'); start=m.stamp('2026-12-01'); end=m.stamp('2026-12-10');
        for t,expected in [(start-1,0),(start,1),(end-1,1),(end,0)]:self.assertEqual(lib.ioc_lookup(C.byref(v),k,t,C.byref(h)),expected)
    def test_inactive(self):
        for status in ('revoked','offline'):
            _,obs,manifest=build([record(provider_status=status)]);self.assertEqual((len(obs),manifest['active_records']),(1,0))
    def test_conflict(self):
        with self.assertRaises(ValueError):build([record(),record(provider_status='revoked')])
    def test_dedup(self):
        b,_,manifest=build([record(),record()]);self.assertEqual(manifest['duplicates'],1);self.assertEqual(b,build([record()])[0])
    def test_order(self):
        rs=[record(value='z.invalid'),record(value='a.invalid'),record(value='b.invalid')];self.assertEqual(build(rs)[0],build(rs[::-1])[0])
    def test_cap(self):
        with self.assertRaises(ValueError):build([record(malware=str(i)) for i in range(65)])
    def test_multiple_hits(self):
        b,_,_=build([record(malware=str(i)) for i in range(64)]);ok,v,buf=opened(b);self.assertEqual(ok,1);h=Hits();self.assertEqual(lib.ioc_lookup(C.byref(v),m.canonical('domain','example.invalid'),NOW,C.byref(h)),1);self.assertEqual(h.n,64)
    def test_miss(self):
        b,_,_=build([record('ip-port','192.0.2.1:443')]);ok,v,buf=opened(b);h=Hits();self.assertEqual(lib.ioc_lookup(C.byref(v),m.canonical('ip-port','192.0.2.1:80'),NOW,C.byref(h)),0)
    def test_malformed_binary(self):
        b,_,_=build([record(),record(value='z.invalid')]);r=m.ROW_SIZE
        for bad in (b'',b[:-1],b+b'\0',b'X'+b[1:],b[:8]+struct.pack('>I',999)+b[12:],b[:16]+b[16+r:]+b[16:16+r],b[:16]+b'\xff'+b[17:]):self.assertEqual(opened(bad)[0],0)
    def test_json_duplicate(self):
        with self.assertRaises(ValueError):m.build(b'[{"a":1,"a":2}]','normalized','test','test',NOW)
    def test_invalid_interval(self):
        with self.assertRaises(ValueError):build([record(expires='2026-11-01')])
    def test_future(self):
        with self.assertRaises(ValueError):build([record(valid_from='2026-12-10',expires='2026-12-11')])
if __name__=='__main__':unittest.main(verbosity=2)
