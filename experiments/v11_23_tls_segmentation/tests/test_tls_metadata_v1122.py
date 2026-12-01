"""V11.22: bounded TLS handshake metadata on sorted TCP streams, never decrypted."""
import struct, unittest
from test_l7_memory_v1118 import run
from test_session_l7_v1117 import frame,CLIENT,SERVER

U16=lambda n:struct.pack('!H',n)
def ext(t,p):return U16(t)+U16(len(p))+p
def rec(t,p):return bytes((t,3,3))+U16(len(p))+p
def hs(t,p):return bytes((t,))+len(p).to_bytes(3,'big')+p

def client_hello(sni=b'example.test',ech=False):
    sni_entry=b'\0'+U16(len(sni))+sni
    sn=ext(0,U16(len(sni_entry))+sni_entry)
    alpn=ext(16,U16(3)+b'\x02h2')
    versions=ext(43,b'\x04\x03\x04\x03\x03')
    extra=ext(0xfe0d,b'\x01\x00') if ech else b''
    exts=sn+alpn+versions+extra
    return hs(1,b'\x03\x03'+bytes(32)+b'\0'+U16(2)+b'\x13\x01'+b'\x01\x00'+U16(len(exts))+exts)

def server_hello():
    sv=ext(43,b'\x03\x04')
    return hs(2,b'\x03\x03'+bytes(32)+b'\0'+b'\x13\x01'+b'\0'+U16(len(sv))+sv)

def rsp(seq,payload,flags=0x18):
    return frame(seq,payload,flags,src=SERVER,dst=CLIENT,sport=443,dport=42000)

def cli(seq,payload,flags=0x18):
    return frame(seq,payload,flags,src=CLIENT,dst=SERVER,sport=42000,dport=443)

class TlsMetadata(unittest.TestCase):
    def assert_both(self,items):
        a=run(items,False)['l7'];b=run(items,True)['l7']
        self.assertEqual(a['tls_metadata'],b['tls_metadata'])
        return a

    def test_bidirectional_tls13_sni_alpn_ech_and_appdata(self):
        a=rec(22,client_hello(ech=True));b=rec(22,server_hello())
        items=[(1,cli(100,b'',2)),(2,rsp(500,b'',0x12)),
               (3,cli(101,a[:2])),(4,cli(103,a[2:16])),(5,cli(117,a[16:])),
               (6,rsp(501,b[:6])),(7,rsp(507,b[6:])),
               (8,cli(101+len(a),rec(23,b'\0'*44)))]
        v=self.assert_both(items)
        t=v['tls_metadata']
        self.assertEqual((t['client_hellos'],t['server_hellos'],t['sni_present'],t['alpn_present'],
                         t['tls13_supported'],t['ech_advertised'],t['encrypted_records'],t['encrypted_bytes']),
                         (1,1,1,1,2,1,1,44),t)
        self.assertEqual((v['requests'],v['responses'],v['non_http']),(0,0,0))
        self.assertFalse(t['decrypted'])

    def test_handshake_split_across_tls_records(self):
        h=client_hello();a=rec(22,h[:41]);b=rec(22,h[41:]);v=self.assert_both([(1,cli(101,a+b))])
        self.assertEqual((v['tls_metadata']['client_hellos'],v['tls_metadata']['records']),(1,2))

    def test_out_of_order_tcp_delivery(self):
        a=rec(22,client_hello());parts=(a[:20],a[20:])
        v=self.assert_both([(1,cli(100,b'',2)),(2,cli(121,parts[1])),(3,cli(101,parts[0]))])
        self.assertEqual(v['tls_metadata']['client_hellos'],1)

    def test_malformed_extension_fail_closed(self):
        h=client_hello();corrupt=bytearray(h);corrupt[-1]=0xff  # corrupt supported_versions final byte, still valid GREASE-style
        # Instead break the SNI list length from 0x000f to 0xffff.
        pos=bytes(corrupt).find(b'example.test')
        corrupt[pos-5:pos-3]=b'\xff\xff'  # length of extension's SNI list
        v=self.assert_both([(1,cli(101,rec(22,bytes(corrupt))))])
        self.assertEqual(v['tls_metadata']['malformed_hold'],1,v)
        self.assertEqual(v['tls_metadata']['client_hellos'],0,v)
        self.assertEqual(v['tls_metadata']['sni_present'],0,v)

    def test_invalid_tls_record_length(self):
        v=self.assert_both([(1,cli(101,b'\x16\x03\x03\xff\xffhello'))])
        self.assertEqual(v['tls_metadata']['malformed_hold'],1)

    def test_oversized_hello_hold_not_event(self):
        h=hs(1,b'\x03\x03'+bytes(5000))
        v=self.assert_both([(1,cli(101,rec(22,h)))])
        self.assertEqual(v['tls_metadata']['oversized_hold'],1,v)
        self.assertEqual(v['tls_metadata']['client_hellos'],0,v)

    def test_incomplete_hello_hold(self):
        a=rec(22,client_hello());v=self.assert_both([(1,cli(101,a[:25]))])
        self.assertEqual(v['tls_metadata']['client_hellos'],0)
        self.assertGreater(v['tls_metadata']['partial_hold'],0)

    def test_midstream_encrypted_record_is_opaque(self):
        v=self.assert_both([(1,cli(101,rec(23,b'\xff'*30)))])
        self.assertEqual(v['tls_metadata']['encrypted_records'],1)
        self.assertEqual(v['tls_metadata']['client_hellos'],0)
        self.assertFalse(v['tls_metadata']['decrypted'])

    def test_truncated_encrypted_record_counts_observed_bytes_only(self):
        v=self.assert_both([(1,cli(101,b'\x17\x03\x03\x01\x00'+bytes(7)))])
        self.assertEqual(v['tls_metadata']['encrypted_records'],0)
        self.assertEqual(v['tls_metadata']['encrypted_bytes'],7)
        self.assertGreater(v['tls_metadata']['partial_hold'],0)

    def test_duplicate_sni_extension_rejected(self):
        h=client_hello();x=h.find(b'example.test');self.assertGreater(x,0)
        # Duplicate the exact SNI extension immediately ahead of the others.
        offset=4+2+32+1+2+2+1+1
        ext_len=int.from_bytes(h[offset:offset+2],'big')
        exts=h[offset+2:offset+2+ext_len]
        one=exts[:4+int.from_bytes(exts[2:4],'big')]
        new_exts=one+exts
        body=h[4:offset]+U16(len(new_exts))+new_exts
        v=self.assert_both([(1,cli(101,rec(22,hs(1,body))))])
        self.assertEqual(v['tls_metadata']['malformed_hold'],1)
        self.assertEqual(v['tls_metadata']['client_hellos'],0)

    def test_tls_metadata_sample_is_not_plaintext(self):
        v=self.assert_both([(1,cli(101,rec(22,client_hello())))])
        samples=v['tls_session_samples'];self.assertEqual(len(samples),1)
        self.assertGreater(samples[0]['sni_hash64'],0)
        self.assertGreater(samples[0]['alpn_first_hash64'],0)
        self.assertNotIn('example.test',str(samples))

    def test_http_remains_http(self):
        v=self.assert_both([(1,cli(101,b'GET / HTTP/1.1\r\nHost: x\r\n\r\n'))])
        self.assertEqual(v['requests'],1)
        self.assertEqual(v['tls_metadata']['records'],0)

if __name__=='__main__':unittest.main()
