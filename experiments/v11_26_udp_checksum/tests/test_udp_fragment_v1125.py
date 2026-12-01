"""V11.25 pending end-to-end gates; fixtures are synthetic, never transmitted."""
import struct, unittest
from test_session_l7_v1117 import run, BINU, CLIENT, SERVER

def packet(part, off, more, ver=4, ident=17):
    if ver==4:
        ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(part),ident,(off//8)|(0x2000 if more else 0),64,17,0,CLIENT,SERVER)
        return b'\x11'*6+b'\x22'*6+b'\x08\x00'+ip+part
    src=b'\x20\x01'+b'\0'*13+b'\1';dst=b'\x20\x01'+b'\0'*13+b'\2'
    ip=struct.pack('!IHBB16s16s',0x60000000,8+len(part),44,64,src,dst)
    frag=struct.pack('!BBHI',17,0,off|(1 if more else 0),ident)
    return b'\x11'*6+b'\x22'*6+b'\x86\xdd'+ip+frag+part

def body(length=24,checksum=1):
    return struct.pack('!HHHH',53000,53,length,checksum)+b'x'*16

class UdpFragments(unittest.TestCase):
    def test_out_of_order_v4_v6(self):
        for ver in (4,6):
            b=body()
            items=[(1,packet(b[16:],16,False,ver)),(2,packet(b[:16],0,True,ver))]
            for extra in ((),('--l7-memory',)):
                with self.subTest(ver=ver,extra=extra):
                    v=run(items,extra=extra)['l7']['udp_fragment_reassembly']
                    self.assertEqual((v['structurally_complete'],v['declared_payload_bytes'],v['invalid_transport']),(1,16,0),v)
                    self.assertFalse(v['checksum_verified'])
    def test_wrong_length_and_ipv6_zero_checksum(self):
        for ver,b in ((4,body(23)),(6,body(24,0))):
            v=run([(1,packet(b[:16],0,True,ver)),(2,packet(b[16:],16,False,ver))])['l7']['udp_fragment_reassembly']
            self.assertEqual((v['structurally_complete'],v['invalid_transport']),(0,1),v)
    def test_conflicting_more_flag(self):
        b=body()
        # Same nonzero fragment range, conflicting final flag, before offset zero arrives.
        for first in (True,False):
            v=run([(1,packet(b[16:],16,first)),(2,packet(b[16:],16,not first)),(3,packet(b[:16],0,True))])['l7']
            self.assertEqual(v['fragment_reassembly']['conflicting_fragments'],1,v)
            self.assertEqual(v['udp_fragment_reassembly']['structurally_complete'],0,v)
    def test_exact_duplicate_before_completion(self):
        b=body();p=packet(b[:16],0,True)
        v=run([(1,p),(2,p),(3,packet(b[16:],16,False))],bin=BINU)['l7']
        self.assertEqual(v['udp_fragment_reassembly']['structurally_complete'],1,v)
        self.assertEqual(v['fragment_reassembly']['conflicting_fragments'],0,v)
    def test_gap_no_datagram(self):
        b=body()
        v=run([(1,packet(b[16:],16,False))])['l7']
        self.assertEqual(v['udp_fragment_reassembly']['structurally_complete'],0,v)
        self.assertEqual(v['fragment_reassembly']['incomplete_datagrams'],1,v)

if __name__=='__main__':unittest.main()
