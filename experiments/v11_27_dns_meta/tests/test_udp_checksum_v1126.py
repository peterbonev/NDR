"""Pending full-engine regression: checksum and fragment capture-section isolation."""
import struct, unittest
from test_udp_fragment_v1125 import packet, body
from test_session_l7_v1117 import run, CLIENT, SERVER
from test_pcapng_native_v1120 import native, shb, idb, epb

def checked_body(ver):
    b=bytearray(body(checksum=0))
    if ver==4:
        src,dst=CLIENT,SERVER
    else:
        src=b'\x20\x01'+b'\0'*13+b'\1';dst=b'\x20\x01'+b'\0'*13+b'\2'
    s=17+len(b)+sum(x*(1 if i%2 else 256) for i,x in enumerate(src+dst+b))
    c=65535-(s%65535)
    b[6:8]=struct.pack('!H',c)
    return bytes(b)

class UdpChecksum(unittest.TestCase):
    def test_valid_bad_absent(self):
        for ver in (4,6):
            b=checked_body(ver)
            for raw,field in ((b,'checksum_valid'),(b[:-1]+bytes([b[-1]^1]),'checksum_bad')):
                for extra in ((),('--l7-memory',)):
                    v=run([(1,packet(raw[16:],16,False,ver)),(2,packet(raw[:16],0,True,ver))],extra=extra)['l7']['udp_fragment_reassembly']
                    self.assertEqual(v[field],1,v)
                    self.assertEqual(v['structurally_complete'],1,v)
        b=body(checksum=0)
        v=run([(1,packet(b[:16],0,True)),(2,packet(b[16:],16,False))])['l7']['udp_fragment_reassembly']
        self.assertEqual(v['checksum_absent'],1,v)
    def test_section_isolation(self):
        b=checked_body(4)
        blob=shb()+idb()+epb(packet(b[:16],0,True),1000000)+shb()+idb()+epb(packet(b[16:],16,False),2000000)
        proc,v=native(blob)
        self.assertEqual(proc.returncode,0,proc.stderr)
        self.assertEqual(v['l7']['udp_fragment_reassembly']['structurally_complete'],0,v)
        self.assertEqual(v['l7']['fragment_reassembly']['incomplete_datagrams'],2,v)
        self.assertEqual([x['capture_section'] for x in v['id_samples'][:2]],[1,2])
if __name__=='__main__':unittest.main()
