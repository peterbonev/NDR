"""Pending engine gate: DNS over UDP, fragment references and checksum policy."""
import struct, unittest
from test_session_l7_v1117 import run, CLIENT, SERVER
from test_udp_fragment_v1125 import packet

def msg(response=False):
    flags=0x8180 if response else 0x0100
    return struct.pack('!HHHHHH',0x1234,flags,1,int(response),0,0)+b'\3www\4test\0\0\1\0\1'+(b'\xc0\x0c\0\1\0\1\0\0\0\1\0\4\xc0\0\2\1' if response else b'')

def udp(response=False):
    src,dst=(SERVER,CLIENT) if response else (CLIENT,SERVER)
    payload=msg(response)
    b=bytearray(struct.pack('!HHHH',53 if response else 53000,53000 if response else 53,8+len(payload),0)+payload)
    raw=src+dst+b
    total=17+len(b)+sum(x*(1 if i%2 else 256) for i,x in enumerate(raw))
    b[6:8]=struct.pack('!H',65535-total%65535)
    return bytes(b)

def frame_udp(b,response=False):
    src,dst=(SERVER,CLIENT) if response else (CLIENT,SERVER)
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(b),17,0,64,17,0,src,dst)
    return b'\x11'*6+b'\x22'*6+b'\x08\x00'+ip+b

class Dns(unittest.TestCase):
    def test_direct_and_fragmented(self):
        q,r=udp(),udp(True)
        for items in ([(1,frame_udp(q)),(2,frame_udp(r,True))],
                      [(1,packet(q[16:],16,False)),(2,packet(q[:16],0,True)),(3,frame_udp(r,True))]):
            for extra in ((),('--l7-memory',)):
                v=run(items,extra=extra)['l7']['dns']
                self.assertEqual((v['queries'],v['responses'],v['matched']),(1,1,1),v)
    def test_checksum_gate(self):
        q=bytearray(udp());q[-1]^=1
        v=run([(1,frame_udp(q)),(2,frame_udp(udp(True),True))])['l7']['dns']
        self.assertEqual((v['checksum_hold'],v['unmatched_responses'],v['matched']),(1,1,0),v)
if __name__=='__main__':unittest.main()
