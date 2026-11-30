"""Byte-precise offline header-only acquisition; incident gate is test-only."""
import json,struct,tempfile,unittest
from pathlib import Path
from test_live_pools import run
from test_attack_monitor import pcap_timed, udp_frame
ROOT=Path(__file__).resolve().parents[1]
BIN=ROOT/'build/ndr_live_pools'
BIN_UB=ROOT/'build/ndr_live_pools_ubsan'


def vlan_tcp():
    p=b'P'*900
    tcp=struct.pack('!HHIIHHHH',41000,8443,0,0,0x6002,4096,0,0)+b'\x01'*4+p
    ip=struct.pack('!BBHHHBBH4s4s',0x46,0,len(tcp)+24,1,0,64,6,0,b'\x0a\x00\x00\x01',b'\x0a\x00\x00\x02')+b'\x01'*4
    eth=b'\x11'*6+b'\x22'*6+b'\x81\x00'+struct.pack('!HH',1,0x0800)
    return eth+ip+tcp,18+24+24

def ipv6_udp():
    payload=b'P'*800
    udp=struct.pack('!HHHH',41000,8443,len(payload)+8,0)+payload
    ext=bytes([17,0])+b'\x00'*6
    ip=struct.pack('!IHBB16s16s',0x60000000,len(udp)+len(ext),0,64,
        b'\x20\x01'+b'\x00'*14,b'\x20\x02'+b'\x00'*14)
    return b'\x11'*6+b'\x22'*6+b'\x86\xdd'+ip+ext+udp,14+40+8+8

class HeaderExact(unittest.TestCase):
    def run_trace(self,frame,header_len,binary=BIN):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'f.pcap';path.write_bytes(pcap_timed([(100,frame)]*9))
            p=run(binary,[path],['--slots','4096','--reorder-ms','0','--rate-clock','capture','--test-alarm-pps','3'])
            self.assertEqual(p.returncode,0,p.stderr)
            x=json.loads(p.stdout)
            self.assertEqual(x['recorded'],9)
            self.assertEqual(x['attack_monitor']['header_only_packets'],6)
            self.assertEqual(x['attack_monitor']['source_bytes_skipped'],6*(len(frame)-header_len))
            self.assertEqual(x['attack_monitor']['source_bytes_fetched'],3*len(frame)+6*header_len)
            self.assertEqual([t['packets'] for t in x['tracks']],[9,9])
    def test_ipv4_udp(self):
        self.run_trace(udp_frame(payload_len=800),42)
    def test_vlan_ipv4_tcp_options(self):
        self.run_trace(*vlan_tcp())
    def test_ipv6_extension_udp(self):
        self.run_trace(*ipv6_udp())
    def test_ubsan_ipv6(self):
        self.run_trace(*ipv6_udp(),binary=BIN_UB)

if __name__=='__main__':unittest.main()
