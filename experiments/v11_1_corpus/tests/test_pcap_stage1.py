import ipaddress, json, struct, tempfile, unittest, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
import pcap_facts_stage1 as p
import schema9_prepare as c

def ethernet_ipv4(proto,payload=b'ABCD',flags_offset=0):
 src=ipaddress.IPv4Address('203.0.113.1').packed
 dst=ipaddress.IPv4Address('198.51.100.10').packed
 hdr=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(payload),1,flags_offset,64,proto,0,src,dst)
 return b'\x00'*12+b'\x08\x00'+hdr+payload

class Stage1Pcap(unittest.TestCase):
 def test_icmp(self):
  f=p.packet_tuple(ethernet_ipv4(1),1)
  self.assertEqual(f['proto'],'icmp');self.assertFalse(f['l4_ports_observed'])
 def test_gre(self):
  f=p.packet_tuple(ethernet_ipv4(47),1)
  self.assertEqual(f['proto'],'gre')
 def test_esp(self):
  f=p.packet_tuple(ethernet_ipv4(50),1)
  self.assertEqual(f['proto'],'esp')
 def test_nonfirst_fragment_not_discarded(self):
  f=p.packet_tuple(ethernet_ipv4(17,b'FRAG',1),1)
  self.assertEqual(f['proto'],'ipfrag');self.assertTrue(f['fragment_nonfirst'])
 def test_snaplen_truncation_retains_packet_metadata(self):
  tcp=struct.pack('!HHIIBBHHH',49321,443,111,0,5<<4,2,65535,0,0)
  pkt=ethernet_ipv4(6,tcp+b'A'*100)
  f=p.packet_tuple(pkt[:14+20+20],1)
  self.assertEqual(f['tcp_flags'],2)
  self.assertTrue(f['ip_payload_truncated'])
 def test_tcp_syn_preserved(self):
  tcp=struct.pack('!HHIIBBHHH',49321,443,111,0,5<<4,2,65535,0,0)
  f=p.packet_tuple(ethernet_ipv4(6,tcp),1)
  self.assertEqual(f['proto'],'tcp');self.assertEqual(f['tcp_flags'],2)
 def test_pcap_decode_and_corpus_without_training(self):
  raws=[ethernet_ipv4(1),ethernet_ipv4(47),ethernet_ipv4(50),ethernet_ipv4(17,b'F',1)]
  with tempfile.TemporaryDirectory() as d:
   b=Path(d)/'offline.pcap';j=Path(d)/'facts.jsonl';o=Path(d)/'out';meta=Path(d)/'episode.json'
   with b.open('wb') as f:
    f.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
    for i,rec in enumerate(raws):
     f.write(struct.pack('<IIII',100+i,100000,len(rec),len(rec)));f.write(rec)
   res=p.extract(b,j)
   self.assertEqual(res['packets_parsed'],4)
   facts=list(map(json.loads,j.read_text().splitlines()))
   self.assertEqual({q['proto'] for q in facts},{'icmp','gre','esp','ipfrag'})
   m={'episode_id':'unit-only','capture_group_id':'test-protocols','split':'train',
      'pcap_sha256':c.digest_file(b),'protected_ips':['198.51.100.10'],
      'sensor_vantage':'synthetic unit test only','license':'fixture','label_source':'no real labels',
      'label_method':'unverified_scenario','intervals':[{'start':100,'end':105,'label':'unknown'}]}
   meta.write_text(json.dumps(m));report=c.build(j,meta,o,b)
   self.assertFalse(report['train_eligible'])
   lines=(o/'features_event_time_only.jsonl').read_text().splitlines()
   self.assertTrue(any('"gre_packets":1' in x for x in lines))
   self.assertTrue(any('"icmp_packets":1' in x for x in lines))

if __name__=='__main__':unittest.main()
