import json, tempfile, unittest, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
import schema9_prepare as m

DEFAULT={
 'episode_id':'trial-1','capture_group_id':'network-day-001','split':'train',
 'pcap_sha256':'0'*64,'protected_ips':['198.51.100.10'],
 'sensor_vantage':'victim-side full duplex','license':'CC-BY 4.0','label_source':'analyst report #1',
 'label_method':'expert_packet_review',
 'intervals':[{'start':100.0,'end':107.0,'label':'attack','vectors':['G01','G02'],'scope_ports':[443]},
              {'start':107.0,'end':110.0,'label':'benign','vectors':[]}]}

def pkt(ts,arrival=None,src='203.0.113.1',dst='198.51.100.10',sp=49330,dp=443,proto='tcp',flags=2,size=60):
 return {'ts':ts, 'arrival_ts':arrival,'src_ip':src,'dst_ip':dst,
         'src_port':sp,'dst_port':dp,'proto':proto,'tcp_flags':flags,
         'wire_bytes':size,'cap_bytes':size}

class CorpusTests(unittest.TestCase):
 def test_valid(self):
  hosts,ranges=m.validate_episode(DEFAULT)
  self.assertEqual(len(hosts),1)
  self.assertEqual(m.label_tick(100,ranges,'host',None),('attack',['G01','G02']))
  self.assertEqual(m.label_tick(100,ranges,'service',22),('unknown',[]))
  self.assertEqual(m.label_tick(100,ranges,'service',443),('attack',['G01','G02']))
  self.assertEqual(m.label_tick(109,ranges,'host',None),('benign',[]))
  self.assertEqual(m.label_tick(110,ranges,'host',None),('unknown',[]))
 def test_scenario_rejected_as_ground_truth(self):
  d=dict(DEFAULT,label_method='unverified_scenario')
  with self.assertRaises(ValueError):m.validate_episode(d)
 def test_conflicting_intervals_rejected(self):
  d=dict(DEFAULT,intervals=DEFAULT['intervals']+[{'start':105,'end':106,'label':'benign'}])
  with self.assertRaises(ValueError):m.validate_episode(d)
 def test_partial_interval_unknown(self):
  d=dict(DEFAULT,intervals=[{'start':100.5,'end':103.5,'label':'attack','vectors':['G01']}])
  self.assertEqual(m.label_tick(100,m.validate_episode(d)[1],'host',None),('unknown',[]))
  self.assertEqual(m.label_tick(101,m.validate_episode(d)[1],'host',None),('attack',['G01']))
 def test_dual_watermark_on_identical_arrivals(self):
  # Packet is valid event time=100.1, but arrives at 112.9 (>10s, <15s).
  a=m.read_facts
  facts=[dict(m.read_facts if False else {},**{'ts':100.1,'arrival':112.9,'host':'198.51.100.10','direction':'in',
      'service_port':443,'proto':'tcp','peer':'203.0.113.1','remote_port':49330,'wire_bytes':60,'tcp_flags':2})]
  ranges=m.validate_episode(DEFAULT)[1]
  t10=[r for r in m.make_rows(facts,ranges,10,1024,True) if r['lookback_s']==1][0]
  t15=[r for r in m.make_rows(facts,ranges,15,1024,True) if r['lookback_s']==1][0]
  self.assertEqual(t10['features']['packets'],0)
  self.assertEqual(t15['features']['packets'],1)
  self.assertEqual(t10['label_at_tick'],'attack')
  self.assertEqual(t15['label_at_tick'],'attack')
 def test_future_packet_does_not_leak_into_previous_tick(self):
  f=[]
  for ts in (100.1,101.2):
   f.append({'ts':ts,'arrival':ts,'host':'198.51.100.10','direction':'in','service_port':443,
             'proto':'udp','peer':'203.0.113.1','remote_port':53,'wire_bytes':120,'tcp_flags':0})
  rows=m.make_rows(f,m.validate_episode(DEFAULT)[1],15,1024,True)
  t101=next(r for r in rows if r['tick_end']==101 and r['lookback_s']==1)
  t102=next(r for r in rows if r['tick_end']==102 and r['lookback_s']==1)
  self.assertEqual(t101['features']['packets'],1)
  self.assertEqual(t102['features']['packets'],1)
 def test_aggregate_features_and_source_port_hint(self):
  facts=[{'ts':100.1,'arrival':100.1,'host':'198.51.100.10','direction':'in','service_port':55555,
          'proto':'udp','peer':'203.0.113.2','remote_port':53,'wire_bytes':250,'tcp_flags':0},
         {'ts':100.2,'arrival':100.2,'host':'198.51.100.10','direction':'out','service_port':55555,
          'proto':'udp','peer':'203.0.113.2','remote_port':53,'wire_bytes':50,'tcp_flags':0}]
  row=m.make_rows(facts,m.validate_episode(DEFAULT)[1],10,1024,True)[0]
  self.assertEqual(row['features']['incoming_bytes'],250)
  self.assertEqual(row['features']['outgoing_bytes'],50)
  self.assertEqual(row['features']['udp_incoming_service_port_hints'],1)
  self.assertEqual(row['features']['unique_response_port_peers_at_least'],1)
 def test_no_ip_addresses_in_model_row(self):
  facts=[{'ts':100.1,'arrival':100.1,'host':'198.51.100.10','direction':'in','service_port':443,
          'proto':'tcp','peer':'203.0.113.2','remote_port':51800,'wire_bytes':60,'tcp_flags':2}]
  r=m.make_rows(facts,m.validate_episode(DEFAULT)[1],10,1024)[0]
  self.assertNotIn('198.51.100.10',json.dumps(r));self.assertNotIn('203.0.113.2',json.dumps(r))
 def test_missing_arrival_prohibits_watermark_results(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/'facts.jsonl'; manifest=Path(d)/'manifest.json'; out=Path(d)/'out'
   x=pkt(100.1,arrival=None);x.pop('arrival_ts');p.write_text(json.dumps(x)+'\n')
   manifest.write_text(json.dumps(DEFAULT))
   result=m.build(p,manifest,out)
   self.assertEqual(result['arrival_mode'],'event_time_only')
   self.assertEqual(result['train_eligible'],False)
   self.assertEqual(list(result['rows_by_output']),['features_event_time_only.jsonl','targets_event_time_only.jsonl'])
   rows=(out/'features_event_time_only.jsonl').read_text()
   self.assertNotIn('label_at_tick',rows);self.assertNotIn('vectors_at_tick',rows)
   self.assertNotIn('capture_group_id',rows);self.assertNotIn('episode_id',rows)
   self.assertNotIn('198.51.100.10',rows)
 def test_mixed_arrivals_fails_closed(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/'facts.jsonl'; manifest=Path(d)/'manifest.json';out=Path(d)/'out'
   x=pkt(100.1,arrival=100.1);y=pkt(100.2,arrival=None);y.pop('arrival_ts')
   p.write_text(json.dumps(x)+'\n'+json.dumps(y)+'\n');manifest.write_text(json.dumps(DEFAULT))
   with self.assertRaisesRegex(ValueError,'Mixed'):m.build(p,manifest,out)
 def test_duplicate_capture_across_splits(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/'one.json';q=Path(d)/'two.json'
   p.write_text(json.dumps(DEFAULT));q.write_text(json.dumps(dict(DEFAULT,split='test',capture_group_id='another-day')))
   with self.assertRaisesRegex(ValueError,'duplicate'):m.validate_split_registry([p,q])
 def test_same_group_across_splits(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/'one.json';q=Path(d)/'two.json'
   p.write_text(json.dumps(DEFAULT));q.write_text(json.dumps(dict(DEFAULT,split='test',pcap_sha256='1'*64)))
   with self.assertRaisesRegex(ValueError,'Split leakage'):m.validate_split_registry([p,q])
 def test_bound(self):
  f=[{'ts':100.,'arrival':100.,'host':'198.51.100.10','direction':'in','service_port':443,
      'proto':'tcp','peer':str('203.0.113.'+str(i)),'remote_port':123,'wire_bytes':60,'tcp_flags':2} for i in [1,2,3]]
  r=m.make_rows(f,m.validate_episode(DEFAULT)[1],10,2,True)[0]
  self.assertTrue(r['features']['unique_peers_capped'])
  self.assertEqual(r['features']['unique_peers_at_least'],2)

if __name__=='__main__':unittest.main()
