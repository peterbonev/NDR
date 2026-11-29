import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
from pcap_facts import extract
from evaluate import evaluate

HOST='10.0.0.2'
DEST='198.51.100.9'

def tcp_packet(src='10.0.0.2',dst='198.51.100.9',sport=50000,dport=80,flags=2):
    ips=lambda s:bytes(map(int,s.split('.')))
    tcp=struct.pack('!HHIIHHHH',sport,dport,0,0,(5<<12)|flags,8192,0,0)
    ip=b'\x45\x00'+struct.pack('!H',20+len(tcp))+b'\x00'*4+b'\x40\x06'+b'\x00\x00'+ips(src)+ips(dst)
    return b'\x00'*12+b'\x08\x00'+ip+tcp

class TestRealInputPipelineOnSyntheticFixtures(unittest.TestCase):
    def test_classic_pcap_join_and_metrics(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t);pcap=p/'fixture.pcap';facts=p/'facts.jsonl';alerts=p/'alerts.jsonl';labels=p/'conn.log.labeled'
            packets=[(100,200000,tcp_packet()), (101,200000,tcp_packet(sport=50001)),
                     (102,200000,tcp_packet(sport=50002,dport=443))]
            with open(pcap,'wb') as f:
                f.write(b'\xd4\xc3\xb2\xa1'+struct.pack('<HHiIII',2,4,0,0,65535,1))
                for s,us,pkt in packets:
                    f.write(struct.pack('<IIII',s,us,len(pkt),len(pkt)));f.write(pkt)
            self.assertEqual(extract(pcap,facts)['packets_parsed'],3)
            header=['ts','uid','id.orig_h','id.orig_p','id.resp_h','id.resp_p','proto','duration','label','detailed-label']
            recs=[(100.2,'u1',HOST,50000,DEST,80,'tcp',0.1,'Benign','-'),
                  (101.2,'u2',HOST,50001,DEST,80,'tcp',0.1,'Malicious','C&C'),
                  (102.2,'u3',HOST,50002,DEST,443,'tcp',0.1,'Background','-')]
            labels.write_text('#separator \\x09\n#fields\t'+'\t'.join(header)+'\n'+''.join('\t'.join(map(str,r))+'\n' for r in recs))
            # Alert on benign service-bin 100: this creates an FP at 1 second.
            alerts.write_text(json.dumps({'ts':100.2,'host_ip':HOST,'proto':'tcp','service_port':80,'reason':'test'})+'\n')
            r=evaluate(facts,labels,alerts,HOST,'malware')
            self.assertEqual((r['metrics']['1']['FP'],r['metrics']['1']['FN']), (1,1))
            self.assertEqual(r['metrics']['1']['unknown_excluded_windows'],1)
            # At 5s and 60s alert at 100.2 precedes malicious packet at 101.2.
            # It must NOT count as detection of an attack that has not started.
            self.assertEqual(r['metrics']['5']['TP'],0)
            self.assertEqual(r['metrics']['5']['FN'],1)
            self.assertEqual(r['metrics']['60']['FN'],1)
            alerts.write_text(alerts.read_text()+json.dumps({'ts':101.25,'host_ip':HOST,'proto':'tcp','service_port':80,'reason':'test-after-attack'})+'\n')
            r2=evaluate(facts,labels,alerts,HOST,'malware')
            self.assertEqual(r2['metrics']['5']['TP'],1)
            self.assertEqual(r2['metrics']['60']['TP'],1)
            self.assertAlmostEqual(r2['metrics']['5']['median_same_window_alert_delay_seconds'],0.05,places=5)
            self.assertLess(r['label_match_rate'],1.0)
    def test_fail_closed_on_unknown_labels(self):
        from evaluate import classify
        self.assertIsNone(classify('Background'))
        self.assertIsNone(classify('PartOfAHorizontalPortScan'))
        self.assertEqual(classify('Malicious'),1)
    def test_pcapng_rejected(self):
        with tempfile.TemporaryDirectory() as t:
            src=Path(t)/'p.pcap';out=Path(t)/'out.jsonl'
            src.write_bytes(b'\x0a\x0d\x0d\x0a'+b'\x00'*32)
            with self.assertRaisesRegex(ValueError,'classic PCAP'):
                extract(src,out)

class AdditionalGuards(unittest.TestCase):
    def test_reverse_packet_tuple(self):
        from pcap_facts import packet_tuple
        forward=packet_tuple(tcp_packet(),1)
        backward=packet_tuple(tcp_packet(src=DEST,dst=HOST,sport=80,dport=50000,flags=0x12),1)
        self.assertEqual(forward['dst_port'],backward['src_port'])
        self.assertEqual(backward['tcp_flags'],0x12)

    def test_cross_port_host_alert_scope(self):
        from evaluate import read_alerts
        with tempfile.TemporaryDirectory() as t:
            path=Path(t)/'alerts.jsonl'
            path.write_text(json.dumps({'ts':102.0,'scope':'host','host_ip':HOST,'reason':'fanout'})+'\n')
            rows=read_alerts(path,HOST)
            self.assertEqual(rows[0][1],(HOST,))

    def test_host_mismatch_rejected(self):
        from evaluate import read_alerts
        with tempfile.TemporaryDirectory() as t:
            path=Path(t)/'alerts.jsonl'
            path.write_text(json.dumps({'ts':102.0,'scope':'host','host_ip':DEST})+'\n')
            with self.assertRaisesRegex(ValueError,'host mismatch'):
                read_alerts(path,HOST)

    def test_aggregate_requires_unique_scenarios(self):
        from aggregate import aggregate
        a={'capture_id':'same','scenario_type':'benign','device':'Philips Hue',
           'packet_capture_hours':1,'qualification':'ALIGNMENT_CANDIDATE_REVIEW_REQUIRED',
           'metrics':{},'host_metrics':{}}
        with self.assertRaisesRegex(ValueError,'Unique capture IDs'):
            aggregate([a,a])

    def test_orphan_alert_excluded_not_false_positive(self):
        from evaluate import stats_for_window
        view={1:{(99,(HOST,'tcp',80)):{'known':1,'positive':0,'unknown':0,'packets':1,
            'bytes':54,'details':set(),'first_mal_ts':float('inf')}}}
        alerts=[(100.1,(HOST,'tcp',80),'outside-known-evidence')]
        r=stats_for_window(view,alerts,1)
        self.assertEqual(r['FP'],0)
        self.assertEqual(r['orphan_alert_windows'],1)

if __name__=='__main__':unittest.main()
