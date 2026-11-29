import json
import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
from triage_unlabeled import analyze

HOST='10.0.0.1'

class UnlabeledTests(unittest.TestCase):
    def fixture(self, root, packets, alerts=None):
        p=Path(root)/'packets.jsonl'
        p.write_text(''.join(json.dumps(x)+'\n' for x in packets))
        if alerts is None: return str(p),None
        a=Path(root)/'alerts.jsonl'
        a.write_text(''.join(json.dumps(x)+'\n' for x in alerts))
        return str(p),str(a)

    def test_no_truth_means_no_confusion_matrix(self):
        with tempfile.TemporaryDirectory() as d:
            p,a=self.fixture(d,[
                {'ts':1.1,'src_ip':'10.0.0.2','dst_ip':HOST,'src_port':999,'dst_port':80,'proto':'tcp','tcp_flags':2,'wire_bytes':60},
                {'ts':1.2,'src_ip':'10.0.0.3','dst_ip':HOST,'src_port':999,'dst_port':81,'proto':'tcp','tcp_flags':2,'wire_bytes':60},
            ],[{'ts':1.25,'host_ip':HOST,'scope':'host','reason':'test'}])
            out=analyze(p,HOST,a)
            self.assertEqual(out['mode'],'UNLABELED_DESCRIPTIVE_ONLY')
            self.assertEqual(out['windows']['1']['max_distinct_destination_ports_at_least'],2)
            self.assertEqual(out['windows']['1']['top_by_packet_volume'][0]['alert_count'],1)
            for f in ('recall','precision','FPR','FP','TN','TP','FN'):
                self.assertNotIn(f, json.dumps(out))

    def test_window_aggregation(self):
        with tempfile.TemporaryDirectory() as d:
            p,a=self.fixture(d,[
                {'ts':1.1,'src_ip':HOST,'dst_ip':'10.0.0.3','src_port':555,'dst_port':443,'proto':'tcp','tcp_flags':0,'wire_bytes':100},
                {'ts':4.1,'src_ip':HOST,'dst_ip':'10.0.0.3','src_port':555,'dst_port':443,'proto':'tcp','tcp_flags':0,'wire_bytes':120},
            ])
            out=analyze(p,HOST)
            self.assertEqual(out['windows']['1']['active_windows'],2)
            self.assertEqual(out['windows']['5']['active_windows'],1)
            self.assertEqual(out['windows']['60']['active_windows'],1)
            self.assertEqual(out['windows']['5']['max_packets_in_active_window'],2)

    def test_wrong_alert_host_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p,a=self.fixture(d,[
                {'ts':1,'src_ip':HOST,'dst_ip':'10.0.0.3','src_port':555,'dst_port':443,'proto':'tcp','tcp_flags':0,'wire_bytes':100},
            ],[{'ts':1,'host_ip':'10.0.0.10'}])
            with self.assertRaisesRegex(ValueError,'host'):
                analyze(p,HOST,a)

if __name__=='__main__': unittest.main()
