import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from zipfile import ZipFile, ZIP_DEFLATED

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
from graph_evidence_v10_e3 import reconstruct
from acquire_verified_v10_e3 import extract_pcaps,verify_url
from evaluate import evaluate

HOST='10.8.0.1'; R1='203.0.113.30';R2='203.0.113.31'


def pkt(ts,src,dst,sp,dp,flags=0,bytes=60,proto='tcp'):
    return {'ts':ts,'src_ip':src,'dst_ip':dst,'src_port':sp,'dst_port':dp,
            'tcp_flags':flags,'wire_bytes':bytes,'proto':proto}


def write(path,items):
    path.write_text(''.join(json.dumps(i)+'\n' for i in items))


class GraphAttribution(unittest.TestCase):
    def test_bidirectional_inbound_uses_protected_port_not_ephemeral(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/'facts.jsonl'
            write(f,[pkt(101.2,R1,HOST,50000,8080,2),
                     pkt(101.3,HOST,R1,8080,50000,18),
                     pkt(102.3,R1,HOST,50000,8080,16)])
            r=reconstruct(f,HOST)
            w=r['windows']['5']
            self.assertEqual(w['active_service_windows'],1)
            item=w['top_services_by_packets'][0]
            self.assertEqual((item['service_role'],item['service_port'],item['evidence']['packets']),('local_service',8080,3))
            self.assertEqual(item['evidence']['incoming_packets'],2)
            self.assertEqual(item['evidence']['outgoing_packets'],1)
            self.assertNotIn(R1,json.dumps(r))

    def test_tcp_midstream_unresolved_not_assumed_service(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/'facts.jsonl'
            write(f,[pkt(1,R1,HOST,60000,8080,16)])
            r=reconstruct(f,HOST)
            self.assertEqual(r['windows']['1']['active_service_windows'],0)
            self.assertEqual(r['counts']['unresolved_tcp_packets'],1)

    def test_udp_role_explicit_first_observed_not_certain(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/'facts.jsonl'
            write(f,[pkt(1,R1,HOST,53000,53,0,80,'udp'),
                     pkt(1.1,HOST,R1,53,53000,0,120,'udp')])
            r=reconstruct(f,HOST)
            self.assertEqual(r['counts']['attribution_first_observed_udp'],2)
            self.assertEqual(r['windows']['1']['top_services_by_packets'][0]['service_port'],53)

    def test_host_port_fanout_candidate_not_relabelled_malicious(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/'facts.jsonl'
            write(f,[pkt(1.01+i*.01,R1,HOST,50000+i,2000+i,2) for i in range(18)])
            r=reconstruct(f,HOST)
            self.assertEqual(r['windows']['1']['active_service_windows'],18)
            cs=r['windows']['1']['candidates']
            self.assertEqual(cs[0]['candidate_types'],['CANDIDATE_PORT_FANOUT'])
            self.assertNotIn('precision',json.dumps(r).lower())

    def test_1_5_60_window_aggregation(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/'facts.jsonl'
            write(f,[pkt(1.1,R1,HOST,600,80,2),pkt(3.3,HOST,R1,80,600,18),pkt(8.3,R1,HOST,600,80,16)])
            r=reconstruct(f,HOST)
            self.assertEqual([r['windows'][str(w)]['active_host_windows'] for w in (1,5,60)],[3,2,1])

    def test_alerts_overlay_not_treated_ground_truth(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/'facts.jsonl';a=Path(d)/'alerts.jsonl'
            write(f,[pkt(1.1,R1,HOST,600,80,2)])
            write(a,[{'ts':1.2,'host_ip':HOST,'scope':'service','proto':'tcp','service_port':80}])
            r=reconstruct(f,HOST,a)
            self.assertEqual(r['windows']['1']['top_services_by_packets'][0]['same_window_service_alerts'],1)
            self.assertEqual(r['label_status'],'UNLABELED')
            self.assertTrue(r['not_detection_accuracy'])

class ScorerHardening(unittest.TestCase):
    def test_inbound_service_port_from_flow_label(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);facts=root/'facts.jsonl';labels=root/'labels.txt';alerts=root/'alerts.jsonl'
            write(facts,[pkt(100.1,R1,HOST,52000,8080,2),
                         pkt(100.2,HOST,R1,8080,52000,18)])
            labels.write_text('#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tduration\tlabel\tdetailed-label\n'
                              f'100.1\tu\t{R1}\t52000\t{HOST}\t8080\ttcp\t2\tMalicious\tScan\n')
            write(alerts,[{'ts':100.15,'scope':'service','host_ip':HOST,'proto':'tcp','service_port':8080}])
            res=evaluate(facts,labels,alerts,HOST,'malware')
            self.assertEqual((res['metrics']['1']['TP'],res['metrics']['1']['FN']),(1,0))
            self.assertEqual(res['metrics']['1']['scored_windows'],1)

    def test_unmatched_packet_quarantines_same_service_bin(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);facts=root/'facts.jsonl';labels=root/'labels.txt';alerts=root/'alerts.jsonl'
            write(facts,[pkt(100.1,R1,HOST,52000,8080,2),pkt(100.15,R2,HOST,52001,8080,2)])
            labels.write_text('#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tduration\tlabel\n'
                              f'100.1\tu\t{R1}\t52000\t{HOST}\t8080\ttcp\t2\tBenign\n')
            alerts.write_text('')
            res=evaluate(facts,labels,alerts,HOST,'benign')
            self.assertEqual(res['metrics']['1']['TN'],0)
            self.assertGreater(res['metrics']['1']['unknown_excluded_windows'],0)
            self.assertEqual(res['qualification'],'INSUFFICIENT_TRUTH_COVERAGE')

class AcquisitionHardening(unittest.TestCase):
    def test_allowlist(self):
        verify_url('https://www.malware-traffic-analysis.net/2026/02/28/example.pcap.zip')
        for v in ('http://www.malware-traffic-analysis.net/file.zip','https://evil.test/file.zip',
                  'https://www.malware-traffic-analysis.net.evil.test/file.zip'):
            with self.assertRaises(ValueError):verify_url(v)

    def test_safe_zip_extracts_only_pcap(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);z=root/'data.zip';p=root/'out'
            fakepcap=b'\xd4\xc3\xb2\xa1'+b'\x00'*24
            with ZipFile(z,'w',ZIP_DEFLATED) as archive:
                archive.writestr('samples/test.pcap',fakepcap)
                archive.writestr('samples/exe.exe',b'MZ'+b'\x00'*64)
            r=extract_pcaps(z,p)
            self.assertEqual(len(r),1)
            self.assertEqual([i.name for i in p.iterdir()],['test.pcap'])

if __name__=='__main__':unittest.main()
