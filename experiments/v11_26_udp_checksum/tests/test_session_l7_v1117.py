"""V11.17: read-only sorted session split and HTTP1 stream reassembly fixtures."""
import json,struct,subprocess,tempfile,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
BIN=ROOT/'build/ndr_live_pools'
BINU=ROOT/'build/ndr_live_pools_ubsan'
CLIENT=b'\x0a\x01\x00\x01';SERVER=b'\x0a\x01\x00\x02'

def frame(seq,payload=b'',flags=0x18,src=CLIENT,dst=SERVER,sport=42000,dport=8080,ipflags=0):
    th=struct.pack('!HHIIHHHH',sport,dport,seq,0,0x5000|flags,2048,0,0)
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(th)+len(payload),0x1111,ipflags,64,6,0,src,dst)
    return b'\x11'*6+b'\x22'*6+b'\x08\x00'+ip+th+payload

def pcap(items):
    data=bytearray(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
    for i,(stamp,packet) in enumerate(items):
        data+=struct.pack('<IIII',stamp,i%1000000,len(packet),len(packet))+packet
    return bytes(data)

def run(items,extra=(),bin=BIN):
    with tempfile.TemporaryDirectory() as td:
        f=Path(td)/'http.pcap';f.write_bytes(pcap(items))
        p=subprocess.run([str(bin),'--pcap',str(f),'--l7','--sort-clock','capture','--slots','4096',*extra],text=True,capture_output=True,timeout=45)
        assert p.returncode==0,(p.returncode,p.stderr,p.stdout[-1000:])
        return json.loads(p.stdout)

class SessionL7(unittest.TestCase):
    def test_fragmented_header_request_and_reverse_response(self):
        req=b'GET /abc HTTP/1.1\r\nHost: example.test\r\n\r\n'
        resp=b'HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello'
        items=[(1,frame(100,flags=2)),(2,frame(400,flags=0x12,src=SERVER,dst=CLIENT,sport=8080,dport=42000)),
            (3,frame(101,req[:8])),(4,frame(109,req[8:])),
            (5,frame(401,resp[:9],src=SERVER,dst=CLIENT,sport=8080,dport=42000)),
            (6,frame(410,resp[9:],src=SERVER,dst=CLIENT,sport=8080,dport=42000))]
        v=run(items)['l7']
        self.assertEqual((v['sessions'],v['requests'],v['responses'],v['paired'],v['body_bytes']),(1,1,1,1,5),v)
        self.assertEqual(v['gaps'],0,v)
    def test_out_of_order_segments_retransmission_and_syn_reuse(self):
        request=b'POST /p HTTP/1.1\r\nContent-Length: 4\r\n\r\ntest'
        a=request[:19];b=request[19:]
        items=[(1,frame(100,flags=2)),(2,frame(101+len(a),b)),(3,frame(101,a)),
               (4,frame(101,a)),(5,frame(200,flags=4)),(6,frame(900,flags=2)),
               (7,frame(901,b'GET / HTTP/1.1\r\n\r\n'))]
        v=run(items)['l7']
        self.assertEqual(v['requests'],2,v)
        self.assertEqual(v['sessions'],2,v)
        self.assertGreaterEqual(v['gaps'],1,v)
        self.assertGreaterEqual(v['retrans'],1,v)
    def test_pipelining_chunked_interim_and_head(self):
        requests=b'HEAD / HTTP/1.1\r\nHost: x\r\n\r\nGET /b HTTP/1.1\r\nHost: x\r\n\r\n'
        responses=(b'HTTP/1.1 100 Continue\r\n\r\n'
                   b'HTTP/1.1 200 OK\r\nContent-Length: 1234\r\n\r\n'
                   b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n'
                   b'4\r\ntest\r\n0\r\nX-Trailer: yes\r\n\r\n')
        v=run([(1,frame(100,flags=2)),(2,frame(101,requests)),
              (3,frame(200,responses,src=SERVER,dst=CLIENT,sport=8080,dport=42000))])['l7']
        self.assertEqual((v['requests'],v['responses'],v['paired'],v['interim'],v['chunked'],v['body_bytes']),
                         (2,2,2,1,1,4),v)
    def test_ambiguous_te_cl_is_hold(self):
        req=b'POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n'
        v=run([(1,frame(100,flags=2)),(2,frame(101,req))])['l7']
        self.assertEqual(v['ambiguous'],1,v)
        self.assertGreater(v['malformed'],0,v)
    def test_ip_fragment_is_not_treated_as_tcp_stream(self):
        v=run([(1,frame(100,b'GET / HTTP/1.1\r\n\r\n',ipflags=0x2000))])['l7']
        self.assertEqual(v['fragments_hold'],1,v)
        self.assertEqual(v['sessions'],0,v)
    def test_opposite_directions_have_common_shard(self):
        items=[(1,frame(100,flags=2)),(2,frame(200,flags=0x12,src=SERVER,dst=CLIENT,sport=8080,dport=42000))]
        v=run(items)
        self.assertEqual(v['l7']['flows'],1)
        self.assertEqual(v['l7']['sessions'],0)  # SYN-only preflow, not an L7 stream
    def test_multiple_independent_clients(self):
        req=b'GET / HTTP/1.1\r\n\r\n'
        items=[(1,frame(101,req,src=CLIENT)),(2,frame(101,req,src=b'\x0a\x01\x00\x03'))]
        self.assertEqual(run(items)['l7']['sessions'],2)
    def test_tcp_new_syn_separates_incarnations_without_rst(self):
        get=b'GET /v HTTP/1.1\r\n\r\n'
        items=[(1,frame(100,flags=2)),(2,frame(101,get)),
               (3,frame(1000,flags=2)),(4,frame(1001,get))]
        v=run(items)['l7']
        self.assertEqual((v['sessions'],v['requests'],v['reused']),(2,2,1),v)
    def test_generic_udp_session_split_and_bidirectional(self):
        a=CLIENT;b=SERVER
        def udp(src,dst,sport,dport):
            body=struct.pack('!HHHH',sport,dport,8,0)
            ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(body),3,0,64,17,0,src,dst)
            return b'\x11'*6+b'\x22'*6+b'\x08\x00'+ip+body
        items=[(1,udp(a,b,50000,53)),(2,udp(b,a,53,50000)),(3,udp(a,b,50001,53))]
        v=run(items)['l7']
        self.assertEqual(v['udp_flows'],2,v)
        self.assertEqual(v['flows'],2,v)
    def test_differing_retransmission_quarantines_stream(self):
        req=b'GET / HTTP/1.1\r\n\r\n'
        forged=bytearray(req);forged[1]=ord('A')
        items=[(1,frame(100,flags=2)),(2,frame(101,req[:10])),
               (3,frame(101,bytes(forged[:10]))),(4,frame(111,req[10:]))]
        v=run(items)['l7']
        self.assertEqual(v['overlap_conflicts'],1,v)
        self.assertEqual(v['requests'],0,v)
    def test_extension_http_method(self):
        v=run([(1,frame(100,flags=2)),(2,frame(101,b'PROPFIND /x HTTP/1.1\r\nHost: x\r\n\r\n'))])['l7']
        self.assertEqual(v['requests'],1,v)

    def test_ipv4_tcp_ip_fragment_reassembly_to_http(self):
        message=b'GET /frag HTTP/1.1\r\nHost: local\r\n\r\n'
        tcp=struct.pack('!HHIIHHHH',42000,8080,501,0,0x5018,2048,0,0)
        ip_payload=tcp+message
        packets=[]
        for off,chunk in [(0,ip_payload[:24]),(24,ip_payload[24:])]:
            flags=(0x2000 if off==0 else 0)|(off//8)
            ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(chunk),0x8001,flags,64,6,0,CLIENT,SERVER)
            packets.append(b'\x11'*6+b'\x22'*6+b'\x08\x00'+ip+chunk)
        v=run([(1,packets[1]),(2,packets[0])])['l7']
        self.assertEqual((v['requests'],v['fragments_hold'],v['tcp_packets']), (1,2,1),v)
    def test_ipv6_tcp_ip_fragment_reassembly(self):
        src=b'\x20\x01'+b'\x00'*13+b'\x01';dst=b'\x20\x01'+b'\x00'*13+b'\x02'
        message=b'GET /6 HTTP/1.1\r\n\r\n'
        transport=struct.pack('!HHIIHHHH',42000,8080,900,0,0x5018,4096,0,0)+message
        packets=[]
        for off,part in [(0,transport[:24]),(24,transport[24:])]:
            ipv6=struct.pack('!IHBB16s16s',0x60000000,8+len(part),44,64,src,dst)
            frag=struct.pack('!BBHI',6,0,(off&0xfff8)|(1 if off==0 else 0),0x1234)
            packets.append(b'\x11'*6+b'\x22'*6+b'\x86\xdd'+ipv6+frag+part)
        v=run([(1,packets[1]),(2,packets[0])])['l7']
        self.assertEqual(v['requests'],1,v)
    def test_torn_ip_fragment_incomplete_hold(self):
        payload=struct.pack('!HHIIHHHH',42000,8080,500,0,0x5018,2048,0,0)+b'GET '
        ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(payload),0x8001,0x2000,64,6,0,CLIENT,SERVER)
        v=run([(1,b'\x11'*6+b'\x22'*6+b'\x08\x00'+ip+payload)])['l7']
        self.assertEqual(v['requests'],0,v)
        self.assertEqual(v['fragments_hold'],1,v)
    def test_overlapping_ip_fragments_do_not_inject_http(self):
        # Two different offset-zero pieces with the same datagram ID: HOLD.
        t=struct.pack('!HHIIHHHH',42000,8080,500,0,0x5018,2048,0,0)
        def frag(body):
            ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(body),0x8001,0x2000,64,6,0,CLIENT,SERVER)
            return b'\x11'*6+b'\x22'*6+b'\x08\x00'+ip+body
        a=t+b'GET ';b=t+b'BAD!'
        v=run([(1,frag(a)),(2,frag(b))])['l7']
        self.assertEqual(v['requests'],0,v)

    def test_fin_closes_both_directions_and_splits_reuse(self):
        request=b'GET /x HTTP/1.1\r\n\r\n'
        response=b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n'
        rsp=lambda seq,data=b'',fl=0x18:frame(seq,data,flags=fl,src=SERVER,dst=CLIENT,sport=8080,dport=42000)
        v=run([(1,frame(100,flags=2)),(2,rsp(500,fl=0x12)),
               (3,frame(101,request)),(4,rsp(501,response)),
               (5,frame(101+len(request),flags=0x11)),(6,rsp(501+len(response),fl=0x11)),
               (7,frame(900,flags=2)),(8,frame(901,request))])['l7']
        self.assertEqual(v['sessions'],2,v)
        self.assertEqual(v['requests'],2,v)
        self.assertGreaterEqual(v['closed'],1,v)
    def test_http_excessive_header_hold(self):
        req=b'GET / HTTP/1.1\r\nX-Large: '+b'X'*8500+b'\r\n\r\n'
        v=run([(1,frame(100,flags=2)),(2,frame(101,req))])['l7']
        self.assertGreaterEqual(v['malformed'],1,v)
        self.assertEqual(v['requests'],0,v)
    def test_tcp_sequence_wrap(self):
        data=b'GET / HTTP/1.1\r\n\r\n'
        seq=0xfffffff8
        items=[(1,frame(seq,flags=2)),(2,frame((seq+1)&0xffffffff,data[:8])),
               (3,frame((seq+9)&0xffffffff,data[8:]))]
        v=run(items)['l7'];self.assertEqual(v['requests'],1,v)
    def test_duplicate_future_segment_not_treated_as_attack(self):
        data=b'GET / HTTP/1.1\r\n\r\n';a=data[:7];b=data[7:]
        v=run([(1,frame(100,flags=2)),(2,frame(108,b)),(3,frame(108,b)),(4,frame(101,a))])['l7']
        self.assertEqual(v['requests'],1,v)
        self.assertEqual(v['overlap_conflicts'],0,v)
    def test_ip_fragment_conflict_counter(self):
        t=struct.pack('!HHIIHHHH',42000,8080,500,0,0x5018,2048,0,0)
        def piece(data):
            ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(data),0x8001,0x2000,64,6,0,CLIENT,SERVER)
            return b'\x11'*6+b'\x22'*6+b'\x08\x00'+ip+data
        a=t+b'GET ';b=t+b'POST'
        v=run([(1,piece(a)),(2,piece(b))])['l7']
        self.assertEqual(v['fragment_reassembly']['conflicting_fragments'],1,v)
    def test_http_structured_events_and_fragment_reassembly(self):
        req=b'GET /sample HTTP/1.1\r\nHost: local.example\r\n\r\n'
        v=run([(1,frame(100,flags=2)),(2,frame(101,req))])['l7']
        self.assertEqual(v['http_events'],1,v)
        evt=v['http_event_samples'][0]
        self.assertEqual(evt['kind'],1)
        self.assertEqual(evt['method'],1)
        self.assertEqual(evt['header_count'],1)

    def test_ubsan_e2e(self):
        req=b'GET / HTTP/1.1\r\n\r\n'
        self.assertEqual(run([(1,frame(100,flags=2)),(2,frame(101,req))],bin=BINU)['l7']['requests'],1)

if __name__=='__main__':unittest.main()
