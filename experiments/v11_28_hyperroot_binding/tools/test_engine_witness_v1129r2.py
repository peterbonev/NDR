#!/usr/bin/env python3
"""Synthetic offline integration gate. Requires actual R.2 engine binaries."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

# Isolated test-fixture addresses; no packets are transmitted.
def frame(port):
    eth=bytes(12)+b'\x08\x00'
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,40,0,0,64,6,0,b'\x0a\x01\x01\x01',b'\x0a\x01\x01\x02')
    tcp=struct.pack('!HHIIHHHH',50000,port,0,0,0x5002,1024,0,0)
    return eth+ip+tcp

def pcap(records):
    data=bytearray(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
    for sec,usec,port in records:
        f=frame(port);data+=struct.pack('<IIII',sec,usec,len(f),len(f))+f
    return bytes(data)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    with tempfile.TemporaryDirectory(prefix='ndr-r2-') as td:
        w=Path(td);cap=w/'source.pcap';base=1700000000
        records=[(base,i,25565) for i in range(64)]+[(base+10,i,25565) for i in range(64)]+[(base+10,100+i,25566) for i in range(64)]
        data=pcap(records);cap.write_bytes(data)
        opts=['--incident-witness','--sort-clock','capture','--rate-clock','capture','--history-clock','capture','--candidate-gates','--candidate-pps','10','--candidate-min-bytes','256','--candidate-peer-bits','1','--recover-s','5','--slots','8192','--reorder-ms','0','--l7-memory']
        def run(binary,path,options=opts):
            return subprocess.run([str(binary),'--pcap',str(path),*options],capture_output=True,text=True,timeout=45)
        for mode in ('native','ubsan','asan'):
            binary=a.build/('ndr_witness_'+mode)
            r=run(binary,cap);assert r.returncode==0,(mode,r.stdout,r.stderr)
            v=json.loads(r.stdout);assert v['recorded']==192 and v['equal_track_count'] and not v['pool_drops'],v
            z=v['incident_witness'];assert z['status']=='COMPLETE_UNSIGNED' and z['signed'] is False and z['capture_sha256']==hashlib.sha256(data).hexdigest(),z
            rs=z['records'];assert len(rs)==3 and len({x['witness_id'] for x in rs})==3,rs
            same=[x for x in rs if x['target']['port']==25565];assert len(same)==2,same
            assert same[0]['target_slot']==same[1]['target_slot'] and same[0]['generation']==same[1]['generation'] and [x['epoch'] for x in same]==[1,2],same
            assert [x['close_reason'] for x in same]==['QUIET','EOF'],same
            assert same[0]['first_ns']==base*10**9+9000 and same[0]['last_ns']==base*10**9+63000,same
            assert same[1]['first_ns']==(base+10)*10**9+9000 and same[1]['last_ns']==(base+10)*10**9+63000,same
            other=[x for x in rs if x['target']['port']==25566][0];assert other['target_slot']!=same[0]['target_slot'] and other['epoch']==1 and other['close_reason']=='EOF',other
            assert other['first_ns']==(base+10)*10**9+109000 and other['last_ns']==(base+10)*10**9+163000,other
            assert all(x['vector']==2 and x['target']['ip_hex']=='0a010102'+'00'*12 for x in rs),rs
            for name,bad in [('reverse',pcap([records[1],records[0]])),('torn',data[:-1]),('empty',data[:24]),('pcapng',bytes([10,13,13,10])+bytes(24)),('truncated',data[:24]+struct.pack('<IIII',base,0,54,60)+frame(25565))]:
                f=w/name;f.write_bytes(bad);q=run(binary,f);assert q.returncode!=0,(name,q.stdout,q.stderr)
                if q.stdout:
                    obj=json.loads(q.stdout);assert obj['incident_witness']['status']=='HOLD',obj
            link=w/'link';link.unlink(missing_ok=True);link.symlink_to(cap);assert run(binary,link).returncode!=0
            assert run(binary,cap,opts+['--pcap',str(cap)]).returncode!=0
            assert run(binary,cap,opts+['--rate-clock','receive']).returncode!=0
            print('PASS',mode,'3 exact unsigned witnesses; two epochs, distinct target, quiet/EOF, 8 negative input/configuration gates')
if __name__=='__main__':main()
