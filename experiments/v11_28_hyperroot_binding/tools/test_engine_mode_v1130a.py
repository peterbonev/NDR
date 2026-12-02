#!/usr/bin/env python3
"""Pending synthetic integration gate for actual V11.30A engine binaries."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

def fixture():
    # Offline only: synthetic Ethernet/IPv4/UDP fixture; never transmitted.
    payload=bytes(range(128))
    eth=bytes(12)+b'\x08\x00'
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+8+len(payload),0,0,64,17,0,b'\x0a\x01\x01\x01',b'\x0a\x01\x01\x02')
    udp=struct.pack('!HHHH',50000,25565,8+len(payload),0)
    frame=eth+ip+udp+payload
    data=bytearray(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
    for i in range(64):
        data+=struct.pack('<IIII',1700000000,i,len(frame),len(frame))+frame
    return bytes(data)

def need(ok,msg):
    if not ok:raise AssertionError(msg)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    build=a.build.resolve()
    with tempfile.TemporaryDirectory(prefix='ndr-1130a-') as td:
        w=Path(td);cap=w/'source.pcap';data=fixture();cap.write_bytes(data)
        digest=hashlib.sha256(data).hexdigest()
        opts=['--pcap',str(cap),'--sort-clock','capture','--rate-clock','capture',
              '--history-clock','capture','--candidate-pps','10','--candidate-min-bytes','256',
              '--candidate-peer-bits','1','--slots','8192','--reorder-ms','0']
        def run(binary,extra):
            r=subprocess.run([str(binary),*opts,*extra],capture_output=True,text=True,timeout=45)
            need(hashlib.sha256(cap.read_bytes()).hexdigest()==digest,'source modified')
            return r
        for mode in ('native','ubsan','asan'):
            binary=build/('ndr_mode_'+mode);reports=[]
            for extra in ([],['--forensic-mode','off']):
                r=run(binary,extra);need(r.returncode==0,(mode,r.stdout,r.stderr))
                v=json.loads(r.stdout);o=v['operational_ndr'];m=v['attack_monitor']
                need(v['recorded']==64 and v['equal_track_count'] and not v['pool_drops'],v)
                need(o['forensic_mode']=='off' and o['detection_requires_signature'] is False
                     and o['forensic_capture_ready'] is False and o['candidate_is_confirmed_attack'] is False,o)
                need(o['operational_alarm_openings']==m['alarm_openings']>0,m)
                need(m['candidate_config']['enabled'] and m['header_only_packets']>0 and m['source_bytes_skipped']>0,m)
                need(v['proof_admission']['mode']=='OPTIONAL_FORENSIC_DISABLED',v['proof_admission'])
                reports.append((o['operational_alarm_openings'],m['header_only_packets'],m['source_bytes_skipped']))
            need(reports[0]==reports[1],reports)
            for extra in (['--forensic-mode','on'],['--forensic-mode','auto'],
                          ['--forensic-mode','off','--forensic-mode','off'],
                          ['--forensic-mode','off','--forensic-mode','on']):
                q=run(binary,extra);need(q.returncode==2 and not q.stdout,(extra,q.stdout,q.stderr))
            print('PASS',mode,'default OFF equals explicit OFF; operational alarm without permit; source unchanged; 4 config denials')
        binary=build/'ndr_mode_control_guard';sock=w/'ctl.sock'
        q=run(binary,['--control-socket',str(sock)])
        need(q.returncode==2 and 'legacy authority disabled' in q.stderr and not sock.exists(),(q.stdout,q.stderr))
        print('PASS control-linked OFF rejects historical authority before opening socket')
if __name__=='__main__':main()
