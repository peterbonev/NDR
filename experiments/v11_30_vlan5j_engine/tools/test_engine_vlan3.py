#!/usr/bin/env python3
"""VLAN.3 additional full-engine offline regression (not yet executed)."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile
from test_engine_vlan import pcap, pcapng, udp, need

def malformed_ipv6():
    # Complete IPv6 base header, but truncated extension header.
    eth=bytes(12)+struct.pack('!HHH',0x8100,100,0x86dd)
    ip=struct.pack('!IHBB16s16s',0x60000000,8,0,64,bytes([0x20])+bytes(15),bytes([0x30])+bytes(15))
    return eth+ip+b'\x11'

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--build',type=Path,required=True);a=ap.parse_args()
    with tempfile.TemporaryDirectory(prefix='ndr-vlan3-') as td:
        w=Path(td)
        for fmt,write in (('pcap',pcap),('pcapng',pcapng)):
            for mixed in (False,True):
                path=w/(('mixed.' if mixed else 'bad.')+fmt)
                write(path,[malformed_ipv6()]+([udp([(0x8100,100)])] if mixed else []))
                before=hashlib.sha256(path.read_bytes()).digest()
                for mode in ('native','ubsan','asan'):
                    for l7 in ('--l7','--l7-memory'):
                        exe=a.build.resolve()/('ndr_vlan_'+mode)
                        r=subprocess.run([str(exe),'--mode','fast','--pcap',str(path),'--sort-clock','capture','--rate-clock','capture','--history-clock','capture','--slots','1024','--shards','1','--reorder-ms','0','--test-alarm-pps','3',l7],capture_output=True,text=True,timeout=60)
                        need(r.returncode==1,(r.returncode,r.stdout,r.stderr))
                        need(hashlib.sha256(path.read_bytes()).digest()==before,'source modified')
                        q=json.loads(r.stdout);n=int(mixed)
                        need(q['status']=='INCOMPLETE' and q['recorded']==1+n and q['equal_track_count'],q)
                        need(q['vlan']['rejected_ip']==1 and q['vlan']['rejected_l2']==0,q)
                        need(q['l7']['flows']==n and q['l7']['udp_flows']==n,q)
                        need(q['service_history']['host_packets']==n and q['service_history']['service_packets']==n,q)
                        need(q['attack_monitor']['allocated_scopes']==n,q)
                        print('PASS',fmt,mode,l7,'mixed' if mixed else 'malformed-only','partial IP quarantine')
if __name__=='__main__':main()
