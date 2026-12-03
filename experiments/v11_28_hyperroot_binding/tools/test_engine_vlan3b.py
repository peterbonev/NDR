#!/usr/bin/env python3
"""Offline full-engine completion-mask assertions; requires local compiled binaries."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
from test_engine_vlan import pcap, udp, need
from test_engine_vlan3 import malformed_ipv6

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    good=udp([(0x8100,100)])
    bad_l2=udp([(0x8100,4095)])
    bad_ip=malformed_ipv6()
    with tempfile.TemporaryDirectory(prefix='ndr-vlan3b-') as td:
        w=Path(td)
        for mask,frames in ((0,[good]),(32,[bad_l2]),(64,[bad_ip]),(96,[good,bad_l2,bad_ip])):
            path=w/f'{mask}.pcap';pcap(path,frames);before=hashlib.sha256(path.read_bytes()).digest()
            for mode in ('native','ubsan','asan'):
                for l7 in ('--l7','--l7-memory'):
                    exe=a.build.resolve()/('ndr_vlan_'+mode)
                    r=subprocess.run([str(exe),'--mode','fast','--pcap',str(path),'--sort-clock','capture','--rate-clock','capture','--history-clock','capture','--slots','1024','--shards','1','--reorder-ms','0',l7],capture_output=True,text=True,timeout=60)
                    q=json.loads(r.stdout)
                    need(r.returncode==int(bool(mask)),(r.returncode,r.stdout,r.stderr))
                    need(q['completion_failures']==mask and q['status']==('INCOMPLETE' if mask else 'COMPLETE'),q)
                    need(q['recorded']==len(frames) and q['equal_track_count'],q)
                    need(hashlib.sha256(path.read_bytes()).digest()==before,'source modified')
                    print('PASS',mode,l7,mask)
if __name__=='__main__':main()
