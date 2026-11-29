#!/usr/bin/env python3
"""Fetch 4 independently captured IoT-23v2 scenarios, with SHA-256 provenance.
Run ONLY on local machine with network connectivity. No malware binaries executed.
"""
import argparse
import hashlib
import html.parser
import json
from pathlib import Path
from urllib.parse import urljoin, urlparse
from urllib.request import urlopen

BASE='https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2/'
SCENARIOS={
    'CTU-Honeypot-Capture-4-1':('benign','Philips Hue','192.168.1.132'),
    'CTU-Honeypot-Capture-7-5':('benign','Somfy Door Lock','192.168.100.108'),
    'CTU-IoT-Malware-Capture-8-1':('malware','Hakai','192.168.100.113'),
    'CTU-IoT-Malware-Capture-3-1':('malware','Muhstik','192.168.2.5'),
}
class Links(html.parser.HTMLParser):
    def __init__(self):super().__init__();self.links=[]
    def handle_starttag(self,tag,attrs):
        if tag=='a':
            d=dict(attrs)
            if d.get('href'):self.links.append(d['href'])

def links(page):
    with urlopen(page,timeout=50) as r: data=r.read(2_000_000)
    parser=Links();parser.feed(data.decode('utf8','replace'))
    return [urljoin(page,x) for x in parser.links if not x.startswith('?')]

def select_file(urls, suffix):
    matches=[x for x in urls if urlparse(x).path.lower().endswith(suffix)]
    if len(matches)!=1:raise RuntimeError(f'Expected 1 {suffix}, got {len(matches)}: {matches[:5]}')
    return matches[0]

def download(url,target,max_bytes):
    target.parent.mkdir(parents=True,exist_ok=True)
    h=hashlib.sha256();total=0;tmp=target.with_suffix(target.suffix+'.partial')
    try:
        with urlopen(url,timeout=120) as r, open(tmp,'wb') as w:
            while True:
                b=r.read(1024*1024)
                if not b:break
                total+=len(b)
                if total>max_bytes:raise ValueError('Download exceeds declared max-size')
                h.update(b);w.write(b)
        tmp.replace(target)
    finally:
        tmp.unlink(missing_ok=True)
    return {'path':str(target),'source':url,'bytes':total,'sha256':h.hexdigest()}

def fetch(out,limit_mb=150):
    report={}
    for name,(kind,device,host) in SCENARIOS.items():
        root=urljoin(BASE,name+'/');root_links=links(root)
        pcap_dir=[x for x in root_links if urlparse(x).path.rstrip('/').endswith('/pcap')]
        if len(pcap_dir)!=1: raise ValueError(f'Missing pcap dir: {name}')
        pcap=select_file(links(pcap_dir[0]),'.pcap')
        labeled=[x for x in root_links if x.endswith('.labeled')]
        if len(labeled)!=1: raise ValueError(f'Expected one labeled log, got {labeled}')
        labels=select_file(root_links,'-labels.config')
        entry={'capture_type':kind,'device':device,'host_ip':host,'files':{}}
        for key,url in [('pcap',pcap),('labeled_flows',labeled[0]),('label_rules',labels)]:
            target=out/name/key/Path(urlparse(url).path).name
            entry['files'][key]=download(url,target,int(limit_mb*1024*1024))
        report[name]=entry
        (out/'download_manifest.json').write_text(json.dumps(report,indent=2))
    return report

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out',type=Path,default=Path('data/iot23v2'))
    p.add_argument('--max-file-mb',type=int,default=150)
    a=p.parse_args();r=fetch(a.out,a.max_file_mb)
    print('Verified and recorded',len(r),'scenarios into',a.out/'download_manifest.json')

if __name__=='__main__':main()
