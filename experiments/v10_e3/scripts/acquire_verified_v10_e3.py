#!/usr/bin/env python3
"""Opt-in corpus acquisition. Strict HTTPS and archive verification, PCAP-only extract.

Acquiring captures is network I/O on the research workstation ONLY. Analyzed
packet bytes are never replayed through the kernel network stack or executed.
Never run this script on untrusted source URLs.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import stat
import tempfile
from urllib.parse import urlparse
from urllib.request import Request, build_opener, HTTPRedirectHandler
import zipfile

ALLOWED={'www.malware-traffic-analysis.net','malware-traffic-analysis.net',
         'github.com','objects.githubusercontent.com','raw.githubusercontent.com',
         'media.defcon.org','mcfp.felk.cvut.cz'}
PCAP_MAGIC={bytes.fromhex(x) for x in ('d4c3b2a1','a1b2c3d4','4d3cb2a1','a1b23c4d','0a0d0d0a')}


def verify_url(url):
    x=urlparse(url)
    if x.scheme!='https' or x.hostname not in ALLOWED or x.username or x.password or x.port not in (None,443):
        raise ValueError('Source URL is not a trusted HTTPS corpus endpoint')

class StrictRedirects(HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        verify_url(newurl)
        return super().redirect_request(req,fp,code,msg,headers,newurl)


def sha256(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for b in iter(lambda:f.read(1<<20),b''):h.update(b)
    return h.hexdigest()


def fetch(url,destination,max_download=100<<20,expected_sha256=None):
    verify_url(url)
    destination=Path(destination)
    if destination.exists():raise FileExistsError('Refusing to overwrite immutable evidence')
    destination.parent.mkdir(parents=True,exist_ok=True)
    req=Request(url,headers={'User-Agent':'HF-X-NDR-research-corpus-downloader/1.0'})
    opener=build_opener(StrictRedirects)
    with tempfile.NamedTemporaryFile(dir=destination.parent,prefix='.download_',delete=False) as out:
        tmp=Path(out.name)
    try:
        written=0
        with opener.open(req,timeout=35) as response, open(tmp,'wb') as out:
            for chunk in iter(lambda:response.read(1<<20),b''):
                written+=len(chunk)
                if written>max_download:raise ValueError('Download limit exceeded')
                out.write(chunk)
        if written<24:raise ValueError('Capture/archive too small')
        digest=sha256(tmp)
        if expected_sha256 and digest.lower()!=expected_sha256.lower():
            raise ValueError('SHA256 mismatch')
        magic=tmp.open('rb').read(4)
        if magic not in PCAP_MAGIC and not (magic[:2]==b'PK' and zipfile.is_zipfile(tmp)):
            raise ValueError('Downloaded file is neither PCAP nor valid ZIP')
        tmp.rename(destination)
        return {'path':str(destination),'source_url':url,'bytes':written,
                'sha256':digest,'format':'pcap' if magic in PCAP_MAGIC else 'zip'}
    finally:
        if tmp.exists():tmp.unlink()


def extract_pcaps(archive,directory,password=None,max_total=500<<20,max_member=250<<20,max_members=20):
    archive=Path(archive);directory=Path(directory)
    if directory.exists() and list(directory.iterdir()):
        raise FileExistsError('Extraction destination must be empty')
    results=[]
    with zipfile.ZipFile(archive) as z:
        eligible=[];total=0
        for info in z.infolist():
            if info.is_dir():continue
            if stat.S_IFMT(info.external_attr>>16)==stat.S_IFLNK:
                raise ValueError('Symlink in ZIP forbidden')
            name=Path(info.filename).name
            if not name.lower().endswith(('.pcap','.pcapng')):continue
            if name!=info.filename.strip('/').split('/')[-1]:raise ValueError('Bad archive name')
            if info.file_size>max_member or info.file_size<24:
                raise ValueError('Invalid PCAP member size')
            if info.compress_size==0 or info.file_size/max(1,info.compress_size)>250:
                raise ValueError('Suspicious compression ratio')
            total+=info.file_size
            if total>max_total or len(eligible)>=max_members:
                raise ValueError('Archive extraction bounds exceeded')
            if any(n==name for n,_ in eligible):raise ValueError('Basename collision')
            eligible.append((name,info))
        if not eligible:raise ValueError('No PCAP or PCAPNG entries')
        directory.mkdir(parents=True,exist_ok=True)
        for name,info in eligible:
            target=directory/name
            if target.exists():raise FileExistsError('Refusing overwrite')
            with z.open(info,pwd=password.encode() if password else None) as source:
                with open(target,'xb') as dest:
                    shutil.copyfileobj(source,dest,1<<20)
            with open(target,'rb') as fp: magic=fp.read(4)
            if target.stat().st_size!=info.file_size or magic not in PCAP_MAGIC:
                target.unlink(missing_ok=True)
                raise ValueError('Invalid capture magic or extracted size')
            results.append({'filename':name,'size':info.file_size,'sha256':sha256(target),
                            'classic_pcap':magic!=bytes.fromhex('0a0d0d0a')})
    return results


def main():
    p=argparse.ArgumentParser(description=__doc__)
    sp=p.add_subparsers(dest='command',required=True)
    f=sp.add_parser('fetch');f.add_argument('--url',required=True);f.add_argument('--output',required=True)
    f.add_argument('--max-download',type=int,default=100<<20)
    f.add_argument('--sha256')
    x=sp.add_parser('extract');x.add_argument('--zip',required=True);x.add_argument('--out',required=True)
    x.add_argument('--password-env');x.add_argument('--max-total',type=int,default=500<<20)
    a=p.parse_args()
    if a.command=='fetch':out=fetch(a.url,a.output,a.max_download,a.sha256)
    else:
        import os
        password=os.environ.get(a.password_env) if a.password_env else None
        if a.password_env and password is None:raise ValueError('Missing password environment variable')
        out={'source_sha256':sha256(a.zip),'pcaps':extract_pcaps(a.zip,a.out,password,a.max_total)}
    print(json.dumps(out,indent=2))

if __name__=='__main__':main()
