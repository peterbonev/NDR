#!/usr/bin/env python3
"""Offline staging only. No networking, sample execution, or HyperROOT writes."""
import argparse, datetime as dt, hashlib, ipaddress, json, pathlib, re, struct
UTC=dt.timezone.utc
MAX_INPUT=64*1024*1024
MAX_KEY=512
KEY_SIZE=515
ROW_SIZE=563
TYPES={'ip':1,'ip-port':2,'domain':3,'url':4,'sha256':5,'sha1':6,'md5':7}

def stamp(s):
    v=dt.datetime.fromisoformat(s.replace('Z','+00:00'))
    if v.tzinfo is None: v=v.replace(tzinfo=UTC)
    t=int(v.timestamp())
    if not 0<=t<2**63: raise ValueError('timestamp range')
    return t

def canonical(kind,v):
    if not isinstance(v,str) or not v or not v.isascii() or any(ord(c)<33 or ord(c)>126 for c in v): raise ValueError('invalid key')
    if kind=='ip':
        a=ipaddress.ip_address(v)
        if '%' in v: raise ValueError('zone id')
        b=bytes([a.version])+a.packed
    elif kind=='ip-port':
        host,port=v.rsplit(':',1)
        if host.startswith('[') and host.endswith(']'): host=host[1:-1]
        if '%' in host or not port.isdecimal() or not 1<=int(port)<=65535: raise ValueError('port')
        a=ipaddress.ip_address(host)
        if a.version==6 and not v.startswith('['): raise ValueError('IPv6 must be bracketed')
        b=bytes([a.version])+a.packed+struct.pack('>H',int(port))
    elif kind=='domain':
        v=v.lower().removesuffix('.')
        if len(v)>253 or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',x) for x in v.split('.')): raise ValueError('domain')
        try: ipaddress.ip_address(v)
        except ValueError: pass
        else: raise ValueError('IP is not a domain')
        b=v.encode('ascii')
    elif kind=='url':
        from urllib.parse import urlsplit
        p=urlsplit(v)
        if p.scheme not in ('http','https') or not p.hostname or p.username is not None or p.password is not None or p.fragment or '\\' in v: raise ValueError('url')
        _=p.port
        # Conservative exact wire representation: no query/path rewriting.
        b=v.encode('ascii')
    elif kind in ('sha256','sha1','md5'):
        n={'sha256':64,'sha1':40,'md5':32}[kind]
        if not re.fullmatch('[0-9a-fA-F]{%d}'%n,v): raise ValueError('hash')
        b=bytes.fromhex(v)
    else: raise ValueError('unsupported kind')
    if not 0<len(b)<=MAX_KEY: raise ValueError('key length')
    return bytes([TYPES[kind]])+struct.pack('>H',len(b))+b.ljust(MAX_KEY,b'\0')

def feodo(data):
    if not isinstance(data,list): raise ValueError('Feodo list expected')
    for r in data:
        if r['status'] not in ('online','offline'): raise ValueError('status')
        if type(r['port']) is not int: raise ValueError('port type')
        ip=ipaddress.ip_address(r['ip_address'])
        host=f'[{ip}]' if ip.version==6 else str(ip)
        first=stamp(r['first_seen']); last=stamp(r['last_online'])
        # Day-only source date: expiry from start of day, conservative.
        if first>=last+86400: raise ValueError('inconsistent observation dates')
        yield dict(kind='ip-port',value=f'{host}:{r["port"]}',valid_from=first,expires=last+30*86400,malware=r['malware'],provider_status=r['status'],source_record=r)

def normalized(data):
    if not isinstance(data,list): raise ValueError('normalized list expected')
    for r in data:
        if not isinstance(r,dict) or not isinstance(r.get('malware'),str): raise ValueError('malware field')
        if r.get('provider_status') not in ('reported','online','offline','revoked'): raise ValueError('status')
        yield dict(kind=r['kind'],value=r['value'],valid_from=stamp(r['valid_from']),expires=stamp(r['expires']),malware=r['malware'],provider_status=r['provider_status'],source_record=r)

def unique_pairs(pairs):
    out={}
    for k,v in pairs:
        if k in out: raise ValueError('duplicate JSON key')
        out[k]=v
    return out

def build(raw,fmt,source,source_url,asof):
    if len(raw)>MAX_INPUT: raise ValueError('input too large')
    data=json.loads(raw,object_pairs_hook=unique_pairs,parse_constant=lambda x: (_ for _ in ()).throw(ValueError('nonfinite JSON')))
    records={}; rejected=[]; seen=0
    for r in (feodo(data) if fmt=='feodo' else normalized(data)):
        seen+=1
        try:
            k=canonical(r['kind'],r['value'])
            if not r['valid_from']<r['expires'] or r['valid_from']>asof: raise ValueError('invalid interval')
            if not isinstance(r['malware'],str) or not r['malware'] or len(r['malware'])>256: raise ValueError('malware name')
            obs=dict(r,source=source,source_url=source_url)
            payload=json.dumps(obs,sort_keys=True,ensure_ascii=True,separators=(',',':'),allow_nan=False).encode()
            digest=hashlib.sha256(payload).digest()
            records[digest]=(k,obs)
        except (ValueError,TypeError,KeyError) as e: rejected.append({'record':seen,'error':str(e)})
    # Strict batch: any invalid record prevents a candidate publication.
    if rejected: raise ValueError(f'rejected records: {rejected[:8]}')
    # Without stable provider revision IDs, conflicting statuses cannot be resolved safely.
    states={}
    for k,r in records.values(): states.setdefault(k,set()).add(r['provider_status'])
    if any(v & {'offline','revoked'} and v & {'online','reported'} for v in states.values()):
        raise ValueError('conflicting source observations: revision reconciliation required')
    rows=[]; active=0; expired=0; inactive=0; sidecar=[]
    for digest,(k,r) in sorted(records.items(),key=lambda x:(x[1][0],x[0])):
        # Historical/offline/revoked records are retained, never admitted to live lookup.
        eligible=r['provider_status'] in ('reported','online') and r['valid_from']<=asof<r['expires']
        expired+=r['expires']<=asof
        inactive+=not eligible
        sidecar.append(dict(r,record_sha256=digest.hex(),eligible_at_build=eligible))
        if eligible:
            rows.append(k+struct.pack('>QQ',r['valid_from'],r['expires'])+digest); active+=1
    assert all(len(r)==ROW_SIZE for r in rows)
    # Bounded candidate multiplicity; never silently truncate.
    from itertools import groupby
    if any(sum(1 for _ in g)>64 for _,g in groupby(rows,lambda r:r[:KEY_SIZE])): raise ValueError('per-key evidence cap')
    blob=b'HFXIOC1\0'+struct.pack('>II',len(rows),ROW_SIZE)+b''.join(rows)
    manifest=dict(schema='I40C-staging-v1',source=source,source_url=source_url,format=fmt,as_of_epoch=asof,input_sha256=hashlib.sha256(raw).hexdigest(),index_sha256=hashlib.sha256(blob).hexdigest(),input_records=seen,unique_records=len(records),duplicates=seen-len(records),active_records=active,expired_records=expired,inactive_records=inactive,automatic_alarms=0)
    return blob,sidecar,manifest

def main():
    p=argparse.ArgumentParser(); p.add_argument('--format',choices=['feodo','normalized'],required=True); p.add_argument('--source',required=True); p.add_argument('--source-url',required=True); p.add_argument('--as-of',required=True); p.add_argument('input',type=pathlib.Path); p.add_argument('output',type=pathlib.Path); a=p.parse_args()
    if a.input.stat().st_size>MAX_INPUT: p.error('input too large')
    blob,records,manifest=build(a.input.read_bytes(),a.format,a.source,a.source_url,stamp(a.as_of))
    # New staging directory only; never overwrite a previous batch.
    a.output.mkdir(parents=True,exist_ok=False)
    (a.output/'index.bin').write_bytes(blob)
    (a.output/'observations.json').write_text(json.dumps(records,indent=2,sort_keys=True)+'\n')
    (a.output/'manifest.json').write_text(json.dumps(manifest,indent=2,sort_keys=True)+'\n')
    print(json.dumps(manifest,sort_keys=True))
if __name__=='__main__': main()
