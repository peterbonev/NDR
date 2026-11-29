#!/usr/bin/env python3
"""Forensic TCP conflicting-overlap evidence over *inert* classic PCAP bytes.

Unlike whole-packet payload hashes, this detects byte contradictions in the
actual overlapping TCP sequence interval. Stores payload bytes in bounded RAM
only. Reports no raw payload, remote IP or attack classification. No sockets.
"""
import argparse
from collections import Counter,defaultdict
import hashlib
import ipaddress
import json
import math
from pathlib import Path
import re
import struct
from pcap_facts import MAGIC,packet_tuple,Skip


def iter_pcap(path):
    with open(path,'rb') as f:
        h=f.read(24)
        if len(h)!=24 or h[:4] not in MAGIC:raise ValueError('Classic PCAP required')
        endian,scale=MAGIC[h[:4]]
        major,minor,_,_,snap,link=struct.unpack(endian+'HHiIII',h[4:24])
        if (major,minor)!=(2,4) or snap>16777216:raise ValueError('Bad PCAP header')
        link &= 0xffff
        index=0
        while raw:=f.read(16):
            if len(raw)!=16:raise ValueError('Truncated PCAP record header')
            sec,frac,n,orig=struct.unpack(endian+'IIII',raw)
            if n>snap or orig<n:raise ValueError('Bad record length')
            content=f.read(n)
            if len(content)!=n:raise ValueError('Truncated capture')
            index+=1
            yield index,sec+frac*scale,link,content,orig


def http_status(payload):
    match=re.match(br'^HTTP/1\.[01] ([1-5][0-9]{2})\b',payload[:20])
    return int(match.group(1)) if match else None


def unwrap(seq,anchor):
    diff=(seq-anchor)&0xffffffff
    if diff>=0x80000000:diff-=0x100000000
    return diff


def analyze(pcap,host,max_streams=50000,max_segments=256,max_payload=1<<20):
    host=str(ipaddress.ip_address(host))
    streams=defaultdict(list)
    responder={}
    counters=Counter();events=[]
    first=math.inf;last=-math.inf
    for index,ts,link,data,original_len in iter_pcap(pcap):
        counters['total_frames']+=1
        if original_len>len(data):counters['truncated_capture_frames']+=1
        try:p=packet_tuple(data,link,True)
        except Skip as e:
            counters['skipped_'+str(e)]+=1;continue
        if p['proto']!='tcp':continue
        if not ((p['src_ip']==host) != (p['dst_ip']==host)):continue
        first=min(first,ts);last=max(last,ts)
        counters['relevant_tcp_packets']+=1
        endpoint=lambda ip,port:(ip,int(port))
        left=endpoint(p['src_ip'],p['src_port'])
        right=endpoint(p['dst_ip'],p['dst_port'])
        flow=tuple(sorted((left,right)))
        if p['tcp_flags']&2 and not p['tcp_flags']&16 and flow not in responder:
            responder[flow]=right
        payload=p['__payload']
        if not payload:continue
        if len(payload)>max_payload:raise ValueError('TCP payload bound exceeded')
        direction_key=(left,right)
        if direction_key not in streams and len(streams)>=max_streams:
            raise ValueError('Stream bound exceeded')
        segments=streams[direction_key]
        if len(segments)>=max_segments:raise ValueError('Segment bound exceeded: shard or use production C11 analyzer')
        seq=p['tcp_seq']; seq_start=unwrap(seq,segments[0]['seq']) if segments else 0
        for old in segments:
            old_start=unwrap(old['seq'],segments[0]['seq'])
            lo=max(seq_start,old_start);hi=min(seq_start+len(payload),old_start+len(old['payload']))
            if hi<=lo:continue
            piece1=payload[lo-seq_start:hi-seq_start]
            piece2=old['payload'][lo-old_start:hi-old_start]
            if piece1==piece2:
                counters['identical_overlap_segments']+=1
                continue
            wrong=sum(a!=b for a,b in zip(piece1,piece2))
            pos=next(i for i,(a,b) in enumerate(zip(piece1,piece2)) if a!=b)
            service=responder.get(flow)
            events.append({'evidence_type':'TCP_CONTRADICTORY_OVERLAP',
               'scope':'service' if service else 'host',
               'service_role':('local_service' if service[0]==host else 'external_service') if service else None,
               'service_port':service[1] if service else None,
               'proto':'tcp','direction':'incoming' if right[0]==host else 'outgoing',
               'first_packet_index':old['index'],'second_packet_index':index,
               'first_ts':old['ts'],'second_ts':ts,
               'delta_seconds':round(ts-old['ts'],6),
               'same_sequence_start':seq==old['seq'],
               'first_tcp_seq':old['seq'],'second_tcp_seq':seq,
               'overlap_bytes':hi-lo,'conflicting_bytes':wrong,
               'first_conflict_tcp_seq':(segments[0]['seq']+lo+pos)&0xffffffff,
               'http_status_first':http_status(old['payload']),
               'http_status_second':http_status(payload),
               'payload_sha256_first':hashlib.sha256(old['payload']).hexdigest(),
               'payload_sha256_second':hashlib.sha256(payload).hexdigest()})
            counters['conflicting_overlap_pairs']+=1
        segments.append({'seq':seq,'payload':payload,'ts':ts,'index':index})
        counters['payload_segments']+=1
    if counters['relevant_tcp_packets']==0:raise ValueError('No relevant TCP traffic for host')
    h=hashlib.sha256()
    with open(pcap,'rb') as fp:
        for chunk in iter(lambda:fp.read(1<<20),b''):h.update(chunk)
    sha=h.hexdigest()
    result={'version':'V10-E3','evidence_kind':'TCP_OVERLAP_FORENSICS',
            'pcap_sha256':sha,'protected_host':host,'capture_start_epoch':first,
            'capture_end_epoch':last,'counters':dict(counters),'conflicts':events,
            'adjudication':'NOT_CLASSIFIED','truth_label':'NOT_AVAILABLE',
            'engine_alerts':'NOT_RUN','recall':None,'false_positive_rate':None}
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--pcap',required=True);p.add_argument('--host',required=True)
    p.add_argument('--output',required=True)
    a=p.parse_args();res=analyze(a.pcap,a.host)
    Path(a.output).write_text(json.dumps(res,indent=2,sort_keys=True)+'\n')
    print(json.dumps({'conflicts':len(res['conflicts']),'pcap_sha256':res['pcap_sha256']}))

if __name__=='__main__':main()
