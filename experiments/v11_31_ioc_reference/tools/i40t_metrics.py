#!/usr/bin/env python3
"""Independent candidate-screen evaluation; never an attack-authority qualification."""
import argparse, csv, hashlib, ipaddress, json, struct
from bisect import bisect_right
from collections import defaultdict, Counter
from decimal import Decimal, InvalidOperation
from pathlib import Path

NS = 10**9
STATUS = {'candidate', 'miss', 'hold', 'skip'}
COLS = 'sequence frame_offset ts_ns caplen wirelen ip_version protocol src sport dst dport have_ports status generation'.split()

def sha(path):
    with open(path, 'rb') as f: return hashlib.file_digest(f, 'sha256').hexdigest()

def ns(s):
    d = Decimal(s)*NS
    if not d.is_finite() or d < 0 or d != d.to_integral_value(): raise ValueError('invalid timestamp or duration')
    return int(d)

def key(proto, a, ap, b, bp):
    a,b=ipaddress.ip_address(a),ipaddress.ip_address(b)
    if a.version!=b.version or proto not in (6,17): raise ValueError('unsupported tuple')
    ap,bp=int(ap),int(bp)
    if not (0<=ap<=65535 and 0<=bp<=65535): raise ValueError('port out of range')
    return proto,tuple(sorted(((a.version,int(a),ap),(b.version,int(b),bp))))

def labels(path):
    flows=defaultdict(list); fields=None; uids=set(); stats=Counter()
    with open(path,encoding='utf-8') as f:
        for ln,line in enumerate(f,1):
            v=line.split()
            if not v: continue
            if v[0]=='#fields':
                fields=v[1:]
                req={'ts','uid','id.orig_h','id.orig_p','id.resp_h','id.resp_p','proto','duration','label'}
                if len(fields)!=len(set(fields)) or not req<=set(fields): raise ValueError('unsupported Zeek schema')
                continue
            if v[0].startswith('#'): continue
            if fields is None or len(v)!=len(fields): raise ValueError(f'Zeek row {ln}: field count')
            r=dict(zip(fields,v));stats['rows']+=1
            if r['uid'] in uids: raise ValueError(f'duplicate Zeek uid at row {ln}')
            uids.add(r['uid']); proto={'tcp':6,'udp':17}.get(r['proto'])
            if proto is None: stats['unsupported_protocol']+=1;continue
            start=ns(r['ts']);end=start if r['duration']=='-' else start+ns(r['duration'])
            lab=r['label'].lower();lab=lab if lab in ('benign','malicious') else 'unknown'
            flows[key(proto,r['id.orig_h'],r['id.orig_p'],r['id.resp_h'],r['id.resp_p'])].append((start,end,lab))
            stats[lab]+=1
    if not stats['rows']: raise ValueError('empty label data')
    for k in flows: flows[k].sort()
    return flows,dict(stats)

class IntervalIndex:
    """For a prefix of intervals ordered by start, keep the two largest ends.
    Query needs only zero, one or multiple matches; equal ends count separately.
    Every interval has its own identity, even with identical labels/bounds.
    """
    __slots__ = ('starts', 'prefix')
    def __init__(self, intervals):
        self.starts=[]; self.prefix=[]
        first=-1; second=-1; lab='unknown'
        for start,end,label in sorted(intervals):
            if start<0 or end<start: raise ValueError('invalid interval')
            if end>first: second,first,lab=first,end,label
            elif end>second: second=end
            self.starts.append(start);self.prefix.append((first,second,lab))
    def match(self,t,tolerance):
        i=bisect_right(self.starts,t+tolerance)-1
        if i<0: return 'unknown','no_matching_interval'
        first,second,lab=self.prefix[i]; lower=t-tolerance
        if first<lower: return 'unknown','no_matching_interval'
        # -1 is the sentinel, not a valid interval end (tolerance can exceed t).
        if second>=0 and second>=lower: return 'unknown','ambiguous'
        return lab,'unknown_source_label' if lab=='unknown' else None

LABEL_BITS={'unknown':1,'malicious':2,'benign':4}
STATUS_BITS={'candidate':8,'hold':16,'skip':16,'miss':32}

def window_result(bits):
    return ('unknown' if bits&1 else 'malicious' if bits&2 else 'benign',
            'candidate' if bits&8 else 'hold' if bits&16 else 'miss')

def pcap_records(path):
    with open(path,'rb') as f:
        h=f.read(24)
        variants={b'\xd4\xc3\xb2\xa1':('<',1000),b'\xa1\xb2\xc3\xd4':('>',1000),b'\x4d\x3c\xb2\xa1':('<',1),b'\xa1\xb2\x3c\x4d':('>',1)}
        if len(h)!=24 or h[:4] not in variants: raise ValueError('not supported classic PCAP')
        order,mult=variants[h[:4]]; major,minor,_,_,snap,dlt=struct.unpack(order+'HHIIII',h[4:])
        if (major,minor,dlt)!=(2,4,1) or not 0<snap<=16777216: raise ValueError('unsupported PCAP header')
        seq=0
        while True:
            h=f.read(16)
            if not h: break
            if len(h)!=16: raise ValueError('torn packet header')
            sec,sub,cap,wire=struct.unpack(order+'IIII',h);off=f.tell()
            if sub*mult>=NS or cap>wire or cap>snap or len(f.read(cap))!=cap: raise ValueError('invalid packet record')
            seq+=1;yield seq,off,sec*NS+sub*mult,cap,wire

def rate(a,b): return a/b if b else None

def metric(c):
    tp,fn,fp,tn,ph,bh=(c[k] for k in ('tp','fn','fp','tn','positive_hold','negative_hold'))
    return {'counts':dict(c),'labelled':tp+fn+fp+tn+ph+bh,'coverage':rate(tp+fn+fp+tn,tp+fn+fp+tn+ph+bh),
            'recall_including_abstentions':rate(tp,tp+fn+ph),'recall_decided_only':rate(tp,tp+fn),
            'false_positive_rate_decided_only':rate(fp,fp+tn),'false_positive_rate_lower_bound':rate(fp,fp+tn+bh),
            'false_positive_rate_upper_bound':rate(fp+bh,fp+tn+bh),'precision':rate(tp,tp+fp)}

def update(c,label,status):
    if label=='unknown': c['unknown_label']+=1;return
    if status in ('hold','skip'): c['positive_hold' if label=='malicious' else 'negative_hold']+=1;return
    c[('tp' if status=='candidate' else 'fn') if label=='malicious' else ('fp' if status=='candidate' else 'tn')]+=1

def evaluate(pcap, predictions, zeek, generation, tolerance=1000):
    if not 0<=tolerance<=1000 or generation<1: raise ValueError('invalid policy')
    flows,lstats=labels(zeek);flows={k:IntervalIndex(v) for k,v in flows.items()};records=iter(pcap_records(pcap));packet=Counter();status_counts=Counter();unknown=Counter();win={w:{} for w in (1,5,60)}
    n=0
    with open(predictions,newline='',encoding='utf-8') as f:
        reader=csv.DictReader(f)
        if reader.fieldnames!=COLS: raise ValueError('prediction schema')
        for r in reader:
            n+=1;expected=next(records,None)
            actual=tuple(int(r[k]) for k in COLS[:5])
            if actual!=expected: raise ValueError(f'packet conservation mismatch at {n}')
            t=actual[2];s=r['status'];g=int(r['generation']);ports=int(r['have_ports']);p=int(r['protocol']);family=int(r['ip_version'])
            if s not in STATUS or g not in (0,generation) or (s in ('miss','candidate') and g!=generation) or ports not in (0,1): raise ValueError('status/generation invalid')
            status_counts[s]+=1;label='unknown';k=None
            if ports and p in (6,17) and family in (4,6):
                k=key(p,r['src'],r['sport'],r['dst'],r['dport'])
                if k[1][0][0]!=family: raise ValueError('IP family mismatch')
                index=flows.get(k)
                label,reason=index.match(t,tolerance) if index is not None else ('unknown','no_matching_interval')
                if reason: unknown[reason]+=1
                else: unknown['unknown_source_label']+=0
            else: unknown['no_supported_tuple']+=1
            update(packet,label,s)
            if k is not None:
                for w,groups in win.items():
                    # No empty intervals, and each capture is evaluated independently.
                    bucket=(k,t//(w*NS));groups[bucket]=groups.get(bucket,0)|LABEL_BITS[label]|STATUS_BITS[s]
        if next(records,None) is not None: raise ValueError('missing prediction rows')
    windows={}
    for w,groups in win.items():
        c=Counter()
        for bits in groups.values():
            lab,s=window_result(bits)
            update(c,lab,s)
        windows[str(w)]=metric(c)
    return {'scope':'reference L3/L4 IOC candidate screening only; not confirmed attack detection','packets':n,'status_counts':dict(status_counts),'label_rows':lstats,'unmatched_reasons':dict(unknown),'packet':metric(packet),'flow_windows_seconds':windows,'tolerance_ns':tolerance,'generation':generation,'sha256':{k:sha(v) for k,v in [('pcap',pcap),('predictions',predictions),('zeek',zeek)]}}

def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('pcap');a.add_argument('predictions');a.add_argument('zeek');a.add_argument('--generation',type=int,required=True);a.add_argument('--tolerance-ns',type=int,default=1000);a.add_argument('--output',required=True);v=a.parse_args()
    try: result=evaluate(v.pcap,v.predictions,v.zeek,v.generation,v.tolerance_ns)
    except (ValueError,InvalidOperation,OSError,KeyError,TypeError) as e: a.exit(2,f'HOLD: {e}\n')
    with Path(v.output).open('x') as f: json.dump(result,f,indent=2,sort_keys=True);f.write('\n')
if __name__=='__main__': main()
