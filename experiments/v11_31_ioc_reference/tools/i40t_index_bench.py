#!/usr/bin/env python3
"""Synthetic microbenchmark of interval and window metadata only; not traffic accuracy."""
import argparse,random,time,resource,sys,json
from i40t_metrics import IntervalIndex,LABEL_BITS,STATUS_BITS,window_result
p=argparse.ArgumentParser();p.add_argument('method',choices=['linear','index']);p.add_argument('--intervals',type=int,default=3000);p.add_argument('--queries',type=int,default=30000);p.add_argument('--windows',type=int,default=150000);a=p.parse_args()
r=random.Random(921);v=[(i*100,i*100+r.randrange(250),('benign','malicious','unknown')[i%3]) for i in range(a.intervals)];q=[(r.randrange(a.intervals*100+1000),r.randrange(3)) for _ in range(a.queries)]
start=time.perf_counter();idx=IntervalIndex(v) if a.method=='index' else None;build=time.perf_counter()-start
h=0;counts={};start=time.perf_counter()
for t,tol in q:
 if idx is not None:l,reason=idx.match(t,tol)
 else:
  hits=[l for x,y,l in v if x-tol<=t<=y+tol]
  if len(hits)!=1:l,reason='unknown','ambiguous' if hits else 'no_matching_interval'
  else:l,reason=hits[0],'unknown_source_label' if hits[0]=='unknown' else None
 k=(l,reason or 'unique');counts[str(k)]=counts.get(str(k),0)+1;h=(h*31+LABEL_BITS[l]+(0 if reason is None else len(reason)))&0xffffffffffffffff
query=time.perf_counter()-start
start=time.perf_counter();groups={}
for i in range(a.windows*2):
 k=i%a.windows;l=('benign','malicious','unknown')[i%3];s=('candidate','miss','hold','skip')[i%4]
 if a.method=='index':groups[k]=groups.get(k,0)|LABEL_BITS[l]|STATUS_BITS[s]
 else:
  z=groups.setdefault(k,[set(),set()]);z[0].add(l);z[1].add(s)
w=0
for z in groups.values():
 if a.method=='index':l,s=window_result(z)
 else:
  ls,ss=z;l='unknown' if 'unknown' in ls else 'malicious' if 'malicious' in ls else 'benign';s='candidate' if 'candidate' in ss else 'hold' if ss&{'hold','skip'} else 'miss'
 w=(w*31+LABEL_BITS[l]+STATUS_BITS[s])&0xffffffffffffffff
print(json.dumps(dict(method=a.method,intervals=a.intervals,queries=a.queries,windows=a.windows,build_s=build,query_s=query,window_s=time.perf_counter()-start,peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,counts=counts,query_digest=h,window_digest=w),sort_keys=True))
