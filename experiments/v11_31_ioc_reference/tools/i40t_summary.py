#!/usr/bin/env python3
"""Check synthetic benchmark conservation and summarize median results."""
import argparse,json,re,statistics as st,pathlib
p=argparse.ArgumentParser(description=__doc__);p.add_argument('evidence',type=pathlib.Path);a=p.parse_args();E=a.evidence;med=st.median
r=[json.loads(l) for l in (E/'index-bench.jsonl').read_text().splitlines()];assert len(r)==6 and len({(x['query_digest'],x['window_digest'],str(sorted(x['counts'].items()))) for x in r})==1
s={m:{k:med(x[k] for x in r if x['method']==m) for k in ('build_s','query_s','window_s','peak_rss_kib')} for m in ['linear','index']}
text=(E/'replay-bench.log').read_text();d={w:[] for w in (1,4,8,16)}
for m in re.finditer(r'run=(\d+) width=(\d+)\nreference_screen packets=(\d+) skip=(\d+) miss=(\d+) candidate=(\d+) hold=(\d+) lookup_ns=(\d+) total_ns=(\d+) generation=1 authority=false\nbatch_latency width=(\d+) calls=(\d+) bin_ns=100 overflow_bin=1000 p50_bin=(\d+) p95_bin=(\d+) p99_bin=(\d+) max_ns=(\d+)\nelapsed_s=([\d.]+) rss_kib=(\d+)',text):
 a=list(map(int,m.groups()[:15]));assert a[2:7]==[1000000,100000,400000,400000,100000] and a[1]==a[9] and a[10]==1000000//a[1];d[a[1]].append(a)
assert all(len(x)==3 for x in d.values());replay={w:{'pps':med(1e15/a[8] for a in v),'lookup_ns_per_packet':med(a[7]/1e6 for a in v),'p50_bin':med(a[11] for a in v),'p95_bin':med(a[12] for a in v),'p99_bin':med(a[13] for a in v)} for w,v in d.items()}
worker={};checks=0
for f in sorted(E.glob('worker-*.log')):
 v=[dict(x.split('=') for x in l.split()) for l in f.read_text().splitlines() if l.startswith('corpus=')];assert len(v)==36;checks+=sum(int(x['packets']) for x in v)
 assert all(int(x['packets'])==int(x['workers'])*262144 for x in v)
 worker[f.stem]={str(w):{str(b):{k:med(float(r[k]) for r in v if int(r['workers'])==w and int(r['width'])==b) for k in ('throughput_pps','mean_lookup_ns_per_packet','p50_bin','p95_bin','p99_bin')} for b in (1,4,8,16)} for w in (1,2,4)};worker[f.stem]['peak_rss_kib']=int(re.search(r'rss_kib=(\d+)',f.read_text()).group(1))
assert len(worker)==4 and checks==88080384
print(json.dumps({'index':s,'replay':replay,'worker':worker,'worker_checked_packets':checks},indent=2,sort_keys=True))
