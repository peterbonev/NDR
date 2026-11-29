#!/usr/bin/env python3
"""Read-only per-file timestamp-gap QC, plus stitched CAIDA rolling windows."""
from pathlib import Path
import sys,json,csv,struct,gzip
from collections import Counter,deque
sys.path.insert(0,str(Path(__file__).parent))
from pcap_audit import FILES, MAGIC
BASE=Path('/mnt/data'); OUT=Path('/mnt/data/hfx_ndr_v11_2_real')

def scan_gaps(fn):
 p=BASE/fn;op=gzip.open if fn.endswith('.gz') else open
 count=0; last=None; top=[]; n10=n15=n60=n600=0
 start=None;end=None;episodes=0; episode_packets=0; active=[]
 with op(p,'rb') as f:
  hdr=f.read(24);endian,factor=MAGIC[hdr[:4]]
  while True:
   h=f.read(16)
   if not h:break
   sec,sub,inc,orig=struct.unpack(endian+'IIII',h)
   if len(f.read(inc))!=inc:raise ValueError('truncated')
   t=sec+sub*factor
   count+=1
   if last is None:
    start=t;episodes=1;episode_packets=1
   else:
    gap=t-last
    if gap>10:n10+=1
    if gap>15:n15+=1
    if gap>60:n60+=1
    if gap>600:n600+=1
    if len(top)<5:top.append((gap,last,t))
    elif gap>min(x[0] for x in top):
     top.sort();top[0]=(gap,last,t)
    if gap>60:
     active.append(episode_packets); episodes+=1;episode_packets=0
    episode_packets+=1
   last=t;end=t
 active.append(episode_packets)
 return dict(file=fn,interpacket_gaps_gt_10s=n10, interpacket_gaps_gt_15s=n15,
             interpacket_gaps_gt_60s=n60, interpacket_gaps_gt_600s=n600,
             episodes_if_split_gt60s=episodes,largest_interpacket_gap_s=max([x[0] for x in top],default=0),
             top_3_interpacket_gap_details=[{'gap_s':round(v,5),'start_epoch':a,'end_epoch':b} for v,a,b in sorted(top,reverse=True)[:3]],
             largest_episode_packet_count=max(active),min_episode_packet_count=min(active))

def stitched_caida():
 json_results=json.load(open(OUT/'capture_summary.json'))
 files=[x for x in json_results if x['file'].startswith('ddostrace.')]
 timeline=Counter(); protocol=Counter();watermarks={10:0,15:0}
 for x in files:
  origin=int(x['first_capture_utc'])
  with open(OUT/'features'/(x['file']+'.1s.features.jsonl')) as f:
   for line in f:
    rec=json.loads(line); sec=origin+rec['relative_bucket']
    timeline[sec]+=rec['packet_count']
 start=min(timeline);end=max(timeline)
 n=end-start+1
 dense=[timeline[t] for t in range(start,end+1)]
 peaks={}
 for w in (1,5,10,60,600):
  if len(dense)<w:continue
  cur=sum(dense[:w]);best=(cur,0)
  for i in range(w,len(dense)):
   cur+=dense[i]-dense[i-w]
   if cur>best[0]:best=(cur,i-w+1)
  peaks[str(w)]={'peak_rolling_packets':best[0],'peak_rolling_pps':round(best[0]/w,3),'window_start_utc':start+best[1]}
 # count empty seconds and distribution
 return {'span_seconds':n,'first_utc_second':start,'last_utc_second':end,
  'total_packets':sum(dense),'zero_packet_seconds':sum(v==0 for v in dense),
  'peaks':peaks,
  'source_files':[x['file'] for x in files]}

def main():
 qc=[scan_gaps(s) for s in FILES]
 (OUT/'episode_quality.json').write_text(json.dumps(qc,indent=2))
 with open(OUT/'episode_quality.csv','w',newline='') as f:
  w=csv.DictWriter(f,fieldnames=[k for k in qc[0] if not k.startswith('top_3_')]);w.writeheader()
  for x in qc:w.writerow({k:v for k,v in x.items() if not k.startswith('top_3_')})
 res=stitched_caida()
 (OUT/'caida_900s_rolling.json').write_text(json.dumps(res,indent=2))
 print('CAIDA:',json.dumps(res,indent=2))
 print('\nTop source gaps:')
 for x in qc:print(f"{x['file'][:38]:38s} largest={x['largest_interpacket_gap_s']:>13.3f}s gaps>60s={x['interpacket_gaps_gt_60s']:>4d} episodes={x['episodes_if_split_gt60s']:>4d}")

if __name__=='__main__':main()
