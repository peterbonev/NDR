import random, json, statistics
CAP=32768; W=8; SEEDS=range(12)
def trial(shard_slots,choices,seed):
 rng=random.Random(seed); n=CAP//shard_slots; b=shard_slots//W; buckets=[[0]*b for _ in range(n)]; admitted=attempts=0; target=int(CAP*.9)
 while admitted<target:
  a=rng.randrange(n); row=buckets[a]; j=min((rng.randrange(b) for _ in range(choices)),key=lambda j:row[j]); attempts+=1
  if row[j]<W: row[j]+=1; admitted+=1
 fixed=statistics.mean((sum(x==W for x in row)/b)**choices for row in buckets)
 return fixed, (attempts-admitted)/attempts
out={}
for size in (128,256,512,1024,2048):
 for c in (4,8):
  r=[trial(size,c,s) for s in SEEDS];out[f'{size}/{c}']={'mean_fixed':statistics.mean(x[0] for x in r),'max_fixed':max(x[0] for x in r),'mean_cumulative':statistics.mean(x[1] for x in r)}
print(json.dumps(out,indent=2))
