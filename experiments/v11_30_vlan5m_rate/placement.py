import random, json, statistics
CAP=32768
SEEDS=list(range(12))
TARGETS=(.25,.5,.75,.9,1.)
def trial(ways,seed,choices=1):
    rng=random.Random(seed); n=CAP//ways; b=[0]*n; admitted=attempts=reject=0; result=[]
    for t in TARGETS:
        target=int(CAP*t)
        while admitted<target:
            a=rng.randrange(n)
            if choices>1:
                a=min([a]+[rng.randrange(n) for _ in range(choices-1)],key=lambda j:b[j])
            attempts+=1
            if b[a]==ways:reject+=1
            else:b[a]+=1;admitted+=1
        # exact fixed occupancy probability for independent uniform hashes
        f=sum(x==ways for x in b)/n
        result.append({'occupancy':t,'cumulative_reject':reject/attempts,'fixed_reject':f**choices,'attempts':attempts})
    return result
out={}
for ways,choices in [(4,1),(8,1),(16,1),(32,1),(64,1),(128,1),(256,1),(512,1),(1024,1),(4,2),(8,2),(8,4),(8,8),(16,4),(16,8)]:
    runs=[trial(ways,s,choices) for s in SEEDS];out[f'{ways}way'+(f'-{choices}choice' if choices>1 else '')]=[{k:(r[k] if k=='occupancy' else statistics.mean(run[i][k] for run in runs)) for k in r} | {'fixed_reject_max':max(run[i]['fixed_reject'] for run in runs)} for i,r in enumerate(runs[0])]
print(json.dumps(out,indent=2))
