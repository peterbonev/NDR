#!/usr/bin/env python3
import random,sys,pathlib,itertools,runpy
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'tools'))
import i40t_metrics as new
import i40s_metrics as old

def oracle(v,t,tol):
    hits=[l for a,b,l in v if a-tol<=t<=b+tol]
    if len(hits)!=1:return 'unknown','ambiguous' if hits else 'no_matching_interval'
    return hits[0],'unknown_source_label' if hits[0]=='unknown' else None
rng=random.Random(491);count=0
for _ in range(500):
    v=[]
    for i in range(rng.randrange(100)):
        a=rng.randrange(2000); v.append((a,a+rng.randrange(300),rng.choice(list(new.LABEL_BITS))))
    rng.shuffle(v);idx=new.IntervalIndex(v)
    for j in range(200):
        t=rng.randrange(2500);tol=rng.randrange(1001)
        assert idx.match(t,tol)==oracle(v,t,tol),(v,t,tol)
        count+=1
for v in [[],[(0,0,'benign')],[(0,0,'benign')]*2,[(0,10,'malicious'),(10,20,'benign')],[(10**20,10**20+3,'unknown')]]:
    for t in (0,1,9,10,20,10**20):
        for tol in (0,1,1000):assert new.IntervalIndex(v).match(t,tol)==oracle(v,t,tol);count+=1
w=0
for n in range(1,4):
    for pairs in itertools.product(itertools.product(new.LABEL_BITS,new.STATUS_BITS),repeat=n):
        labs,states=map(set,zip(*pairs));bits=0
        for l,s in pairs:bits|=new.LABEL_BITS[l]|new.STATUS_BITS[s]
        expected=('unknown' if 'unknown' in labs else 'malicious' if 'malicious' in labs else 'benign','candidate' if 'candidate' in states else 'hold' if states&{'hold','skip'} else 'miss')
        assert new.window_result(bits)==expected;w+=1
print(f'PASS interval oracle comparisons={count} window combinations={w}',flush=True)
# Run unchanged I40S tests with both evaluators checked on all successful cases.
def both(*a,**kw):
    b=old_eval(*a,**kw);v=new.evaluate(*a,**kw);assert b==v,(b,v);return v
old_eval=old.evaluate
old.evaluate=both
runpy.run_path(str(pathlib.Path(__file__).with_name('test_i40s.py')),run_name='__main__')
