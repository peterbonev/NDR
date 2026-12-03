#!/usr/bin/env python3
"""Enumerate SC interleavings of admitted writer and epoch resetter.
Initial resetter prechecks passed, writer then admitted to the old epoch.
Resetter now sets BUSY; writer may publish and leave while checks execute.
This is a reduced model of the final rollover check, not a C11 model checker.
"""
from itertools import combinations

def check(order):
    writer=('publish_active','publish_bits','leave')
    reset=tuple('check_'+x for x in order)+('reset',)
    bad=[]; resets=0
    for pos in combinations(range(len(writer)+len(reset)),len(writer)):
        wi=iter(writer); ri=iter(reset)
        seq=[next(wi) if j in pos else next(ri) for j in range(len(writer)+len(reset))]
        state={'active':0,'writers':1,'readers':0,'bits':0}; aborted=False
        for op in seq:
            if op=='publish_active':state['active']=1
            elif op=='publish_bits':state['bits']=1
            elif op=='leave':state['writers']=0
            elif op.startswith('check_') and not aborted:
                aborted=bool(state[op[6:]])
            elif op=='reset' and not aborted:
                resets+=1
                if state['active'] or state['writers'] or state['bits']:bad.append(seq)
    print(f'{order}: 35 interleavings, resets={resets}, unsafe={len(bad)}')
    for seq in bad[:1]: print('witness: '+' -> '.join(seq))
    return len(bad)
assert check(('active','writers','readers'))>0
assert check(('writers','readers','active'))==0
print('PASS reduced SC admission model: active-last eliminates this counterexample')
