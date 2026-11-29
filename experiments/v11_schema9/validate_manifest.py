#!/usr/bin/env python3
import csv, collections, pathlib
path = pathlib.Path(__file__).with_name('attack_vector_manifest.csv')
with path.open(newline='') as f:
    rows = list(csv.DictReader(f))
expected = {f'{c}{i:02d}' for c, n in [('A',8),('B',11),('C',13),('D',15),('E',10)] for i in range(1,n+1)}
ids = [r['stage1_id'] for r in rows]
assert len(rows) == 57 and len(set(ids)) == 57
assert set(ids) == expected, f'missing={expected-set(ids)} extra={set(ids)-expected}'
counts=collections.Counter(r['primary_vector_id'] for r in rows)
assert counts == {'G01':8,'G02':8,'G03':3,'G04':13,'G05':9,'G06':3,'G07':3,'G08':4,'G09':6},counts
assert {r['stage1_id'] for r in rows if r['classification_role']=='modifier'} == {'A07','A08'}
print('PASS: 57/57 stage-1 entries covered exactly once across nine primary vector groups')
print('group counts: '+', '.join(f'{k}={counts[k]}' for k in sorted(counts)))
