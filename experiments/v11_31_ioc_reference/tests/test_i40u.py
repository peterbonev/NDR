#!/usr/bin/env python3
"""Independent smoke-checker oracle, NOT execution of native engine."""
import collections,copy,csv,json,pathlib,subprocess,sys,tempfile
R=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(R/'tools'))
from i40u_native_smoke import fixtures,check_report,check_refusal,check_malformed,strict_json,CLEAN_STATES,sha

def rejects(fn,*args):
    try:fn(*args)
    except (ValueError, KeyError, TypeError):return
    raise AssertionError('unsafe acceptance')

def sample(expected,screen,shards):
    n,w=expected['packets'],expected['wire']
    t={'packets':n,'bytes':w,'out_of_order':0,'checksum':123,'shards':[{'id':i,'packets':n if not i else 0,'bytes':w if not i else 0,'out_of_order':0} for i in range(shards)]}
    r={'status':'COMPLETE','completion_failures':0,'history_complete':True,'admission':{'complete':True,'full_flow':n,'non_ip':0,'policy_hold':0,'endpoint_only':0},'recorded':n,'immediate':{'packets':n,'bytes':w},'retirement':{'incomplete_slots_at_eof':0,'errors':0},'vlan':{'rejected_l2':0,'rejected_ip':0},'equal_track_count':True,'tracks':[copy.deepcopy(t),copy.deepcopy(t)],'proof_admission':{'auto_mitigation':False,'source_ip_is_proof':False,'proven_attack_windows':0},'evidence_retention':{'enabled':False,'persistent':False,'lanes':[]}}
    for k in ('pool_drops','capture_errors','clock_failures','kernel_drops','invalid_network_headers','prefix_skipped_bytes','source_snaplen_truncated_records'):r[k]=0
    if screen:r['ioc_screen']={**expected['status'],'screened':n,'historical_generation':1,'failed':False,'authority':False}
    return r

with tempfile.TemporaryDirectory() as td:
    out=pathlib.Path(td); source=R/'evidence-I40I/fixture/mixed.pcap'; old=sha(source)
    expected=fixtures(source,out)
    assert expected['packets']==7 and expected['status']==dict(skip=0,miss=3,candidate=4,hold=0)
    assert sha(source)==old
    j=out/'journal.bin';subprocess.run([sys.argv[2],str(j)],check=True);jd=sha(j)
    for name,expected_states in [('clean',CLEAN_STATES),('malformed',('hold',))]:
        p=out/(name+'.pcap');pd=sha(p)
        q=subprocess.run([sys.argv[1],str(p),str(j),'1','64','1048576','8'],text=True,capture_output=True,check=True)
        rows=list(csv.DictReader(q.stdout.splitlines()));assert tuple(x['status'] for x in rows)==expected_states
        assert sum(int(x['wirelen']) for x in rows)==(expected['wire'] if name=='clean' else 25)
        assert sha(p)==pd and sha(j)==jd
    print('PASS reference split: seven clean records (4 candidates, 3 misses), one separate malformed HOLD; source and journal unchanged')
    for shards in (1,4):
        for screen in (False,True):check_report(sample(expected,screen,shards),expected,screen,shards)
    positive=sample(expected,True,4)
    cases=[(('status',),'INCOMPLETE'),(('completion_failures',),1),(('history_complete',),False),(('admission','complete'),False),(('recorded',),6),(('recorded',),True),(('immediate','bytes'),0),(('retirement','errors'),1),(('retirement','incomplete_slots_at_eof'),1),(('vlan','rejected_ip'),1),(('equal_track_count',),False),(('tracks',1,'checksum'),999),(('tracks',0,'packets'),6),(('tracks',0,'out_of_order'),1),(('tracks',0,'shards',0,'packets'),6),(('tracks',0,'shards',0,'id'),3),(('admission','full_flow'),6),(('admission','non_ip'),1),(('proof_admission','auto_mitigation'),True),(('proof_admission','source_ip_is_proof'),True),(('proof_admission','proven_attack_windows'),1),(('evidence_retention','enabled'),True),(('evidence_retention','persistent'),True),(('evidence_retention','lanes'),[{}]),(('ioc_screen','failed'),True),(('ioc_screen','authority'),True),(('ioc_screen','historical_generation'),2),(('ioc_screen','screened'),6),(('ioc_screen','candidate'),3),(('ioc_screen','miss'),4),(('ioc_screen','hold'),1),(('ioc_screen','skip'),1)]
    cases += [((k,),1) for k in ('pool_drops','capture_errors','clock_failures','kernel_drops','invalid_network_headers','prefix_skipped_bytes','source_snaplen_truncated_records')]
    for path,bad in cases:
        q=copy.deepcopy(positive);t=q
        for k in path[:-1]:t=t[k]
        t[path[-1]]=bad;rejects(check_report,q,expected,True,4)
    rejects(check_report,positive,expected,False,4)
    check_refusal(2,'HOLD: forensic-default engine binding','HOLD: forensic-default');rejects(check_refusal,0,'HOLD: forensic-default engine binding','HOLD: forensic-default');rejects(check_refusal,2,'other','HOLD: forensic-default')
    m={'status':'INCOMPLETE','completion_failures':32,'evidence_retention':{'enabled':False}};check_malformed(1,m);rejects(check_malformed,0,m);rejects(check_malformed,1,{**m,'completion_failures':0})
    p=out/'bad.json';p.write_text('{"a":1,"a":2}');rejects(strict_json,p);p.write_text('{"a":NaN}');rejects(strict_json,p)
    print(f'PASS smoke report checker: 4 positive oracle reports, {len(cases)+7} negative report/refusal/JSON cases; not a native execution')
