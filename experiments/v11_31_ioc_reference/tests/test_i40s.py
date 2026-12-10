#!/usr/bin/env python3
import csv, subprocess, sys, tempfile, struct, pathlib, hashlib, json
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'tools'))
from i40s_metrics import evaluate
from i40s_run import run as publish_run
root=pathlib.Path(__file__).resolve().parents[1]
exe,journal=sys.argv[1:3]
with tempfile.TemporaryDirectory() as td:
 d=pathlib.Path(td);p=d/'fixture.pcap';p.write_bytes((root/'evidence-I40I/fixture/mixed.pcap').read_bytes());j=d/'journal.bin';subprocess.run([journal,str(j)],check=True)
 digest=hashlib.sha256(p.read_bytes()).digest();jd=hashlib.sha256(j.read_bytes()).digest()
 def run(path,out,ok=True):
  with out.open('wb') as f:r=subprocess.run([exe,str(path),str(j),'1','64','1048576'],stdout=f,stderr=subprocess.PIPE)
  assert (r.returncode==0)==ok,(r.returncode,r.stderr)
  return r.stderr.decode()
 pred=d/'pred.csv';print(run(p,pred).strip());rows=list(csv.DictReader(pred.open()));assert [r['status'] for r in rows]==['candidate','candidate','candidate','miss','miss','candidate','miss','miss','hold','skip']
 # Independent fixture ground truth: deliberately not equal to candidate decisions.
 labels=d/'zeek.log';header='#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tduration\ttunnel_parents   label   detailed-label\n'
 lines=['15 a 192.0.2.1 443 198.51.100.2 9000 tcp 5 - malicious test','15 b 192.0.2.1 443 198.51.100.2 9000 udp 0 - benign -','15 c 2001:db8::1 9000 2001:db8::2 443 tcp 0 - malicious test','15 d 192.0.2.9 443 198.51.100.2 9000 tcp 0 - benign -','15 f 192.0.2.8 443 198.51.100.2 9000 tcp 0 - malicious test','15 g 2001:db8::9 443 2001:db8::2 9000 tcp 0 - benign -']
 labels.write_text(header+'\n'.join(lines)+'\n');r=evaluate(p,pred,labels,1);print(json.dumps(r,sort_keys=True))
 assert r['packet']['counts']=={'tp':3,'fp':1,'tn':2,'fn':1,'unknown_label':3};assert r['packet']['recall_including_abstentions']==.75
 assert r['flow_windows_seconds']['1']['counts']=={'tp':3,'fp':1,'tn':2,'fn':1};assert r['flow_windows_seconds']['5']['counts']=={'tp':3,'fp':1,'tn':2,'fn':1};assert r['flow_windows_seconds']['60']['counts']=={'tp':3,'fp':1,'tn':2}
 # Multiple overlapping flow intervals, including same label, never guess.
 labels.write_text(header+'\n'.join(lines+['15 a2 192.0.2.1 443 198.51.100.2 9000 tcp 5 - malicious test'])+'\n');assert evaluate(p,pred,labels,1)['unmatched_reasons']['ambiguous']==2
 labels.write_text(header+'\n'.join(lines)+'\n')
 for name,change in [('missing',lambda x:x[:-1]),('duplicate',lambda x:x+[x[-1]]),('offset',lambda x:[{**x[0],'frame_offset':'41'}]+x[1:]),('generation',lambda x:[{**x[0],'generation':'2'}]+x[1:])]:
  out=d/(name+'.csv');
  with out.open('w') as f:w=csv.DictWriter(f,fieldnames=rows[0]);w.writeheader();w.writerows(change(rows))
  try:evaluate(p,out,labels,1)
  except ValueError:pass
  else:raise AssertionError(name)
 # Four endian/time encodings with equivalent timestamps; reject every torn final record suffix.
 data=p.read_bytes();pos=24;frames=[]
 while pos<len(data):
  t,sub,cap,wire=struct.unpack_from('<IIII',data,pos);frames.append((t,sub,cap,wire,data[pos+16:pos+16+cap]));pos+=16+cap
 for order,nano in [('<',False),('>',False),('<',True),('>',True)]:
  q=d/'variant.pcap';q.write_bytes(struct.pack(order+'IHHIIII',0xa1b23c4d if nano else 0xa1b2c3d4,2,4,0,0,65535,1)+b''.join(struct.pack(order+'IIII',t,sub*(1000 if nano else 1),cap,wire)+b for t,sub,cap,wire,b in frames));o=d/'variant.csv';run(q,o);assert o.read_bytes()==pred.read_bytes();assert evaluate(q,o,labels,1)['packet']['counts']==r['packet']['counts']
 for cut in range(1,16+len(frames[-1][-1])):
  q=d/'torn.pcap';q.write_bytes(data[:-cut]);run(q,d/'torn.csv',False)
 # Hold is not a negative prediction, and a successful run is published only after validation.
 held=d/'held.csv'
 with held.open('w') as f:
  writer=csv.DictWriter(f,fieldnames=rows[0]);writer.writeheader();writer.writerows([{**rows[0],'status':'hold'}]+rows[1:])
 h=evaluate(p,held,labels,1)['packet'];assert h['counts']['positive_hold']==1 and h['recall_including_abstentions']==.5 and h['coverage']==6/7
 receipt=publish_run(exe,p,j,labels,1,64,1048576,d/'published');assert receipt['packet']['counts']==r['packet']['counts']
 try:publish_run(exe,p,j,labels,1,64,1048576,d/'published')
 except ValueError:pass
 else:raise AssertionError('overwritten prior run')
 try:publish_run(exe,d/'torn.pcap',j,labels,1,64,1048576,d/'invalid')
 except subprocess.CalledProcessError:pass
 else:raise AssertionError('published torn input')
 assert not (d/'invalid').exists() and not list(d.glob('.i40s-*'))
 assert hashlib.sha256(p.read_bytes()).digest()==digest and hashlib.sha256(j.read_bytes()).digest()==jd
 print('PASS 4 classic PCAP encodings, 57 torn suffixes, 4 conservation faults, label ambiguity, abstention accounting, successful and failed run publication, 1/5/60s window oracle; original capture and journal unchanged')
