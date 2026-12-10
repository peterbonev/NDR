import sys,subprocess,pathlib,tempfile,csv,hashlib
r=pathlib.Path(__file__).resolve().parents[1];sys.path.insert(0,str(r/'tools'))
from i40t_run import run
from i40s_metrics import evaluate
exe,journal=sys.argv[1:3]
with tempfile.TemporaryDirectory() as td:
 d=pathlib.Path(td);p=r/'evidence-I40I/fixture/mixed.pcap';j=d/'journal';subprocess.run([journal,str(j)],check=True)
 z=d/'labels';z.write_text('#fields ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto duration label\n15 a 192.0.2.1 443 198.51.100.2 9000 tcp 5 malicious\n')
 reports=[]
 for w in (1,4,8,16):
  out=d/str(w);x=run(exe,p,j,z,1,64,1048576,out,w);assert x['batch_width']==w and x['packets']==10
  base=evaluate(p,out/'predictions.csv',z,1);assert all(x[k]==v for k,v in base.items());reports.append(x['sha256']['predictions'])
 assert len(set(reports))==1
 for w in (0,17):
  try:run(exe,p,j,z,1,64,1048576,d/'invalid',w)
  except ValueError:pass
  else:raise AssertionError('bad width accepted')
 assert not (d/'invalid').exists() and not list(d.glob('.i40t-*'))
 print('PASS indexed cold runner publishes identical verified predictions for widths 1/4/8/16; invalid widths rejected')
