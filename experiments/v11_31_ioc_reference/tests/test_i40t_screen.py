import subprocess,sys,tempfile,pathlib,re,hashlib
r=pathlib.Path(__file__).resolve().parents[1];old,new,journal=sys.argv[1:4]
with tempfile.TemporaryDirectory() as td:
 p=r/'evidence-I40I/fixture/mixed.pcap';j=pathlib.Path(td)/'j';subprocess.run([journal,str(j)],check=True); args=[str(p),str(j),'1','64','1048576'];h=hashlib.sha256(j.read_bytes()).digest();o=subprocess.run([old]+args,capture_output=True,check=True).stdout
 for width in range(1,17):
  x=subprocess.run([new]+args+[str(width)],capture_output=True,check=True);assert x.stdout==o;assert int(re.search(rb'calls=(\d+)',x.stderr)[1])==(10+width-1)//width
  assert b'packets=10 skip=1 miss=4 candidate=4 hold=1' in x.stderr
 for width in ('0','17','-1','a'):
  assert subprocess.run([new]+args+[width],capture_output=True).returncode!=0
 assert hashlib.sha256(j.read_bytes()).digest()==h
 print('PASS 16 batch widths produce byte-identical CSV; call conservation and invalid widths checked')
