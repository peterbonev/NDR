import struct,sys,pathlib
root=pathlib.Path(sys.argv[1]); sparse=int(sys.argv[2]); orig=(root/'mixed.pcap').read_bytes(); p=24; frames=[]
while p<len(orig):
 s,u,c,w=struct.unpack_from('<IIII',orig,p);p+=16;frames.append((s,c,w,orig[p:p+c]));p+=c
rows=[(s+(30*j if sparse else 0),c,w,b) for j in range(500) for s,c,w,b in frames]
high=max(x[0] for x in rows)
rows += [(high-11,*frames[0][1:]),(high-16,*frames[1][1:])]
for source in range(4):
 with (root/f'source{source}.cap').open('wb') as f:
  if source%2==0:
   f.write(orig[:24]);
   for s,c,w,b in rows:f.write(struct.pack('<IIII',s,0,c,w)+b)
  else:
   def block(t,b):
    n=len(b)+12;f.write(struct.pack('<II',t,n)+b+struct.pack('<I',n))
   block(0x0a0d0d0a,struct.pack('<IHHQ',0x1a2b3c4d,1,0,2**64-1));block(1,struct.pack('<HHI',1,0,65535))
   for s,c,w,b in rows:
    ticks=s*1000000;block(6,struct.pack('<IIIII',0,ticks>>32,ticks&0xffffffff,c,w)+b+b'\0'*((-c)%4))
