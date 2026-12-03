from pathlib import Path
import re
for f in ('wheel','sorter'):
 s=Path(f+'_baseline.h').read_text()
 # SC for epoch admission handshake, including active/writer/reader publication.
 s='\n'.join(re.sub(r'memory_order_(?:acq_rel|acquire|release)', 'memory_order_seq_cst', l) if re.search(r'&b->(?:epoch|writers|readers|active)\b',l) else l for l in s.split('\n'))
 if f=='wheel':
  old='if(atomic_load(&b->active) || atomic_load(&b->writers) || atomic_load(&b->readers))'
  new='if(atomic_load(&b->writers) || atomic_load(&b->readers) || atomic_load(&b->active))'
  assert s.count(old)==1
  s=s.replace(old,new)
 Path(f+'_candidate.h').write_text(s)
