#!/usr/bin/env python3
"""Synthetic materializer boundaries, not actual engine compilation."""
import copy
from pathlib import Path
import tempfile
from materialize_engine_v1129r2 import blob,materialize

def main():
    with tempfile.TemporaryDirectory() as td:
        w=Path(td);root=w/'src';root.mkdir();p=root/'a.c';p.write_bytes(b'old\n')
        extra=root/'extra.h';extra.write_bytes(b'extra\n')
        pins={'extra.h':blob(extra.read_bytes())}
        manifest=(blob(p.read_bytes())+'  a.c\n').encode()
        overlay={'files':[{'path':'a.c','base_blob':blob(b'old\n'),'result_blob':blob(b'new\n'),'replacements':[['old','new']]}]}
        assert materialize(root,w/'ok',manifest,overlay,pins)==(2,1)
        assert (w/'ok/a.c').read_bytes()==b'new\n' and p.read_bytes()==b'old\n'
        def reject(name,fn):
            try:fn()
            except (ValueError,OSError):pass
            else:raise AssertionError(name)
            assert not (w/name).exists()
        p.write_bytes(b'changed\n');reject('changed',lambda:materialize(root,w/'changed',manifest,overlay,pins));p.write_bytes(b'old\n')
        for name,key,value in [('anchor','replacements',[['missing','new']]),('result','result_blob','0'*40),('base','base_blob','0'*40)]:
            bad=copy.deepcopy(overlay);bad['files'][0][key]=value
            reject(name,lambda:materialize(root,w/name,manifest,bad,pins))
        p.unlink();p.symlink_to(extra);reject('link',lambda:materialize(root,w/'link',manifest,overlay,pins));p.unlink();p.write_bytes(b'old\n')
        reject('traversal',lambda:materialize(root,w/'traversal',manifest,overlay,{'../outside':pins['extra.h']}))
        try:materialize(root,w/'ok',manifest,overlay,pins)
        except ValueError:pass
        else:raise AssertionError('reuse')
        assert (w/'ok/a.c').read_bytes()==b'new\n'
    print('PASS synthetic overlay: exact transformation, changed input, missing anchor, wrong result, wrong base, symlink, traversal, output reuse rejected')
if __name__=='__main__':main()
