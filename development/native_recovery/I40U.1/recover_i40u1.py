#!/usr/bin/env python3
"""Recover the pinned NDR I40U native build inputs; no network access required.
Default is source verification/extraction only. --smoke runs the local I40U
synthetic native qualification; neither mode authorizes P2 or live capture.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import stat
import subprocess
import sys
import zipfile

BASE = 'db98aaf64457943e739ce096aaefcd7d33f17c56'
BUNDLE = 'e81515cd9a3bb3ee87cba9557d90d9a106e04d6d'
NATIVE_TREE = 'fdf65170639b11843def39f89a0690c4bb086288'
REFERENCE_TREE = '7dcf3d5f1faaec695f53efc10f134a946ff21c8a'
REFERENCE_BLOB = 'aa183d149b7484e728772d74af3b85dfc18c3b9d'
NATIVE = 'experiments/v11_30_vlan5zs_engine/src/'
REFERENCE = 'experiments/v11_31_ioc_reference/'
ARCHIVE = 'development/ioc_stages/V11.31I40U-p2-audit-native-retention-candidate.zip'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def git_object(kind, data):
    return hashlib.sha1(f'{kind} {len(data)}\0'.encode() + data).hexdigest()


def checked_entries(raw, max_files=1000, max_total=64 << 20):
    """Reject noncanonical names, duplicates, special files and oversized ZIPs."""
    result = {}
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        entries = z.infolist()
        require(len(entries) <= max_files, 'too many ZIP entries')
        require(sum(i.file_size for i in entries) <= max_total, 'ZIP size limit')
        seen = set()
        for i in entries:
            name = i.filename.rstrip('/') if i.is_dir() else i.filename
            p = PurePosixPath(name)
            require(name and not p.is_absolute() and '\\' not in name and
                    ':' not in name and '\x00' not in i.orig_filename and
                    all(x not in ('', '.', '..') for x in name.split('/')),
                    'unsafe ZIP path: ' + name)
            require(name not in seen, 'duplicate ZIP entry: ' + name)
            seen.add(name)
            mode = i.external_attr >> 16
            typ = stat.S_IFMT(mode)
            require(typ in (0, stat.S_IFDIR if i.is_dir() else stat.S_IFREG),
                    'nonregular ZIP entry: ' + name)
            require(not (i.flag_bits & 1), 'encrypted ZIP entry')
            if i.is_dir():
                continue
            data = z.read(i)
            require(len(data) == i.file_size, 'ZIP length mismatch')
            result[name] = ('100755' if mode & 0o111 else '100644', data)
    for name in result:
        require(not any(str(p) in result for p in PurePosixPath(name).parents
                        if str(p) != '.'), 'file/directory collision')
    return result


def git_tree(entries):
    """Compute canonical Git tree identity without a Git executable."""
    root = {}
    for path, (mode, data) in entries.items():
        parts = path.split('/')
        node = root
        for component in parts[:-1]:
            node = node.setdefault(component, {})
            require(isinstance(node, dict), 'tree path collision')
        require(parts[-1] not in node, 'tree duplicate')
        node[parts[-1]] = (mode, git_object('blob', data))
    def recurse(node):
        body = []
        for name, value in sorted(node.items(), key=lambda x:
                x[0].encode('utf-8') + (b'/' if isinstance(x[1], dict) else b'')):
            if isinstance(value, dict):
                mode, digest = '40000', recurse(value)
            else:
                mode, digest = value
            body.append(mode.encode() + b' ' + name.encode('utf-8') + b'\0' + bytes.fromhex(digest))
        return git_object('tree', b''.join(body))
    return recurse(root)


def reference_entries(raw):
    require(git_object('blob', raw) == REFERENCE_BLOB, 'wrong reference archive')
    packed = checked_entries(raw)
    prefix = 'V11.31I40U/'
    require(len(packed) == 237 and all(p.startswith(prefix) for p in packed),
            'reference archive membership')
    entries = {p[len(prefix):]: v for p, v in packed.items()}
    require(git_tree(entries) == REFERENCE_TREE, 'reference tree mismatch')
    sums = entries['SHA256SUMS'][1].decode('utf-8').splitlines()
    covered = set()
    for row in sums:
        digest, name = row.split('  ', 1)
        require(name.startswith('./'), 'reference manifest path')
        name = name[2:]
        require(name not in covered and name in entries and name != 'SHA256SUMS', 'reference manifest membership')
        require(hashlib.sha256(entries[name][1]).hexdigest() == digest, 'reference SHA256 mismatch: '+name)
        covered.add(name)
    require(covered == set(entries)-{'SHA256SUMS'}, 'reference manifest coverage')
    return entries


def verify(raw):
    require(git_object('blob', raw) == BUNDLE, 'wrong pinned native recovery ZIP')
    files = checked_entries(raw)
    m = json.loads(files['SOURCE_MANIFEST.json'][1])
    require(m['schema'] == 'NDR_NATIVE_RECOVERY_V1' and m['baseline'] == BASE and
            m['native_tree'] == NATIVE_TREE and m['reference_tree'] == REFERENCE_TREE,
            'recovery manifest identity')
    records = m['files']
    require(len(records)==59 and len(files)==61, 'recovery count')
    expected = {r['path']:r for r in records}
    require(len(expected)==59 and set(files)==set(expected)|{'SOURCE_MANIFEST.json','RECOVERY_README.txt'}, 'recovery membership')
    for p,r in expected.items():
        mode,data = files[p]
        require(mode==r['mode'] and len(data)==r['bytes'] and git_object('blob',data)==r['git_blob'], 'blob mismatch: '+p)
    native = {p[len(NATIVE):]:v for p,v in files.items() if p.startswith(NATIVE)}
    require(len(native)==58 and set(expected)=={NATIVE+p for p in native}|{ARCHIVE},'native source membership')
    require(git_tree(native)==NATIVE_TREE, 'native tree mismatch')
    ref = reference_entries(files[ARCHIVE][1])
    return {**{NATIVE+p:v for p,v in native.items()}, **{REFERENCE+p:v for p,v in ref.items()}}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('bundle',type=Path)
    p.add_argument('output',type=Path,help='new directory, must not exist')
    p.add_argument('--smoke',action='store_true')
    a=p.parse_args()
    try:
        files=verify(a.bundle.read_bytes())
        out=a.output.absolute();out.mkdir(exist_ok=False)
        for name,(mode,data) in files.items():
            dst=out/name;dst.parent.mkdir(parents=True,exist_ok=True)
            with dst.open('xb') as f:f.write(data)
            dst.chmod(int(mode[-3:],8))
        print(f'PASS source recovery: {len(files)} verified files; P2 HOLD',flush=True)
        if a.smoke:
            rc=subprocess.run([sys.executable,str(out/REFERENCE/'tools/i40u_native_smoke.py'),str(out),str(out/'native-smoke')]).returncode
            return rc
    except (OSError,ValueError,KeyError,TypeError,zipfile.BadZipFile) as e:
        print('HOLD: '+str(e),file=sys.stderr);return 2
    return 0


if __name__=='__main__':
    sys.exit(main())
