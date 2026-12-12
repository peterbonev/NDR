#!/usr/bin/env python3
"""U39: recover and independently verify the U38 matrix from local Git objects."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import types

RUNNER_COMMIT = '036722bb65c2022c496342d098dee557c21b744c'
RUNNER_PATH = 'development/native_recovery/I40U.38/qualify_snapshot.py'
RUNNER_BLOB = 'daa6f875abb507570b49542ca412fbd3d9348730'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def blob_id(data):
    return hashlib.sha1(b'blob ' + str(len(data)).encode('ascii') + b'\0' + data).hexdigest()


def git(repo, *args):
    env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
    return subprocess.check_output(['git', '--no-replace-objects', '-C', str(repo), *args], env=env)


def commit_tree(repo, pin):
    require(len(pin) == 40 and all(c in '0123456789abcdef' for c in pin), 'not a full SHA-1 pin')
    require(git(repo, 'rev-parse', '--verify', pin + '^{commit}').decode().strip() == pin, 'commit mismatch')
    return git(repo, 'rev-parse', '--verify', pin + '^{tree}').decode().strip()


def read_blob(repo, pin, path):
    p = Path(path)
    require(not p.is_absolute() and p.as_posix() == path and '..' not in p.parts and bool(p.parts), 'invalid path')
    rows = git(repo, '--literal-pathspecs', 'ls-tree', '-z', pin, '--', path).split(b'\0')
    require(len(rows) == 2 and not rows[1], 'missing or ambiguous Git entry: ' + path)
    meta, name = rows[0].split(b'\t', 1)
    mode, kind, sha = meta.decode('ascii').split()
    require(name == path.encode('utf-8') and kind == 'blob' and mode in ('100644', '100755'), 'not a regular Git blob: ' + path)
    data = git(repo, 'cat-file', 'blob', sha)
    require(blob_id(data) == sha, 'Git blob mismatch: ' + path)
    return data, {'sha': sha, 'size': len(data)}


def load_runner(repo):
    commit_tree(repo, RUNNER_COMMIT)
    data, record = read_blob(repo, RUNNER_COMMIT, RUNNER_PATH)
    require(record['sha'] == RUNNER_BLOB, 'qualification runner blob mismatch')
    module = types.ModuleType('u38_pinned_runner')
    exec(compile(data, RUNNER_PATH, 'exec'), module.__dict__)
    return module


def inventory(repos, specs):
    require(set(repos) == set(specs), 'repository set mismatch')
    manifest = {'version': 1, 'repositories': {}}
    payload = {}
    for name, (repo_name, pin, paths) in specs.items():
        repo = repos[name]
        tree = commit_tree(repo, pin)
        records = {}
        for path in paths:
            require(path not in records, 'duplicate source path')
            data, record = read_blob(repo, pin, path)
            records[path] = record
            payload[name + '/' + path] = data
        manifest['repositories'][name] = {'repo': repo_name, 'commit': pin, 'tree': tree, 'files': records}
    return manifest, payload


def verify(root, manifest, payload):
    root = Path(root)
    require(root.is_dir() and not root.is_symlink(), 'invalid snapshot root')
    actual = set()
    for path in root.rglob('*'):
        mode = path.lstat().st_mode
        require(not stat.S_ISLNK(mode), 'symlink in snapshot: ' + str(path))
        if not stat.S_ISDIR(mode):
            require(stat.S_ISREG(mode), 'nonregular snapshot entry: ' + str(path))
            actual.add(path.relative_to(root).as_posix())
    require(actual == set(payload) | {'manifest.json'}, 'snapshot file set mismatch')
    require(json.loads((root / 'manifest.json').read_text(encoding='utf-8')) == manifest, 'manifest differs from pinned Git objects')
    for name, data in payload.items():
        require((root / name).read_bytes() == data, 'snapshot differs from pinned Git blob: ' + name)
    return len(payload)


def export(root, manifest, payload):
    root = Path(root).absolute()
    require(not os.path.lexists(root), 'snapshot destination exists')
    require(root.parent.is_dir(), 'destination parent missing')
    temp = Path(tempfile.mkdtemp(prefix='.ndr-u39-', dir=root.parent))
    try:
        for name, data in payload.items():
            path = temp / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        (temp / 'manifest.json').write_text(json.dumps(manifest, indent=2, sort_keys=True) + '\n', encoding='utf-8')
        count = verify(temp, manifest, payload)
        require(not os.path.lexists(root), 'destination appeared during export')
        temp.rename(root)
        return count
    finally:
        if temp.exists():
            shutil.rmtree(temp)


def selftest():
    checks = 0

    def check(ok):
        nonlocal checks
        require(ok, 'selftest assertion failed')
        checks += 1

    def reject(fn):
        nonlocal checks
        try:
            fn()
        except (ValueError, subprocess.CalledProcessError):
            checks += 1
        else:
            raise AssertionError('unexpected acceptance')

    with tempfile.TemporaryDirectory(prefix='ndr-u39-test-') as tmp:
        base = Path(tmp)
        repos, specs = {}, {}
        for name in ('ndr', 'hyperroot'):
            repo = base / name
            repo.mkdir()
            git(repo, 'init', '-q', '--object-format=sha1')
            (repo / 'source.c').write_bytes(b'old\0\xff\n')
            (repo / 'alias').symlink_to('source.c')
            git(repo, 'add', '.')
            git(repo, '-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', 'commit', '-qm', 'pin')
            pin = git(repo, 'rev-parse', 'HEAD').decode().strip()
            (repo / 'source.c').write_bytes(b'new\n')
            git(repo, 'add', '.')
            git(repo, '-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', 'commit', '-qm', 'later')
            repos[name] = repo
            specs[name] = ('test/' + name, pin, ('source.c',))
        manifest, payload = inventory(repos, specs)
        check(len(payload) == 2 and all(v == b'old\0\xff\n' for v in payload.values()))
        root = base / 'snapshot'
        check(export(root, manifest, payload) == 2)
        check(verify(root, manifest, payload) == 2)
        reject(lambda: export(root, manifest, payload))
        repo = repos['ndr']
        pin = specs['ndr'][1]
        reject(lambda: commit_tree(repo, 'HEAD'))
        reject(lambda: read_blob(repo, pin, 'missing'))
        reject(lambda: read_blob(repo, pin, 'alias'))
        reject(lambda: read_blob(repo, pin, '../source.c'))
        source = root / 'ndr/source.c'
        source.write_bytes(b'changed')
        reject(lambda: verify(root, manifest, payload))
        changed = json.loads(json.dumps(manifest))
        changed['repositories']['ndr']['files']['source.c'] = {'sha': blob_id(b'changed'), 'size': 7}
        mf = root / 'manifest.json'
        mf.write_text(json.dumps(changed), encoding='utf-8')
        reject(lambda: verify(root, manifest, payload))
        source.write_bytes(payload['ndr/source.c'])
        mf.write_text(json.dumps(manifest), encoding='utf-8')
        check(verify(root, manifest, payload) == 2)
        (root / 'extra').touch()
        reject(lambda: verify(root, manifest, payload))
        (root / 'extra').unlink()
        source.unlink()
        source.symlink_to(repo / 'source.c')
        reject(lambda: verify(root, manifest, payload))
        source.unlink()
        reject(lambda: verify(root, manifest, payload))
        source.write_bytes(payload['ndr/source.c'])
        changed = json.loads(json.dumps(manifest))
        changed['repositories']['ndr']['tree'] = '0' * 40
        mf.write_text(json.dumps(changed), encoding='utf-8')
        reject(lambda: verify(root, manifest, payload))
        mf.write_text(json.dumps(manifest), encoding='utf-8')
        check(verify(root, manifest, payload) == 2)
        old = os.environ.get('GIT_DIR')
        try:
            os.environ['GIT_DIR'] = '/nonexistent/poisoned'
            check(inventory(repos, specs) == (manifest, payload))
        finally:
            if old is None:
                os.environ.pop('GIT_DIR', None)
            else:
                os.environ['GIT_DIR'] = old
    print(f'U39 local Git recovery selftest PASS: {checks} checks')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('action', choices=('export', 'verify', 'qualify', 'selftest'))
    p.add_argument('snapshot', nargs='?', type=Path)
    p.add_argument('--ndr', type=Path)
    p.add_argument('--hyperroot', type=Path)
    a = p.parse_args()
    if a.action == 'selftest':
        selftest()
        return
    if not a.snapshot or not a.ndr or not a.hyperroot:
        p.error('snapshot, --ndr and --hyperroot are required')
    runner = load_runner(a.ndr)
    manifest, payload = inventory({'ndr': a.ndr, 'hyperroot': a.hyperroot}, runner.SPECS)
    if a.action == 'export':
        print(f'Exported {export(a.snapshot, manifest, payload)} pinned source files', flush=True)
    else:
        print(f'Independently verified {verify(a.snapshot, manifest, payload)} pinned source files', flush=True)
        if a.action == 'qualify':
            runner.qualify(a.snapshot)


if __name__ == '__main__':
    main()
