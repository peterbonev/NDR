#!/usr/bin/env python3
"""U40: independently recorded execution of the unchanged U38 native matrix."""
import argparse
import hashlib
import signal
import types
import json
import os
from pathlib import Path
import subprocess
import tempfile

CONFIGS = {
    'gcc': ('gcc', ['-O2']),
    'clang': ('clang', ['-O2']),
    'sanitize': ('clang', ['-O1', '-g', '-fsanitize=address,undefined',
                          '-fno-sanitize-recover=all', '-fno-omit-frame-pointer']),
}
FLAGS = ['-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic']
RECOVERY_COMMIT = 'a3992b1f36bd76cadeeabf10872a69d045df1076'
RECOVERY_BLOB = '4341b0582859fba464627a2b81e7f939d329c76b'
RECOVERY_PATH = 'development/native_recovery/I40U.39/qualify_local_git.py'
SUITES = ('owner', 'U30', 'U31', 'U32', 'U33', 'U36', 'U37_binding', 'U37_granted', 'U38')


def clean_env():
    env = os.environ.copy()
    for key in ('GH_TOKEN', 'GITHUB_TOKEN', 'CPATH', 'C_INCLUDE_PATH',
                'CPLUS_INCLUDE_PATH', 'LIBRARY_PATH', 'COMPILER_PATH', 'GCC_EXEC_PREFIX'):
        env.pop(key, None)
    env.update(ASAN_OPTIONS='detect_leaks=1:halt_on_error=1', UBSAN_OPTIONS='halt_on_error=1')
    return env


def plan(root, runner):
    ndr, hr = root / 'ndr', root / 'hyperroot'
    b = ndr / runner.B
    native = [hr / p for p in runner.NATIVE]
    ledger = hr / runner.LEDGER
    slab = ndr / 'src/engine/ndr_persistent_slab.c'
    identity = hr / 'src/identity/hr_identity_owner.c'
    granted = hr / 'src/foundation/hr_ndr_granted.c'
    common = [ledger, identity, granted] + native
    wrap = '-Wl,--wrap=fdatasync'
    inc = [ndr / 'src/engine', ndr / 'include/index', hr / 'include']
    inc += [b / f'I40U.{stage}' for stage in runner.STAGES]
    tests = {
        'owner': ([hr / runner.OWNER, hr / 'src/foundation/hr_node_backing.c'], [], [hr / 'src/foundation']),
        'U30': ([b / 'I40U.30/test_provenance.c', slab] + native, ['-lcrypto'], []),
        'U31': ([hr / 'tests/c/test_hr_ndr_ledger.c', ledger] + native, [wrap], []),
        'U32': ([b / 'I40U.32/test_ledger_bridge.c', slab, ledger] + native, ['-lcrypto'], []),
        'U33': ([b / 'I40U.33/test_ledger_faults.c', slab, ledger] + native, [wrap, '-lcrypto'], []),
        'U36': ([hr / 'tests/c/test_hr_identity_owner.c', identity], [wrap], []),
        'U37_binding': ([hr / 'tests/c/test_hr_identity_binding.c', identity], [wrap], []),
        'U37_granted': ([hr / 'tests/c/test_hr_ndr_granted.c'] + common, [], []),
        'U38': ([b / 'I40U.38/test_granted_bridge.c', slab] + common, [wrap, '-lcrypto'], []),
    }
    if tuple(tests) != SUITES:
        raise ValueError('suite inventory mismatch')
    return [(label, suite, [cc, *FLAGS, *opt] + ['-I' + str(p) for p in inc + extra]
             + [str(p) for p in sources] + libs)
            for label, (cc, opt) in CONFIGS.items()
            for suite, (sources, libs, extra) in tests.items()]


def command(args, cwd, log, timeout, env):
    with log.open('wb') as out:
        try:
            with subprocess.Popen(args, cwd=cwd, env=env, stdout=out,
                                  stderr=subprocess.STDOUT, start_new_session=True) as proc:
                try:
                    rc = proc.wait(timeout=timeout)
                    result = {'status': 'PASS' if rc == 0 else 'FAIL', 'returncode': rc}
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    proc.wait()
                    result = {'status': 'TIMEOUT', 'returncode': None}
        except OSError as e:
            out.write((str(e) + '\n').encode())
            result = {'status': 'EXEC_ERROR', 'returncode': None}
    result['log_sha256'] = hashlib.sha256(log.read_bytes()).hexdigest()
    return result


def write_report(out, report):
    target = out / 'report.json'
    temp = out / '.report.tmp'
    temp.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    temp.replace(target)


def execute(cases, out, meta, compile_timeout=120, run_timeout=120, final_verify=None):
    out = Path(out).absolute()
    out.mkdir(mode=0o700, parents=False, exist_ok=False)
    keys = [(a, b) for a, b, _ in cases]
    if len(set(keys)) != len(keys) or not cases:
        raise ValueError('empty or duplicate matrix cases')
    report = {'schema': 1, 'metadata': meta, 'expected': len(cases), 'cases': [], 'verdict': 'INCOMPLETE'}
    write_report(out, report)
    env = clean_env()
    for label, suite, cmd in cases:
        name = f'{label}-{suite}'
        case = {'config': label, 'suite': suite, 'status': 'INCOMPLETE'}
        report['cases'].append(case)
        write_report(out, report)
        with tempfile.TemporaryDirectory(prefix='ndr-u40-case-') as tmp:
            cwd = Path(tmp)
            exe = cwd / 'test'
            args = cmd + ['-o', str(exe)]
            case['compile_command'] = args
            case['compile'] = command(args, cwd, out / (name + '.compile.log'), compile_timeout, env)
            if case['compile']['status'] != 'PASS':
                case['status'] = 'COMPILE_' + case['compile']['status']
            else:
                case['run'] = command([str(exe)], cwd, out / (name + '.run.log'), run_timeout, env)
                case['status'] = case['run']['status'] if case['run']['status'] == 'PASS' else 'RUN_' + case['run']['status']
        write_report(out, report)
        print(f'{name}: {case["status"]}', flush=True)
    if final_verify:
        try:
            final_verify()
            report['final_source_verification'] = 'PASS'
        except Exception as e:
            report['final_source_verification'] = 'FAIL'
            report['verification_error'] = str(e)
    report['passed'] = sum(c['status'] == 'PASS' for c in report['cases'])
    report['verdict'] = ('PASS' if report['passed'] == len(cases)
                         and report.get('final_source_verification') != 'FAIL' else 'FAIL')
    write_report(out, report)
    return report


def load_recovery(ndr):
    env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
    data = subprocess.check_output(['git', '--no-replace-objects', '-C', str(ndr), 'show',
                                    RECOVERY_COMMIT + ':' + RECOVERY_PATH], env=env)
    actual = hashlib.sha1(b'blob ' + str(len(data)).encode('ascii') + b'\0' + data).hexdigest()
    if actual != RECOVERY_BLOB:
        raise ValueError('recovery tool blob mismatch')
    module = types.ModuleType('u39_recovery')
    exec(compile(data, RECOVERY_PATH, 'exec'), module.__dict__)
    return module


def qualify(snapshot, out, ndr, hr):
    if Path(snapshot).is_symlink() or Path(out).is_symlink():
        raise ValueError('symlink snapshot or report destination')
    snapshot, out, ndr, hr = (Path(p).resolve() for p in (snapshot, out, ndr, hr))
    if out == snapshot or snapshot in out.parents:
        raise ValueError('report destination must be outside source snapshot')
    recovery = load_recovery(ndr)
    runner = recovery.load_runner(ndr)
    manifest, payload = recovery.inventory({'ndr': ndr, 'hyperroot': hr}, runner.SPECS)
    count = recovery.verify(snapshot, manifest, payload)
    if count != 56:
        raise ValueError('expected 56 pinned source files')
    cases = plan(snapshot, runner)
    if len(cases) != 27:
        raise ValueError('expected 27 native configurations')
    versions = {}
    for cc in ('gcc', 'clang'):
        try:
            versions[cc] = subprocess.check_output([cc, '--version'], env=clean_env(),
                                                   stderr=subprocess.STDOUT, timeout=10).decode(errors='replace')
        except (OSError, subprocess.SubprocessError) as e:
            versions[cc] = str(e)
    meta = {'compiler_versions': versions, 'kind': 'native', 'sources': count, 'pins': {k: v['commit'] for k, v in manifest['repositories'].items()},
            'manifest_sha256': hashlib.sha256((snapshot / 'manifest.json').read_bytes()).hexdigest()}
    return execute(cases, out, meta, final_verify=lambda: recovery.verify(snapshot, manifest, payload))


def selftest():
    with tempfile.TemporaryDirectory(prefix='ndr-u40-selftest-') as tmp:
        base = Path(tmp)
        programs = {
            'ok': 'int main(void){return 0;}\n',
            'bad': 'int main(void){not_valid;}\n',
            'nonzero': 'int main(void){return 7;}\n',
            'timeout': 'int main(void){for(;;){} return 0;}\n',
            'overflow': '#include <limits.h>\nint main(void){volatile int x=INT_MAX;return x+1;}\n',
        }
        for name, code in programs.items():
            (base / (name + '.c')).write_text(code, encoding='utf-8')
        cases = [(label, name, [cc, *FLAGS, *opt, str(base / (name + '.c'))])
                 for label, (cc, opt) in CONFIGS.items() for name in ('ok', 'bad', 'nonzero')]
        cases += [('gcc', 'timeout', ['gcc', *FLAGS, '-O2', str(base / 'timeout.c')]),
                  ('sanitize', 'overflow', ['clang', *FLAGS, *CONFIGS['sanitize'][1], str(base / 'overflow.c')]),
                  ('missing', 'tool', ['ndr-nonexistent-compiler'])]
        out = base / 'evidence'
        r = execute(cases, out, {'kind': 'selftest'}, run_timeout=1)
        assert r['verdict'] == 'FAIL' and r['expected'] == 12 and r['passed'] == 3
        expected = {'ok': 'PASS', 'bad': 'COMPILE_FAIL', 'nonzero': 'RUN_FAIL', 'timeout': 'RUN_TIMEOUT',
                    'overflow': 'RUN_FAIL', 'tool': 'COMPILE_EXEC_ERROR'}
        for case in r['cases']:
            assert case['status'] == expected[case['suite']]
            for phase in ('compile', 'run'):
                if phase in case:
                    log = out / f'{case["config"]}-{case["suite"]}.{phase}.log'
                    assert hashlib.sha256(log.read_bytes()).hexdigest() == case[phase]['log_sha256']
        assert json.loads((out / 'report.json').read_text()) == r
        good = cases[:1]
        r = execute(good, base / 'good', {'kind': 'selftest'}, final_verify=lambda: True)
        assert r['verdict'] == 'PASS' and r['final_source_verification'] == 'PASS'
        def reject():
            raise ValueError('changed source')
        r = execute(good, base / 'changed', {'kind': 'selftest'}, final_verify=reject)
        assert r['passed'] == 1 and r['verdict'] == 'FAIL' and r['final_source_verification'] == 'FAIL'
        print('U40 runner selftest PASS: 14 executed configurations (including expected negative outcomes)')


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('action', choices=('selftest', 'qualify'))
    p.add_argument('--snapshot')
    p.add_argument('--out')
    p.add_argument('--ndr')
    p.add_argument('--hyperroot')
    a = p.parse_args()
    if a.action == 'selftest':
        selftest()
    elif not all((a.snapshot, a.out, a.ndr, a.hyperroot)):
        p.error('qualify requires --snapshot --out --ndr --hyperroot')
    else:
        result = qualify(a.snapshot, a.out, a.ndr, a.hyperroot)
        print(f'{result["passed"]}/{result["expected"]} native configurations: {result["verdict"]}')
        raise SystemExit(0 if result['verdict'] == 'PASS' else 1)
