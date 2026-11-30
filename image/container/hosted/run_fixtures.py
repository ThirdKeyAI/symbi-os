#!/usr/bin/env python3
"""Run complete Docker/gVisor fixtures as one dedicated non-root identity."""
import argparse
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

from inputs import digest


# Upstream deliberately limits no_read_root/no_write_root to native/VM backends.
# The full container file driver therefore has nine cases, not eleven.
CASES = {
    'test-filesystem-grants.py': ['granted', 'undeclared', 'parser', 'oversize', 'existing',
                                 'symlink', 'nested', 'descendant', 'substitution'],
    'test-source-broker.py': ['read', 'list', 'grep', 'traversal', 'symlink', 'hardlink', 'no_ceiling', 'denied', 'scratch'],
    'test-git-source.py': ['log', 'staged', 'diff', 'status', 'sha256', 'snapshot', 'denied',
                         'alternates', 'pointer', 'oversize', 'extension', 'capacity', 'prepare_crash', 'crash'],
}


def require(condition, message):
    """Keep every fixture acceptance gate active under optimized Python."""
    if not condition:
        raise ValueError(message)


def runtimes(value):
    result = []
    if isinstance(value, dict):
        if 'id' in value and 'runtime' in value:
            result.append(value['runtime'])
        for child in value.values():
            result.extend(runtimes(child))
    elif isinstance(value, list):
        for child in value:
            result.extend(runtimes(child))
    return result


def validate_runner(setup):
    """Bind this process to the exact root-staged two-module runner."""
    runner = setup.get('fixture_runner') if isinstance(setup, dict) else None
    files = runner.get('files') if isinstance(runner, dict) else None
    root = Path(__file__).resolve(strict=True).parent
    if (not isinstance(files, dict)
            or set(files) != {'inputs.py', 'run_fixtures.py'}
            or runner.get('directory') != str(root)):
        raise ValueError('fixture runner binding is incomplete')
    directory = root.lstat()
    if (root.is_symlink() or not stat.S_ISDIR(directory.st_mode)
            or directory.st_uid != 0 or directory.st_gid != os.getgid()
            or stat.S_IMODE(directory.st_mode) != 0o550
            or {entry.name for entry in root.iterdir()} != set(files)):
        raise ValueError('fixture runner directory changed')
    for name, binding in files.items():
        path = root / name
        info = path.lstat()
        if (not isinstance(binding, dict)
                or set(binding) != {'bytes', 'sha256'}
                or type(binding.get('bytes')) is not int
                or binding['bytes'] <= 0
                or not isinstance(binding.get('sha256'), str)
                or re.fullmatch(r'[a-f0-9]{64}', binding['sha256']) is None
                or path.is_symlink() or not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1 or info.st_uid != 0
                or info.st_gid != os.getgid()
                or stat.S_IMODE(info.st_mode) != 0o440
                or info.st_size != binding['bytes']
                or digest(path) != binding['sha256']):
            raise ValueError('fixture runner file changed')
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if os.getuid() == 0 or os.environ.get('GITHUB_ACTIONS') != 'true' or os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted':
        raise SystemExit('Run as the disposable hosted test account')
    work = args.work.resolve(strict=True)
    setup = json.loads((work / 'public/setup.json').read_text())
    runner_files = validate_runner(setup)
    source, binary = work / 'source', work / 'bin/symbi'
    image_id, runsc = setup['image_id'], setup['runsc']
    fixture_source = setup['fixture_source']
    require(setup['fixture_commit'] == fixture_source['revision'],
            'fixture source revision changed')
    require(set(CASES) == set(fixture_source['drivers']),
            'fixture driver inventory changed')
    binary_hash = digest(binary)
    require(binary_hash == setup['binary_sha256'],
            'fixture runtime binary changed')
    result = {'passed': False, 'qualified': False, 'runs': [], 'source_revision': setup['source_revision'],
              'fixture_commit': setup['fixture_commit'], 'patch_sha256': setup['patch_sha256'],
              'fixture_source': fixture_source,
              'fixture_source_lock_sha256': setup['fixture_source_lock_sha256'],
              'runner_files': runner_files,
              'binary_sha256': binary_hash, 'image_id': image_id,
              'scope': ('Hosted Ubuntu container tool-worker fixtures under '
                        'Docker-socket root-equivalent authority on one disposable '
                        'host; no Fedora, managed-CLI or escape-suite qualification')}
    evidence = args.output.resolve(strict=True)
    require(evidence.is_dir() and not evidence.is_symlink(),
            'fixture output is not one direct directory')
    require(evidence.parent == work and evidence.name == 'fixture-output',
            'fixture output escaped the run-bound work directory')
    env = {'PATH': '/usr/bin:/bin', 'HOME': str(work / 'private/home'), 'LANG': 'C.UTF-8',
           'DOCKER_HOST': 'unix:///var/run/docker.sock', 'DOCKER_CONFIG': str(work / 'private/docker-client'),
           'PYTHONDONTWRITEBYTECODE': '1', 'TMPDIR': setup['fixture_tmp']}

    def docker(*args):
        return subprocess.check_output(['docker', *args], env=env, text=True, timeout=30).strip()

    def save():
        (evidence / 'result.json').write_text(json.dumps(result, indent=2) + '\n')

    require(not docker('ps', '-aq'),
            'fixture runner inherited a live Docker container')
    require(docker('image', 'inspect', image_id, '--format', '{{.Id}}')
            == image_id, 'fixture image identity changed')
    require(docker('info', '--format', '{{.DefaultRuntime}}') == 'runc',
            'fixture Docker default runtime changed')
    runtime_inventory = json.loads(
        docker('info', '--format', '{{json .Runtimes}}'))
    require(isinstance(runtime_inventory, dict)
            and isinstance(runtime_inventory.get('runsc'), dict)
            and runtime_inventory['runsc'].get('path') == runsc,
            'fixture runsc registration changed')
    try:
        for backend in ('docker', 'gvisor'):
            for driver, expected in CASES.items():
                stem = backend + '-' + Path(driver).stem
                report_path, log_path = evidence / (stem + '.json'), evidence / (stem + '.log')
                driver_hash = digest(source / 'scripts' / driver)
                require(driver_hash == fixture_source['drivers'][driver],
                        'fixture driver changed: ' + driver)
                command = ['python3', '-B', 'scripts/' + driver, '--binary', str(binary),
                           '--image', image_id, '--report', str(report_path)]
                if backend == 'gvisor':
                    command += ['--gvisor', '--runsc-binary', runsc]
                row = {'backend': backend, 'driver': driver, 'command': command, 'passed': False}
                result['runs'].append(row)
                save()
                started = time.monotonic()
                with log_path.open('w') as log:
                    completed = subprocess.run(['/usr/bin/timeout', '--signal=TERM', '--kill-after=30s',
                                                '30m', *command], cwd=source, env=env, stdout=log, stderr=subprocess.STDOUT)
                row.update(exit_code=completed.returncode, elapsed_seconds=time.monotonic() - started,
                           log_sha256=digest(log_path), remaining_containers=docker('ps', '-aq').split())
                try:
                    report = json.loads(report_path.read_text())
                    row['report_sha256'] = digest(report_path)
                    require(completed.returncode == 0
                            and report.get('passed') is True,
                            'fixture driver did not pass')
                    require(report.get('backend') == backend
                            and report.get('binary_sha256') == binary_hash,
                            'fixture backend or binary binding changed')
                    require(report.get('image') == image_id
                            and report.get('driver_sha256') == driver_hash,
                            'fixture image or driver binding changed')
                    cases = report.get('cases')
                    require(isinstance(cases, list)
                            and all(isinstance(case, dict) for case in cases)
                            and [case.get('name') for case in cases] == expected,
                            'fixture case inventory changed')
                    require(all(case.get('passed') is True for case in cases),
                            'one or more fixture cases failed')
                    require(report.get('remaining_workers') == []
                            and report.get('remaining_leases') == [],
                            'fixture report retained workers or leases')
                    observed = runtimes(report['cases'])
                    require(observed and set(observed)
                            == {'runsc' if backend == 'gvisor' else 'runc'},
                            'fixture report observed the wrong runtime')
                    row['observed_runtimes'] = sorted(set(observed))
                    row['passed'] = True
                except Exception as error:
                    row['validation_error'] = type(error).__name__ + ': ' + str(error)
                save()
                require(not row['remaining_containers'],
                        'retain and inspect leftover workers before continuing')
                require(docker('info', '--format', '{{.DefaultRuntime}}')
                        == 'runc', 'fixture Docker default runtime changed')
        require(digest(binary) == binary_hash,
                'fixture runtime binary changed during execution')
        result['passed'] = len(result['runs']) == 6 and all(row['passed'] for row in result['runs'])
    finally:
        save()
    sys.exit(0 if result['passed'] else 1)


if __name__ == '__main__':
    main()
