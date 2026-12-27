"""Check the compiler's native process/Git prerequisites before recompiling."""
import json
import os
from pathlib import Path
import re
import resource
import signal
import subprocess
import tempfile
import time


def process_identity(pid):
    root = Path('/proc') / str(pid)
    result = {'pid': pid}
    for name in ('attr/current', 'attr/apparmor/current'):
        try:
            result[name] = (root / name).read_text()[:512].strip()
        except OSError as error:
            result[name] = {'errno': error.errno}
    try:
        result['identity'] = [line for line in (root / 'status').read_text().splitlines()
                              if line.startswith(('Uid:', 'Gid:', 'NoNewPrivs:', 'Seccomp:'))]
    except OSError as error:
        result['identity'] = {'errno': error.errno}
    return result


def require_compiler_identity(value, profile):
    if re.fullmatch(r'symbi-tolaria-[1-9][0-9]{0,19}-[1-9][0-9]{0,19}', profile) is None:
        raise ValueError('Unexpected compiler profile identity')
    labels = {profile + ' (enforce)', *(stack + mode
              for stack in (profile + '//&crun', 'crun//&' + profile)
              for mode in (' (enforce)', ' (mixed)'))}
    if value.get('attr/current') not in labels:
        raise ValueError('Native compiler process left its expected AppArmor profile')
    fields = dict(line.split(':', 1) for line in value['identity'])
    if (fields.get('Uid', '').split() != ['10001'] * 4
            or fields.get('Gid', '').split() != ['10001'] * 4
            or fields.get('NoNewPrivs', '').strip() != '1'
            or fields.get('Seccomp', '').strip() != '2'):
        raise ValueError('Native compiler process changed its privilege boundary')


def check_processes():
    child = subprocess.Popen(['sh', '-c', 'echo ready; exec sleep 30'],
                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, start_new_session=True)
    try:
        # The outer diagnostic deadline bounds this read as well.
        if child.stdout.readline() != b'ready\n':
            raise ValueError('Compiler shell did not reach its process fixture')
        time.sleep(0.1)
        if child.poll() is not None:
            raise ValueError('Compiler sleep fixture exited prematurely')
        identities = {'parent': process_identity(os.getpid()), 'child': process_identity(child.pid)}
        print(json.dumps(identities), flush=True)
        if 'SYMBI_COMPILER_PROFILE' in os.environ:
            for value in identities.values():
                require_compiler_identity(value, os.environ['SYMBI_COMPILER_PROFILE'])
        child.kill()
        if child.wait(timeout=5) != -signal.SIGKILL:
            raise ValueError('Compiler process cancellation did not produce SIGKILL')
    finally:
        if child.returncode is None:
            os.killpg(child.pid, signal.SIGKILL)
        child.wait(timeout=5)
        child.stdout.close()
        child.stderr.close()


def check_git(root):
    def git(directory, *args, expected=0):
        print(json.dumps({'git': list(args)}), flush=True)
        result = subprocess.run(['git', '-c', 'core.quotePath=false', '-c', 'protocol.ext.allow=never',
                                 '-c', 'protocol.file.allow=user', '-c', 'core.fsmonitor=false',
                                 '-C', str(directory), *args],
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=15)
        if result.returncode != expected:
            raise ValueError(f'Git fixture exited {result.returncode}: {result.stderr[:4096]!r}')
        return result.stdout
    bare, vault = root / 'bare', root / 'vault'
    bare.mkdir(); vault.mkdir()
    git(bare, 'init', '--bare', '--initial-branch=main')
    git(vault, 'clone', str(bare), '.')
    git(vault, 'config', 'user.name', 'Build fixture')
    git(vault, 'config', 'user.email', 'fixture@example.invalid')
    (vault / 'note.md').write_text('# Local fixture\n')
    git(vault, 'add', 'note.md')
    git(vault, 'commit', '-m', 'fixture')
    git(vault, 'push', 'origin', 'HEAD:refs/heads/main')
    git(vault, 'checkout', '-b', 'local-only')
    git(vault, 'fetch', '--quiet')
    git(vault, 'config', '--get', 'branch.local-only.remote', expected=1)


def main():
    if not Path('/run/.containerenv').is_file() or os.getuid() != 10001:
        raise SystemExit('Use the disposable unprivileged compiler')
    if not os.environ.get('SYMBI_COMPILER_PROFILE'):
        raise ValueError('Native compiler profile was not selected')
    memory = dict(line.split(':', 1) for line in Path('/proc/meminfo').read_text().splitlines())
    print(json.dumps({'allocation_environment': {
        'kernel': os.uname().release,
        'rlimits': {name: resource.getrlimit(getattr(resource, 'RLIMIT_' + name))
                    for name in ('AS', 'DATA', 'STACK', 'NPROC', 'NOFILE')},
        'memory': {name: memory[name].strip() for name in
                   ('MemAvailable', 'CommitLimit', 'Committed_AS')},
        'vm': {name: (Path('/proc/sys/vm') / name).read_text().strip()
               for name in ('max_map_count', 'overcommit_memory', 'overcommit_ratio')},
    }}), flush=True)
    check_processes()
    with tempfile.TemporaryDirectory(prefix='tolaria-native-') as directory:
        check_git(Path(directory))
    print(json.dumps({'passed': True, 'scope': 'Native process and local Git prerequisites only'}))


if __name__ == '__main__':
    main()
