"""Build only the pinned Hyprland dialog in the offline disposable container."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import time


PREFIX = Path('/usr/lib/symbi/guiutils')
PORTAL = Path('/usr/lib/symbi/portal')
COMPOSITOR = Path('/usr/lib/symbi/hyprland')


def main():
    if os.getuid() != 10001 or not Path('/run/.containerenv').exists():
        raise SystemExit('Hyprland dialog compilation requires the unprivileged disposable build account')
    from bounded_process import run_bounded
    from inputs import require_source_tree
    inputs, output = Path('/inputs'), Path('/output')
    evidence = output / 'evidence'
    pins = json.loads((inputs / 'source-inputs.json').read_text())
    component = pins['component']
    source = output / 'source'
    shutil.copytree(inputs / 'source', source, symlinks=True)
    prefix = output / 'guiutils'
    record = {
        'passed': False, 'os_qualified': False, 'checks': [],
        'source_revision': component['revision'], 'version': component['version'],
        'target': 'hyprland-dialog',
        'scope': 'Offline target-only Release build and --help probe; no desktop or OS qualification',
    }

    def save():
        (evidence / 'compile.json').write_text(json.dumps(record, indent=2) + '\n')

    def run(name, command, timeout=300):
        record['active_check'] = {'name': name, 'command': command}
        save()
        started = time.monotonic()
        result = run_bounded(command, evidence / (name + '-stdout.log'),
                             evidence / (name + '-stderr.log'), timeout=timeout,
                             max_bytes=1024 ** 2)
        record['checks'].append({
            'name': name, 'command': command, 'exit_code': result.returncode,
            'elapsed_seconds': time.monotonic() - started,
        })
        del record['active_check']
        save()
        result.check_returncode()
        return result

    try:
        revision = run('source-revision', [
            'git', '-c', 'core.hooksPath=/dev/null', '-c', 'credential.helper=',
            '-c', 'protocol.allow=never', '-C', str(source), 'rev-parse', 'HEAD',
        ]).stdout.strip()
        require_source_tree(source, component, revision)
        run('required-providers', [
            'pkg-config', '--exists', 'hyprlang >= 0.6.0', 'hyprutils >= 0.10.2',
            'hyprtoolkit >= 0.4.0', 'pixman-1', 'xkbcommon', 'libdrm',
        ])
        build = output / 'build'
        common = [
            '-G', 'Ninja', '-DCMAKE_BUILD_TYPE=Release',
            '-DCMAKE_PREFIX_PATH=' + str(PORTAL) + ';' + str(COMPOSITOR),
            '-DCMAKE_BUILD_RPATH=' + str(PORTAL / 'lib') + ';' + str(COMPOSITOR / 'lib'),
            '-DCMAKE_CXX_FLAGS_RELEASE=-O3 -DNDEBUG -g0',
            '-DFETCHCONTENT_FULLY_DISCONNECTED=ON',
            '-DFETCHCONTENT_UPDATES_DISCONNECTED=ON',
        ]
        run('configure', ['cmake', '-S', str(source), '-B', str(build), *common])
        run('build-dialog', ['cmake', '--build', str(build), '--parallel', '1',
                             '--target', 'hyprland-dialog'], 1800)
        binary = build / 'utils/dialog/hyprland-dialog'
        if binary.is_symlink() or not binary.is_file() or not 0 < binary.stat().st_size <= 16 * 1024 ** 2:
            raise ValueError('Missing bounded regular Hyprland dialog executable')
        target = prefix / 'bin/hyprland-dialog'
        target.parent.mkdir(parents=True)
        shutil.copyfile(binary, target)
        target.chmod(0o755)
        license_target = prefix / 'share/licenses/hyprland-guiutils/LICENSE'
        license_target.parent.mkdir(parents=True)
        shutil.copyfile(source / 'LICENSE', license_target)
        license_target.chmod(0o644)
        loader = run('loader', ['ldd', str(target)], 30)
        if 'not found' in loader.stdout + loader.stderr:
            raise ValueError('Hyprland dialog has an unresolved build-container dependency')
        run('dynamic', ['readelf', '--dynamic', str(target)], 30)
        help_result = run('help', [str(target), '--help'], 30)
        expected = 'hyprland-dialog, part of hyprland-guiutils v' + component['version']
        if help_result.stdout.splitlines()[0] != expected:
            raise ValueError('Hyprland dialog version output differs')
        record['help_sha256'] = hashlib.sha256(help_result.stdout.encode()).hexdigest()
        record['passed'] = True
    except Exception as error:
        record['failure'] = type(error).__name__ + ': ' + str(error)
        raise
    finally:
        save()


if __name__ == '__main__':
    main()
