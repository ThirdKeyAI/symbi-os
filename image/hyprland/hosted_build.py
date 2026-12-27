#!/usr/bin/env python3
"""Build and probe Hyprland only on a disposable capped hosted runner."""

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

from build_inputs import digest, require_current_requirements, unpack_rpms


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def main():
    if os.environ.get('GITHUB_ACTIONS') != 'true' or os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted' or os.getuid() != 0:
        raise SystemExit('Hyprland compilation requires the disposable hosted resource unit')
    memory = dict(line.split(':', 1) for line in Path('/proc/meminfo').read_text().splitlines())
    if int(memory['MemTotal'].split()[0]) * 1024 < 14 * 1024**3 or int(memory['MemAvailable'].split()[0]) * 1024 < 10 * 1024**3:
        raise SystemExit('The hosted runner lacks the measured headroom for an 8 GiB build unit')
    root = Path.cwd()
    sys.path.insert(0, str(root / 'image/toolchain'))
    from bootstrap_cosign import bootstrap
    sys.path.insert(0, str(root / 'image'))
    from recipe import render
    from inventory import require_subject
    evidence = root / '.cache/hyprland-build-evidence'
    evidence.mkdir(parents=True, exist_ok=True)
    process_group = Path('/sys/fs/cgroup') / Path(Path('/proc/self/cgroup').read_text().strip().split('::', 1)[1]).relative_to('/')
    require((process_group.name == 'supervisor'), "Validation failed: process_group.name == 'supervisor'")
    group = process_group.parent
    require((group.name.startswith('symbi-hyprland-build-') and group.name.endswith('.service')), "Validation failed: group.name.startswith('symbi-hyprland-build-') and group.name.endswith('.service')")
    require((not (group / 'cgroup.procs').read_text().strip()), "Validation failed: not (group / 'cgroup.procs').read_text().strip()")
    names = ('memory.max', 'memory.swap.max', 'cpu.max', 'pids.max')
    limits = {name: (group / name).read_text().strip() for name in names}
    require((limits == {'memory.max': '8589934592', 'memory.swap.max': '0', 'cpu.max': '200000 100000', 'pids.max': '256'}), "Validation failed: limits == {'memory.max': '8589934592', 'memory.swap.max': '0', 'cpu.max': '200000 100000', 'pids.max': '256'}")
    (evidence / 'cgroup-limits.json').write_text(json.dumps(limits, indent=2) + '\n')
    output = root / '.cache/hyprland-build-output'
    record = {'passed': False, 'os_qualified': False, 'commands': [], 'source_commit': os.environ['GITHUB_SHA'],
              'scope': 'Offline compilation, shipped Lua parsing and native-loading probes in the development stage and unchanged base'}

    def save():
        (evidence / 'result.json').write_text(json.dumps(record, indent=2) + '\n')

    def run(name, command, timeout=600, cwd=None):
        record['active_command'] = {'name': name, 'command': command}
        save()
        with (evidence / (name + '.log')).open('w') as log:
            result = subprocess.run(command, cwd=cwd, stdout=log, stderr=subprocess.STDOUT, timeout=timeout)
        record['commands'].append({'name': name, 'command': command, 'exit_code': result.returncode})
        del record['active_command']
        save()
        result.check_returncode()

    try:
        pins = json.loads((root / 'image/base-images.json').read_text())
        render(pins, 'generic', root)
        base = pins['variants']['generic']
        lock = json.loads((root / 'image/hyprland/build-rpms.lock.json').read_text())
        require_current_requirements(lock, json.loads((root / 'image/hyprland/build-requirements.json').read_text()))
        require((lock['base'] == base['image']), "Validation failed: lock['base'] == base['image']")
        record['base'] = base['image']
        cosign = bootstrap(root, evidence)
        signature = subprocess.check_output([str(cosign), 'verify', '--key', str(root / base['public_key']),
                                             '--output', 'json', base['image']], text=True, timeout=180)
        require_subject(json.loads(signature), base['image'])
        (evidence / 'base-signature.json').write_text(signature)
        inputs = root / '.cache/hyprland-build-inputs'
        inputs.mkdir()
        unpack_rpms(root / '.cache/hyprland-rpms.zip', lock, inputs / 'packages')
        files = {
            'build-rpms.lock.json': 'build-rpms.lock.json', 'build_guest.py': 'build_guest.py',
            'compile.py': 'compile.py', 'resolve_packages.py': 'resolve_packages.py',
            'guest_inventory.py': 'guest_inventory.py', 'patch-inputs.json': 'patch-inputs.json',
            'native-loading.patch': 'patches/0001-disable-native-loading.patch',
            'fedora-45-primary.asc': 'keys/fedora-45-primary.asc',
            'tests/qualify_native_loading.py': 'tests/qualify_native_loading.py',
            'tests/qualify_session_defaults.py': 'tests/qualify_session_defaults.py',
            'tests/native_probe.c': 'tests/native_probe.c'}
        for destination, source in files.items():
            target = inputs / destination
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(root / 'image/hyprland' / source, target)
        shutil.copytree(root / 'image/overlay/usr/share/symbiont/defaults/hypr', inputs / 'session-defaults')
        source_pins = json.loads((root / 'image/hyprland/candidate-inputs.json').read_text())
        sources = [{'name': 'Hyprland', 'url': 'https://github.com/hyprwm/Hyprland.git',
                    'rev': source_pins['hyprland_revision']}]
        for library in source_pins['libraries']:
            require((library['owner'] == 'hyprwm' and library['name'] == library['repo']), "Validation failed: library['owner'] == 'hyprwm' and library['name'] == library['repo']")
            require((re.fullmatch(r'[a-z][a-z0-9-]+', library['repo'])), "Validation failed: re.fullmatch('[a-z][a-z0-9-]+', library['repo'])")
            sources.append({'name': library['name'], 'url': f"https://github.com/hyprwm/{library['repo']}.git", 'rev': library['rev']})
        sources += [{'name': 'glaze', 'url': 'https://github.com/stephenberry/glaze.git', 'rev': source_pins['glaze']['revision']},
                    {'name': 'Hyprland/subprojects/udis86', 'url': 'https://github.com/canihavesomecoffee/udis86.git',
                     'rev': next(item['revision'] for item in source_pins['submodules'] if item['path'] == 'subprojects/udis86')}]
        for index, source in enumerate(sources):
            require((re.fullmatch(r'[a-f0-9]{40}', source['rev'])), "Validation failed: re.fullmatch('[a-f0-9]{40}', source['rev'])")
            destination = inputs / 'sources' / source['name']
            destination.mkdir(parents=True, exist_ok=True)
            git = ['git', '-c', 'core.hooksPath=/dev/null', '-c', 'protocol.file.allow=never', '-c', 'protocol.ext.allow=never', '-C', str(destination)]
            run(f'source-{index}-init', git + ['init'], 30)
            run(f'source-{index}-fetch', git + ['fetch', '--depth=1', '--no-tags', source['url'], source['rev']], 300)
            run(f'source-{index}-checkout', git + ['checkout', '--detach', 'FETCH_HEAD'], 60)
            require((subprocess.check_output(git + ['rev-parse', 'HEAD'], text=True).strip() == source['rev']), "Validation failed: subprocess.check_output(git + ['rev-parse', 'HEAD'], text=True).strip() == source['rev']")
        (inputs / 'source-revisions.json').write_text(json.dumps(sources, indent=2) + '\n')
        shutil.copyfile(inputs / 'source-revisions.json', evidence / 'source-revisions.json')
        output.mkdir()
        storage = root / '.cache/hyprland-build-storage'
        storage.mkdir()
        auth = storage / 'auth.json'
        auth.write_text('{"auths": {}}\n')
        podman = ['podman', '--cgroup-manager=cgroupfs', '--root', str(storage / 'root'), '--runroot', str(storage / 'run')]
        run('pull', podman + ['pull', '--authfile', str(auth), base['image']], 1200)
        common = ['--pull=never', '--network=none', '--security-opt=no-new-privileges',
                  '--cgroup-parent=/' + str(group.relative_to('/sys/fs/cgroup')),
                  '--mount', f'type=bind,src={inputs},dst=/inputs,ro',
                  '--mount', f'type=bind,src={output},dst=/output',
                  '--env=PYTHONDONTWRITEBYTECODE=1', '--env=LANG=C.UTF-8']
        build = podman + ['run', '--name=symbi-hyprland-build', '--user=0', '--cap-drop=ALL',
                          '--cap-add=CHOWN,DAC_OVERRIDE,FOWNER,FSETID,SETGID,SETUID,SETFCAP',
                          '--memory=6g', '--memory-swap=6g', '--cpus=2', '--pids-limit=128', *common,
                          '--entrypoint=/usr/bin/python3', base['image'], '/inputs/build_guest.py']
        run('offline-build', build, 7200)
        committed = subprocess.check_output(podman + ['commit', 'symbi-hyprland-build'], text=True, timeout=300).strip()
        match = re.fullmatch(r'(?:sha256:)?([a-f0-9]{64})', committed)
        require((match), 'Podman must return an immutable image identifier')
        image_id = 'sha256:' + match[1]
        record['development_image_id'] = image_id
        payload = root / '.cache/hyprland-build-payload'
        payload.mkdir()
        run('copy-prefix', podman + ['cp', 'symbi-hyprland-build:/usr/lib/symbi/hyprland', str(payload)], 60)
        run('archive-prefix', ['tar', '-C', str(payload), '-czf', str(payload / 'hyprland-prefix.tar.gz'), 'hyprland'], 180)
        record['payload_sha256'] = digest(payload / 'hyprland-prefix.tar.gz')
        compiled = json.loads((output / 'evidence/compile.json').read_text())
        require((compiled['passed'] is True and compiled['os_qualified'] is False), "Validation failed: compiled['passed'] is True and compiled['os_qualified'] is False")
        # Retain reusable build output even if a later acceptance gate fails.
        # This manifest never authorizes installation or publication of an OS.
        manifest = {'schema': 1, 'compiled': True, 'os_qualified': False,
                    'native_loading_qualified': False, 'selected_base_qualified': False,
                    'scope': 'Unqualified development prefix; requires separately retained acceptance results',
                    'source_commit': record['source_commit'], 'base': base['image'],
                    'source_revisions': sources, 'payload_sha256': record['payload_sha256'],
                    'compile_report_sha256': digest(output / 'evidence/compile.json'),
                    'rpm_lock_sha256': digest(root / 'image/hyprland/build-rpms.lock.json'),
                    'native_patch_sha256': digest(inputs / 'native-loading.patch'),
                    'binaries': {name: digest(payload / 'hyprland/bin' / name)
                                 for name in ('Hyprland', 'hyprctl', 'start-hyprland')}}
        (payload / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
        shutil.copyfile(payload / 'manifest.json', evidence / 'development-prefix.json')
        record['compiled_prefix_retained'] = True
        save()
        session_probe = podman + ['run', '--rm', '--read-only', '--user=10001:10001', '--cap-drop=ALL',
                                  '--memory=2g', '--memory-swap=2g', '--cpus=1', '--pids-limit=64', *common,
                                  '--entrypoint=/usr/bin/python3', image_id, '/inputs/tests/qualify_session_defaults.py',
                                  '--hyprland', '/usr/lib/symbi/hyprland/bin/Hyprland',
                                  '--defaults', '/inputs/session-defaults', '--work-dir', '/output/s',
                                  '--report', '/output/session-result.json']
        run('session-defaults-probe', session_probe, 120)
        session = json.loads((output / 'session-result.json').read_text())
        require((session['passed'] is True and session['os_qualified'] is False), "Validation failed: session['passed'] is True and session['os_qualified'] is False")
        # The RPM transaction belongs only to the throwaway compiler image.
        # Repeat the real probes against the authenticated, unchanged base,
        # mounting just our private prefix read-only. No Mesa or other system
        # library from the compiler container is copied into this container.
        base_probe = podman + ['run', '--rm', '--read-only', '--user=10001:10001', '--cap-drop=ALL',
                               '--memory=2g', '--memory-swap=2g', '--cpus=1', '--pids-limit=64', *common,
                               '--mount', f'type=bind,src={payload / "hyprland"},dst=/usr/lib/symbi/hyprland,ro']
        run('base-runtime-packages', base_probe + ['--entrypoint=/usr/bin/rpm', base['image'], '-qa',
                                                  '--qf', '%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\n'], 30)
        for name in ('Hyprland', 'hyprctl', 'start-hyprland'):
            log_name = 'base-' + name + '-needed-libraries'
            run(log_name, base_probe + ['--entrypoint=/usr/bin/ldd', base['image'],
                                        '/usr/lib/symbi/hyprland/bin/' + name], 30)
            require(('not found' not in (evidence / (log_name + '.log')).read_text()), "Validation failed: 'not found' not in (evidence / (log_name + '.log')).read_text()")
        run('base-session-defaults-probe', base_probe + [
            '--entrypoint=/usr/bin/python3', base['image'], '/inputs/tests/qualify_session_defaults.py',
            '--hyprland', '/usr/lib/symbi/hyprland/bin/Hyprland', '--defaults', '/inputs/session-defaults',
            '--work-dir', '/output/bs', '--report', '/output/base-session-result.json'], 120)
        base_session = json.loads((output / 'base-session-result.json').read_text())
        require((base_session['passed'] is True and base_session['os_qualified'] is False), "Validation failed: base_session['passed'] is True and base_session['os_qualified'] is False")
        require((base_session['hyprland_sha256'] == session['hyprland_sha256']), "Validation failed: base_session['hyprland_sha256'] == session['hyprland_sha256']")
        require((base_session['defaults_sha256'] == session['defaults_sha256']), "Validation failed: base_session['defaults_sha256'] == session['defaults_sha256']")
        probe = podman + ['run', '--rm', '--read-only', '--user=10001:10001', '--cap-drop=ALL',
                          '--memory=2g', '--memory-swap=2g', '--cpus=1', '--pids-limit=64', *common,
                          '--entrypoint=/usr/bin/python3', image_id, '/inputs/tests/qualify_native_loading.py',
                          '--hyprland', '/usr/lib/symbi/hyprland/bin/Hyprland',
                          '--hyprctl', '/usr/lib/symbi/hyprland/bin/hyprctl',
                          '--work-dir', '/output/n', '--report', '/output/native-result.json']
        run('native-loading-probe', probe, 180)
        native = json.loads((output / 'native-result.json').read_text())
        require((native['passed'] is True and native['os_qualified'] is False), "Validation failed: native['passed'] is True and native['os_qualified'] is False")
        run('base-native-loading-probe', base_probe + [
            '--entrypoint=/usr/bin/python3', base['image'], '/inputs/tests/qualify_native_loading.py',
            '--hyprland', '/usr/lib/symbi/hyprland/bin/Hyprland',
            '--hyprctl', '/usr/lib/symbi/hyprland/bin/hyprctl',
            '--work-dir', '/output/bn', '--report', '/output/base-native-result.json'], 180)
        base_native = json.loads((output / 'base-native-result.json').read_text())
        require((base_native['passed'] is True and base_native['os_qualified'] is False), "Validation failed: base_native['passed'] is True and base_native['os_qualified'] is False")
        for name in ('hyprland_sha256', 'hyprctl_sha256'):
            require((base_native[name] == native[name]), 'Validation failed: base_native[name] == native[name]')
        record['selected_base_compatibility_passed'] = True
        record['base_package_inventory_sha256'] = digest(evidence / 'base-runtime-packages.log')
        record['passed'] = True
    except Exception as error:
        record['failure'] = type(error).__name__ + ': ' + str(error)
        raise
    finally:
        save()
        if (output / 'evidence').is_dir():
            shutil.copytree(output / 'evidence', evidence / 'guest')
        for source, target in [('native-result.json', 'native-result.json'), ('n/compositor.log', 'compositor.log'),
                               ('session-result.json', 'session-result.json'),
                               ('base-session-result.json', 'base-session-result.json'),
                               ('base-native-result.json', 'base-native-result.json'),
                               ('bn/compositor.log', 'base-compositor.log')]:
            path = output / source
            if path.is_file() and not path.is_symlink():
                shutil.copyfile(path, evidence / target)
        # Keep the compositor's separate internal log if startup fails before
        # stdout logging takes effect. Only generated private probe trees qualify.
        for name in ('n', 'bn'):
            for path in (output / name / 'runtime/hypr').glob('*/hyprland.log'):
                if not path.is_file() or path.is_symlink() or path.resolve() != path.absolute():
                    continue
                size = path.stat().st_size
                if size > 4 * 1024**2:
                    record.setdefault('omitted_logs', []).append({'path': str(path.relative_to(output)), 'bytes': size})
                    continue
                shutil.copyfile(path, evidence / (name + '-internal-compositor.log'))
        save()
        final = {name: (group / name).read_text().strip() for name in (*names, 'memory.peak', 'memory.events', 'cpu.stat')}
        (evidence / 'cgroup-final.json').write_text(json.dumps(final, indent=2) + '\n')
        require((all(final[name] == value for name, value in limits.items())), 'Validation failed: all((final[name] == value for name, value in limits.items()))')


if __name__ == '__main__':
    main()
