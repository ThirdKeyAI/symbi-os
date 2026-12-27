"""An ephemeral compiler profile with same-boundary stacked-peer signalling."""
import hashlib
import re
import subprocess


def render(template, run_id, attempt):
    if any(re.fullmatch(r'[1-9][0-9]{0,19}', value) is None for value in (run_id, attempt)):
        raise ValueError('Expected canonical hosted profile identity')
    name = f'symbi-tolaria-{run_id}-{attempt}'
    profile = template.replace('SYMBI_TOLARIA_PROFILE', name)
    send_rules = [line.strip() for line in profile.splitlines() if 'signal (send' in line]
    if send_rules != [f'signal (send,receive) peer={name},',
                      f'signal (send,receive) peer={name}//&crun,',
                      f'signal (send,receive) peer=crun//&{name},']:
        raise ValueError('Compiler signals must stay within the same confined profile')
    return name, profile


def reject_outside_peer(run, name):
    """The only signal target is our disposable, still-unreaped host child."""
    code = '''import errno, json, os, signal, sys
from pathlib import Path
label = Path('/proc/self/attr/current').read_text().strip()
if label != sys.argv[2] + ' (enforce)':
    raise SystemExit('Sender did not enter the compiler profile')
try:
    os.kill(int(sys.argv[1]), signal.SIGTERM)
except PermissionError as error:
    if error.errno not in (errno.EACCES, errno.EPERM): raise
    print(json.dumps({'outside_peer_signal_denied': True, 'sender_label': label, 'errno': error.errno}))
else:
    raise SystemExit('Compiler profile allowed an outside-peer signal')
'''
    with subprocess.Popen(['/usr/bin/sleep', '30'], stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as peer:
        try:
            result = run('compiler-profile-outside-peer',
                         ['/usr/bin/aa-exec', '-p', name, '--', '/usr/bin/python3',
                          '-c', code, str(peer.pid), name], 15)
            if peer.poll() is not None:
                raise ValueError('Outside-profile fixture did not survive the negative control')
            return result.stdout
        finally:
            if peer.poll() is None:
                peer.kill()
            peer.wait(timeout=5)


def identity(template, name, profile):
    return {'name': name, 'template_sha256': hashlib.sha256(template.encode()).hexdigest(),
            'rendered_sha256': hashlib.sha256(profile.encode()).hexdigest(),
            'send_peers': [name, name + '//&crun', 'crun//&' + name], 'host_policy_disabled': False}
