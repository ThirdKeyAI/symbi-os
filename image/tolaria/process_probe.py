"""Bounded diagnostics for tests in the disposable, offline application compiler."""
import json
import os
from pathlib import Path
import selectors
import signal
import subprocess
import sys
import time


def process_snapshot(group):
    """Record only process identity/state, never environment or file contents."""
    result = []
    for path in Path('/proc').iterdir():
        if not path.name.isdecimal():
            continue
        try:
            stat = (path / 'stat').read_text()[:4096]
            fields = stat[stat.rfind(')') + 2:].split()
            if int(fields[2]) != group:
                continue
            result.append({'pid': int(path.name), 'parent': int(fields[1]),
                           'state': fields[0], 'name': (path / 'comm').read_text()[:128].strip(),
                           'wait_channel': (path / 'wchan').read_text()[:128].strip()})
            if len(result) >= 256:
                break
        except (OSError, ValueError, IndexError):
            continue
    return result


def run_probe(command, prefix, *, timeout=1800, idle_timeout=180, max_bytes=1024**2):
    if not 0 < idle_timeout <= timeout <= 1800 or not 0 < max_bytes <= 1024**2:
        raise ValueError('Invalid test diagnostic limits')
    prefix = Path(prefix)
    started = last_output = time.monotonic()
    record = {'schema': 1, 'passed': False, 'reaped': False, 'processes': []}
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, start_new_session=True) as child:
        try:
            with selectors.DefaultSelector() as selector:
                paths = {name: Path(str(prefix) + '-' + name + '.log').open('xb')
                         for name in ('stdout', 'stderr')}
                sizes = dict.fromkeys(paths, 0)
                try:
                    selector.register(child.stdout, selectors.EVENT_READ, 'stdout')
                    selector.register(child.stderr, selectors.EVENT_READ, 'stderr')
                    while selector.get_map():
                        now = time.monotonic()
                        if now - started >= timeout or now - last_output >= idle_timeout:
                            record['reason'] = 'idle_timeout' if now-last_output >= idle_timeout else 'timeout'
                            raise subprocess.TimeoutExpired(command, timeout)
                        for key, _ in selector.select(0.1):
                            name = key.data
                            chunk = os.read(key.fileobj.fileno(), min(4096, max_bytes-sizes[name]+1))
                            if not chunk:
                                selector.unregister(key.fileobj)
                                continue
                            if sizes[name] + len(chunk) > max_bytes:
                                record['reason'] = 'output_limit'
                                raise ValueError('Test output exceeds evidence bound')
                            last_output = time.monotonic()
                            sizes[name] += len(chunk)
                            paths[name].write(chunk)
                            paths[name].flush()
                    child.wait(timeout=max(0.001, timeout-(time.monotonic()-started)))
                    record.update(exit_code=child.returncode, passed=child.returncode == 0)
                    return child.returncode
                finally:
                    for stream in paths.values():
                        stream.close()
        finally:
            # The direct child is not reaped until after the snapshot and kill,
            # so its process-group identifier cannot be reused in this interval.
            if child.returncode is None:
                record['processes'] = process_snapshot(child.pid)
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            child.wait(timeout=5)
            record.update(reaped=True, elapsed_seconds=round(time.monotonic()-started, 3))
            prefix.with_suffix('.json').write_text(json.dumps(record, indent=2) + '\n')


def main():
    if (len(sys.argv) < 3 or not Path('/run/.containerenv').is_file()
            or os.getuid() != 10001):
        raise SystemExit('Use the disposable unprivileged compiler test probe')
    raise SystemExit(run_probe(sys.argv[2:], Path('/work/evidence') / sys.argv[1]))


if __name__ == '__main__':
    main()
