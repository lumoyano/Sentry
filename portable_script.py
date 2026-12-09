"""Bounded execution of the trusted on-device Portable diagnostic."""

import os
import selectors
import signal
import stat
import subprocess
import time
from contextlib import contextmanager, suppress


SCRIPT_TIMEOUT = 20
OUTPUT_LIMIT = 32 * 1024


def trusted(metadata):
    return (stat.S_ISREG(metadata.st_mode) and not metadata.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
            and metadata.st_uid in (0, os.geteuid()))


@contextmanager
def _open_script(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if not trusted(os.fstat(descriptor)):
            raise ValueError('Use a regular diagnostic file owned by the Pi service account or root')
        yield descriptor
    finally:
        os.close(descriptor)


def run(path, interface, identifier, cancelled):
    """Run the one trusted local file and retain bounded combined output."""
    output = bytearray()
    truncated = False
    reason = None
    env = {'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'SENTRY_INTERFACE': interface,
           'SENTRY_SESSION_ID': str(identifier)}
    with (_open_script(path) as script_fd,
          subprocess.Popen(['/bin/bash', '--noprofile', '--norc', f'/proc/self/fd/{script_fd}'],
                           cwd=path.parent, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, start_new_session=True, pass_fds=(script_fd,)) as process,
          selectors.DefaultSelector() as selector):
        selector.register(process.stdout, selectors.EVENT_READ)
        deadline = time.monotonic() + SCRIPT_TIMEOUT
        try:
            while selector.get_map() or process.poll() is None:
                if cancelled.is_set():
                    reason = 'assessment_stopped'
                    break
                if time.monotonic() >= deadline:
                    reason = 'time_limit'
                    break
                for key, _ in selector.select(.1):
                    chunk = os.read(key.fd, 8192)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    remaining = OUTPUT_LIMIT - len(output)
                    output.extend(chunk[:remaining])
                    truncated |= len(chunk) > remaining
        finally:
            with suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGKILL)
            process.wait()
    return {'state': 'aborted' if reason else 'complete' if process.returncode == 0 else 'failed',
            'reason': reason, 'exit_status': process.returncode,
            'output': output.decode('utf-8', errors='replace'), 'truncated': truncated}
