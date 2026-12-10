"""Persist the temporary Setup Mode override separately from saved roles."""

import json
import time
from pathlib import Path
from uuid import UUID


USB_LABEL = 'SENTRYSETUP'
USB_MARKER = 'SENTRY-SETUP.TXT'
BOOT_ID = Path('/proc/sys/kernel/random/boot_id')
USB_RESULT = Path('/run/sentry-setup/boot-scan')
USB_SERVICE = Path('/etc/systemd/system/multi-user.target.wants/sentry-setup-usb.service')


def boot_id():
    try:
        return str(UUID(BOOT_ID.read_text(encoding='ascii').strip()))
    except (OSError, ValueError):
        return None


def usb_requested():
    if not USB_SERVICE.exists():
        return False
    deadline = time.monotonic() + 14
    while True:
        try:
            return USB_RESULT.read_text(encoding='ascii').strip() == 'setup'
        except FileNotFoundError:
            if time.monotonic() >= deadline:
                raise ValueError('The Setup Mode USB check did not finish. Check the Pi boot service.')
            time.sleep(0.25)


class SetupMode:
    def __init__(self, path, write):
        self.path, self.write = path, write
        self.boot = boot_id()
        self.state = {'active': False, 'armed_boot': None, 'checked_boot': None}
        try:
            stored = json.loads(path.read_text(encoding='utf-8'))
        except FileNotFoundError:
            return
        if (not isinstance(stored, dict) or type(stored.get('active')) is not bool
                or any(stored.get(key) is not None and not isinstance(stored[key], str)
                       for key in ('armed_boot', 'checked_boot'))):
            raise ValueError('Invalid saved Setup Mode state.')
        self.state.update({key: stored.get(key) for key in self.state})

    @property
    def active(self):
        return self.state['active']

    def update(self, **changes):
        state = {**self.state, **changes}
        if state != self.state:
            self.write(self.path, json.dumps(state, indent=2) + '\n')
            self.state = state

    def check_boot(self):
        armed = self.state['armed_boot']
        if not self.boot or self.state['checked_boot'] == self.boot:
            return
        requested = self.active or (armed is not None and armed != self.boot) or usb_requested()
        self.update(active=requested, armed_boot=None if requested else armed, checked_boot=self.boot)

    def arm(self, armed):
        if not self.boot:
            raise ValueError('Setup Mode requires the supervised Linux Pi.')
        if self.active:
            raise ValueError('Setup Mode is already active.')
        self.update(armed_boot=self.boot if armed else None)

    def snapshot(self):
        return {'active': self.active, 'armed': self.state['armed_boot'] is not None,
                'usb_enabled': USB_SERVICE.exists(), 'available': self.boot is not None}
