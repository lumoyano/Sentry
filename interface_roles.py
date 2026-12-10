"""Apply and persist the supervised Pi's interface roles."""

import json
import sqlite3
import subprocess
from contextlib import closing

import storage
from setup_mode import SetupMode


DEFAULT = {'eth0': 'sentry', 'wlan0': 'admin'}
HOTSPOT = 'Sentry Management'
ROLES = ('sentry', 'admin', 'portable')
TRANSITION_ERRORS = (ValueError, OSError, sqlite3.Error, subprocess.TimeoutExpired)


def validate_roles(roles):
    if not isinstance(roles, dict) or set(roles) != set(DEFAULT) or any(
            role not in ROLES for role in roles.values()):
        raise ValueError('Choose a role for Ethernet and Wi-Fi')
    if 'portable' in roles.values() and set(roles.values()) != {'portable', 'admin'}:
        raise ValueError('Portable mode requires the other interface to be set to Admin')
    if set(roles.values()) == {'admin'}:
        raise ValueError('Choose a Sentry or Portable interface')
    return roles


def _run(*args, timeout=65):
    process = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if process.returncode:
        raise ValueError(process.stderr.strip() or f'{args[0]} exited with status {process.returncode}')
    return process.stdout.strip()


class InterfaceRoles:
    def __init__(self, path, units, databases, write):
        self.path, self.units, self.databases, self.write = path, units, databases, write
        self.roles = dict(DEFAULT)
        self.saved_roles = dict(DEFAULT)
        self.saved_roles_valid = True
        self.setup = None
        self.setup_applied = False
        self.hotspot_ssid = None
        self.error = None
        self.applied = False
        if set(units) != set(DEFAULT) or not all(units.values()):
            self.error = 'Role management requires the supervised eth0 and wlan0 profiles'
            return
        issues = []
        try:
            self.saved_roles = validate_roles(json.loads(path.read_text(encoding='utf-8')))
        except FileNotFoundError:
            pass
        except (ValueError, OSError) as error:
            self.saved_roles_valid = False
            issues.append(f'Invalid saved roles: {error}')
        self.roles = self.saved_roles
        try:
            self.setup = SetupMode(path.with_name('setup-mode.json'), write)
            self.setup.check_boot()
        except (OSError, ValueError) as error:
            issues.append(str(error))
        if self.setup and self.setup.active:
            try:
                self.hotspot_ssid = self._require_setup_hotspot()
                issue = self._apply(DEFAULT, setup=True)
                if issue:
                    issues.append(issue)
            except TRANSITION_ERRORS as error:
                issues.append(f'Setup Mode could not start: {error}')
            else:
                self.roles, self.applied, self.setup_applied = dict(DEFAULT), True, True
        if not self.applied and self.saved_roles_valid:
            try:
                self._apply(self.saved_roles)
            except TRANSITION_ERRORS as error:
                issues.append(str(error))
            else:
                self.applied = True
        self.error = '. '.join(issues) if issues else None

    @staticmethod
    def _require_setup_hotspot():
        mode = _run('nmcli', '-g', '802-11-wireless.mode', 'connection', 'show', 'id', HOTSPOT, timeout=5)
        security = _run('nmcli', '-g', '802-11-wireless-security.key-mgmt',
                        'connection', 'show', 'id', HOTSPOT, timeout=5)
        if mode != 'ap' or security not in ('wpa-psk', 'sae'):
            raise ValueError(f'Configure the password-protected {HOTSPOT} Wi-Fi hotspot before using Setup Mode.')
        ssid = _run('nmcli', '--escape', 'no', '-g', '802-11-wireless.ssid',
                    'connection', 'show', 'id', HOTSPOT, timeout=5)
        if not ssid:
            raise ValueError(f'The {HOTSPOT} connection has no Wi-Fi network name.')
        return ssid

    def _apply(self, roles, *, setup=False):
        inactive = [key for key, role in roles.items() if role != 'sentry']
        if inactive:
            _run('systemctl', '--user', 'stop', *(self.units[key] for key in inactive))
        for key in inactive:
            if self.databases[key].exists():
                with closing(storage.connect(self.databases[key])) as db, db:
                    storage.abort_diagnostics(db)
        active = _run('nmcli', '-g', 'GENERAL.CONNECTION', 'device', 'show', 'wlan0', timeout=5)
        if roles['wlan0'] == 'admin' and active != HOTSPOT:
            _run('nmcli', '--wait', '15', 'connection', 'up', 'id', HOTSPOT, 'ifname', 'wlan0', timeout=20)
        elif roles['wlan0'] != 'admin' and active == HOTSPOT:
            _run('nmcli', '--wait', '15', 'connection', 'down', 'id', HOTSPOT, timeout=20)
        monitoring = [self.units[key] for key, role in roles.items() if role == 'sentry']
        if monitoring:
            try:
                _run('systemctl', '--user', 'start', *monitoring)
            except TRANSITION_ERRORS as error:
                if not setup:
                    raise
                return f'Setup Mode is available, but Ethernet collection failed to start: {error}'
        return None

    def _available(self):
        if set(self.units) != set(DEFAULT) or not all(self.units.values()):
            raise ValueError('Role management requires the supervised eth0 and wlan0 profiles')

    def _transition(self, roles, save):
        previous = self.roles
        try:
            self._apply(roles)
            save()
        except TRANSITION_ERRORS as exc:
            self.error = str(exc)
            self.applied = False
            try:
                issue = self._apply(previous, setup=self.setup_applied)
                if issue:
                    self.error += f'. {issue}'
            except TRANSITION_ERRORS as rollback:
                self.error += f'. Could not restore the previous roles: {rollback}'
            else:
                self.applied = True
            raise ValueError(self.error) from exc
        self.roles, self.error, self.applied = roles, None, True

    def configure(self, roles):
        validate_roles(roles)
        self._available()

        def save():
            self.write(self.path, json.dumps(roles, indent=2) + '\n')

        if self.setup and self.setup.active:
            save()
        else:
            self._transition(roles, save)
        self.saved_roles, self.saved_roles_valid = roles, True

    def arm_setup(self, armed):
        self._available()
        if not self.setup:
            raise ValueError('Setup Mode state is unavailable.')
        if armed:
            self.hotspot_ssid = self._require_setup_hotspot()
        self.setup.arm(armed)

    def exit_setup(self):
        self._available()
        if not self.setup or not self.setup.active:
            raise ValueError('Setup Mode is not active.')
        if not self.saved_roles_valid:
            raise ValueError('Save valid interface roles before exiting Setup Mode.')
        self._transition(self.saved_roles, lambda: self.setup.update(active=False))
        self.setup_applied = False

    def snapshot(self):
        setup = {**self.setup.snapshot(), 'hotspot_active': self.setup_applied,
                 'ssid': self.hotspot_ssid} if self.setup else None
        return {'roles': self.roles, 'saved_roles': self.saved_roles, 'setup': setup, 'error': self.error}
