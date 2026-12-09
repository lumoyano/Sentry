"""Apply and persist the supervised Pi's interface roles."""

import json
import sqlite3
import subprocess
from contextlib import closing

import storage


DEFAULT = {'eth0': 'sentry', 'wlan0': 'admin'}
HOTSPOT = 'Sentry Management'
ROLES = ('sentry', 'admin', 'portable')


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
        self.error = None
        self.applied = False
        if set(units) != set(DEFAULT) or not all(units.values()):
            self.error = 'Role management requires the supervised eth0 and wlan0 profiles'
            return
        try:
            self.roles = validate_roles(json.loads(path.read_text(encoding='utf-8')))
        except FileNotFoundError:
            pass
        except ValueError as exc:
            self.error = f'Invalid saved roles: {exc}'
            return
        try:
            self._apply(self.roles)
        except (ValueError, OSError, sqlite3.Error, subprocess.TimeoutExpired) as exc:
            self.error = str(exc)
        else:
            self.applied = True

    def _apply(self, roles):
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
            _run('systemctl', '--user', 'start', *monitoring)

    def configure(self, roles):
        validate_roles(roles)
        if set(self.units) != set(DEFAULT) or not all(self.units.values()):
            raise ValueError(self.error)
        previous = self.roles
        try:
            self._apply(roles)
            self.write(self.path, json.dumps(roles, indent=2) + '\n')
        except (ValueError, OSError, sqlite3.Error, subprocess.TimeoutExpired) as exc:
            self.error = str(exc)
            self.applied = False
            try:
                self._apply(previous)
            except (ValueError, OSError, sqlite3.Error, subprocess.TimeoutExpired) as rollback:
                self.error += f'. Could not restore the previous roles: {rollback}'
            else:
                self.applied = True
            raise ValueError(self.error) from exc
        self.roles, self.error = roles, None
        self.applied = True

    def snapshot(self):
        return {'roles': self.roles, 'error': self.error}
