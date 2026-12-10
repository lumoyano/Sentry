"""Provision the Pi-local Grafana service for the supervised Sentry release."""

import argparse
import hashlib
import http.client
import ipaddress
import json
import os
import platform
import re
import secrets
import shutil
import socket
import sqlite3
import subprocess
import tarfile
import tempfile
import time
from pathlib import Path
from urllib.request import urlopen


VERSION = '13.3.2'
ARCHIVE = 'https://dl.grafana.com/grafana/release/13.3.2/grafana_13.3.2_44555861735_linux_arm64.tar.gz'
SHA256 = '366f33263bf92a615644b129cb1f465eb32d632e48c6157c1831ca0194385a56'
INFINITY = 'yesoreyeram-infinity-datasource'
INFINITY_VERSION = '4.1.8'
UNIT = 'sentry-grafana.service'
MARKER = '# Managed by Sentry dashboard setup'
SOURCE = Path(__file__).resolve().parent
HOME = Path.home() / '.local/share/sentry-grafana'


def installed_port():
    try:
        port = json.loads((HOME / 'ready.json').read_text(encoding='utf-8'))['port']
    except (KeyError, TypeError, ValueError, OSError):
        return None
    return port if type(port) is int and 1024 <= port <= 65535 else None


def emit(**event):
    print(json.dumps(event), flush=True)


def write_private(path, text):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent, delete=False) as temporary:
        temporary.write(text)
        pending = Path(temporary.name)
    try:
        pending.replace(path)
    finally:
        pending.unlink(missing_ok=True)


def user_systemctl(*args, check=True):
    result = subprocess.run(['systemctl', '--user', *args], capture_output=True, text=True, timeout=60)
    if check and result.returncode:
        detail = result.stderr.strip()
        raise ValueError(f'Grafana service failed to {args[0]}. {detail}')
    return result


def read_json(url_ip, port, path, token=None):
    connection = http.client.HTTPConnection(url_ip, port, timeout=3)
    try:
        headers = {'Authorization': 'Bearer ' + token} if token else {}
        connection.request('GET', path, headers=headers)
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError(f'HTTP {response.status} returned by {path}.')
        return json.loads(response.read(256 * 1024))
    finally:
        connection.close()


def feed_settings(config):
    try:
        feed = json.loads(config.read_text(encoding='utf-8'))
        if not feed['enabled'] or not re.fullmatch(r'[A-Za-z0-9_-]{32,128}', feed['token']):
            raise ValueError('The read-only dashboard feed is disabled or has no valid access token.')
        address = str(ipaddress.IPv4Address(feed['address']))
        port = feed['port']
        if type(port) is not int or not 1024 <= port <= 65535:
            raise ValueError('The dashboard feed port is invalid.')
        profiles = read_json(address, port, '/v1/dashboard/profiles', feed['token'])
        if 'rows' not in profiles:
            raise ValueError('The dashboard feed did not return Sentry profiles.')
    except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException) as error:
        raise ValueError(f'Cannot read the Sentry dashboard feed. Check Feed settings in Admin. {error}') from error
    return f'http://{address}:{port}', feed['token']


def download_binary(home):
    installed = home / ('grafana-' + VERSION)
    if (installed / 'bin' / 'grafana').is_file():
        return installed
    if shutil.disk_usage(home).free < 1024**3:
        raise ValueError('Grafana setup needs at least 1 GiB of free disk space on the Pi.')
    with tempfile.TemporaryDirectory(prefix='grafana-install-', dir=home) as directory:
        stage = Path(directory)
        archive = stage / 'grafana.tar.gz'
        checksum = hashlib.sha256()
        last_progress = 0
        with urlopen(ARCHIVE, timeout=30) as response, archive.open('wb') as output:
            total = 0
            while block := response.read(1024 * 1024):
                total += len(block)
                if total > 512 * 1024**2:
                    raise ValueError('The Grafana download exceeds the expected size.')
                checksum.update(block)
                output.write(block)
                if total - last_progress >= 16 * 1024**2:
                    emit(progress=f'Downloading Grafana · {total // 1024**2} MiB')
                    last_progress = total
        if checksum.hexdigest() != SHA256:
            raise ValueError('The Grafana download did not match the published SHA-256 checksum.')
        emit(progress='Unpacking the verified Grafana release…')
        unpacked = stage / 'unpacked'
        with tarfile.open(archive, 'r:gz') as package:
            if not hasattr(tarfile, 'data_filter'):
                raise ValueError('Install current Raspberry Pi OS Python updates before unpacking Grafana.')
            package.extractall(unpacked, filter='data')
        roots = [path for path in unpacked.iterdir() if (path / 'bin' / 'grafana').is_file()]
        if len(roots) != 1:
            raise ValueError('The verified archive did not contain the expected Grafana executable.')
        roots[0].rename(installed)
    return installed


def provision(home, origin, token, port):
    config = home / 'grafana.ini'
    provisioning = home / 'provisioning'
    panels = home / 'dashboards'
    write_private(config, f'''[paths]
data = {home / 'state'}
logs = {home / 'logs'}
plugins = {home / 'plugins'}
provisioning = {provisioning}
[server]
protocol = http
http_addr = 0.0.0.0
http_port = {port}
enforce_domain = false
[security]
disable_gravatar = true
[auth.anonymous]
enabled = false
[users]
allow_sign_up = false
[plugins]
preinstall_sync = {INFINITY}@{INFINITY_VERSION}
''')
    write_private(home / 'feed.env', f'SENTRY_FEED_TOKEN={token}\n')
    datasource = {
        'name': 'Sentry JSON', 'uid': 'sentry-json', 'type': INFINITY, 'access': 'proxy', 'url': origin,
        'editable': False,
        'jsonData': {'allowedHosts': [origin], 'auth_method': 'bearerToken', 'customHealthCheckEnabled': True,
                     'customHealthCheckUrl': origin + '/v1/dashboard/profiles'},
        'secureJsonData': {'bearerToken': '$SENTRY_FEED_TOKEN'},
    }
    write_private(provisioning / 'datasources' / 'sentry.yaml', json.dumps({'apiVersion': 1, 'datasources': [datasource]}))
    write_private(provisioning / 'dashboards' / 'sentry.yaml', json.dumps({
        'apiVersion': 1, 'providers': [{'name': 'Sentry', 'type': 'file', 'disableDeletion': True,
                                        'allowUiUpdates': False, 'options': {'path': str(panels)}}],
    }))
    dashboard = json.loads((SOURCE / 'dashboards' / 'sentry-network-health.json').read_text(encoding='utf-8'))
    dashboard.pop('__inputs', None)
    write_private(panels / 'sentry-network-health.json', json.dumps(dashboard).replace(chr(36) + '{DS_SENTRY}', 'sentry-json'))


def initial_password(home):
    return home / 'first-sign-in.env'


def grafana_database_ready(home):
    database = home / 'state' / 'grafana.db'
    if not database.is_file():
        return False
    connection = sqlite3.connect(database.as_uri() + '?mode=ro', uri=True)
    try:
        return connection.execute('SELECT 1 FROM "user" WHERE is_admin=1 LIMIT 1').fetchone() is not None
    except sqlite3.OperationalError:
        return False
    finally:
        connection.close()


def credentials(home):
    path = initial_password(home)
    if path.is_file():
        return path.read_text(encoding='utf-8').split('=', 1)[1].strip()
    if grafana_database_ready(home):
        return None
    password = secrets.token_urlsafe(24)
    write_private(path, f'GF_SECURITY_ADMIN_PASSWORD={password}\n')
    return password


def install(home, units, feed, port):
    if platform.system() != 'Linux' or platform.machine().lower() not in ('aarch64', 'arm64'):
        raise ValueError('This Grafana installer requires 64-bit Raspberry Pi OS.')
    units.mkdir(parents=True, exist_ok=True)
    service = units / UNIT
    managed = service.is_file() and service.read_text(encoding='utf-8').startswith(MARKER + '\n')
    if service.exists() and not managed:
        raise ValueError('A different Grafana service already uses the Sentry unit name.')
    unit_path = user_systemctl('show', '-p', 'FragmentPath', '--value', UNIT, check=False).stdout.strip()
    if unit_path and Path(unit_path).resolve() != service.resolve():
        raise ValueError('A different service already owns the Sentry Grafana unit name.')
    old_config = home / 'grafana.ini'
    active = managed and user_systemctl('is-active', '--quiet', UNIT, check=False).returncode == 0
    if not (active and old_config.is_file() and f'http_port = {port}' in old_config.read_text(encoding='utf-8').splitlines()):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as candidate:
            try:
                candidate.bind(('0.0.0.0', port))
            except OSError as error:
                raise ValueError(f'Port {port} is in use on the Pi. Choose another Grafana port.') from error
    origin, token = feed_settings(feed)
    emit(progress='Preparing the Pi Grafana release…')
    binary = download_binary(home)
    password = credentials(home)
    provision(home, origin, token, port)
    write_private(service, f'''{MARKER}
[Unit]
Description=Sentry Grafana dashboard
After=network.target sentry-api.service

[Service]
WorkingDirectory="{binary}"
EnvironmentFile="{home / 'feed.env'}"
EnvironmentFile="-{initial_password(home)}"
UMask=0077
ExecStart="{binary / 'bin' / 'grafana'}" server --homepath "{binary}" --config "{home / 'grafana.ini'}"
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=default.target
''')
    emit(progress='Starting Grafana and provisioning Infinity…')
    user_systemctl('daemon-reload')
    user_systemctl('enable', UNIT)
    user_systemctl('restart', UNIT)
    end = time.monotonic() + 100
    while time.monotonic() < end:
        try:
            if read_json('127.0.0.1', port, '/api/health').get('database') == 'ok':
                write_private(home / 'ready.json', json.dumps({'port': port}))
                return {'port': port, 'password': password}
        except (OSError, ValueError, http.client.HTTPException):
            pass
        time.sleep(2)
    raise ValueError('Grafana did not become ready. Check the Pi service log for Infinity provisioning or startup errors.')


def main():
    import fcntl

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, default=3000)
    parser.add_argument('--ack-bootstrap', action='store_true')
    args = parser.parse_args()
    home = HOME
    try:
        if not 1024 <= args.port <= 65535:
            raise ValueError('Choose a Grafana port from 1024 to 65535.')
        home.mkdir(parents=True, mode=0o700, exist_ok=True)
        with (home / 'setup.lock').open('a') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise ValueError('Grafana setup is already running on the Pi.') from error
            if args.ack_bootstrap:
                if not grafana_database_ready(home):
                    raise ValueError('Grafana has not finished its first start.')
                initial_password(home).unlink(missing_ok=True)
                emit(ok=True)
            else:
                emit(**install(home, Path.home() / '.config/systemd/user', SOURCE.parent / 'dashboard-feed.json', args.port))
    except (OSError, ValueError, tarfile.TarError, subprocess.TimeoutExpired) as error:
        emit(error=str(error))
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
