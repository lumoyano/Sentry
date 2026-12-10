"""Authenticated, local-only administration for the configured Sentry profiles."""

import hashlib
import hmac
import json
import os
import secrets
import shutil
import sqlite3
import subprocess
import tempfile
import threading
from pathlib import Path
from urllib.parse import urlsplit

import baselines
import config
import grafana_setup
import portable
import probes
import telemetry
from dashboard_feed import Feed
from interface_roles import InterfaceRoles, validate_roles


MAX_BODY = 64 * 1024
SETTINGS = {'connection_name', 'record_ssid', 'connection_medium', 'dns_server', 'interval_s', 'probe_timeout_s',
            'latency_threshold_ms', 'failure_confirmations', 'recovery_confirmations', 'raw_retention_days',
            'hourly_interval_s', 'hourly_speed', 'baseline_hour', 'baseline_window_min', 'baseline_min_coverage',
            'baseline_speed', 'speed', 'excluded_targets', *config.CHECK_SWITCHES, 'route_anchor',
            'allowed_ipv4_subnets', 'required_ipv4_subnet', 'endpoint_intervals'}
IMMUTABLE = ('database', 'interface', 'endpoints_file')
RESET_PRESERVE = ('database', 'interface', 'raw_retention_days')


class Conflict(ValueError):
    pass


def token_path(profile):
    return profile.resolve().parent / '.admin-token'


def ensure_token(profile):
    path = token_path(profile)
    token = secrets.token_urlsafe(32)
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        existing = path.read_text(encoding='ascii').strip()
        if len(existing) < 32:
            raise ValueError('The existing admin token is too short; generate a new private token file')
        return existing
    with os.fdopen(fd, 'w', encoding='ascii') as handle:
        handle.write(token + '\n')
    return token


def _host_ok(authority):
    try:
        parsed = urlsplit('http://' + authority)
        return (parsed.hostname in ('127.0.0.1', 'localhost') and parsed.port is not None
                and parsed.netloc == authority and not parsed.username)
    except ValueError:
        return False


def _revision(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def _literal(value):
    if isinstance(value, dict):
        return '{ ' + ', '.join(json.dumps(key) + ' = ' + _literal(item) for key, item in value.items()) + ' }'
    if isinstance(value, list):
        return '[' + ', '.join(_literal(item) for item in value) + ']'
    if type(value) not in (str, bool, int, float):
        raise ValueError('TOML settings must be strings, numbers, booleans, lists or tables')
    return json.dumps(value, ensure_ascii=False, allow_nan=False)


def _table(values):
    return ''.join(f'{json.dumps(key)} = {_literal(value)}\n' for key, value in values.items())


def _render_toml(settings):
    body = _table({key: value for key, value in settings.items()
                   if key not in ('speed', 'endpoint_intervals') and (key != 'endpoints' or not value)})
    for target in settings.get('endpoints', []):
        body += '\n[[endpoints]]\n' + _table(target)
    for section in ('speed', 'endpoint_intervals'):
        if section in settings:
            body += f'\n[{section}]\n' + _table(settings[section])
    return body


def _atomic_write(path, text):
    with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent,
                                     prefix='.sentry-config-', delete=False) as handle:
        scratch = Path(handle.name)
        try:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        except BaseException:
            handle.close()
            scratch.unlink(missing_ok=True)
            raise
    try:
        os.replace(scratch, path)
    finally:
        scratch.unlink(missing_ok=True)


class Console:
    def __init__(self, paths, request_speed, *, manage_roles=False):
        self.paths = {config.load(path)['interface'] or 'system': path.resolve() for path in paths}
        self.profiles = {key: config.load(path) for key, path in self.paths.items()}
        self.default = next(iter(self.paths))
        self.token = ensure_token(self.paths[self.default])
        self.request_speed = request_speed
        self.lock = threading.RLock()
        self.dashboard = None
        self.roles = None
        self.portable = None
        if manage_roles:
            directory = self.paths[self.default].parent
            self.roles = InterfaceRoles(directory / 'interface-roles.json',
                                        {key: self._unit(key) for key in self.paths},
                                        {key: profile['database'] for key, profile in self.profiles.items()},
                                        _atomic_write)
            self.portable = portable.Sessions(directory, lambda: self.profiles)
            if self.roles.applied:
                self.portable.select(self._portable_interface(self.roles.roles))

    @staticmethod
    def _portable_interface(roles):
        return next((key for key, role in roles.items() if role == 'portable'), None)

    def close(self):
        with self.lock:
            if self.portable:
                self.portable.select(None, reason='service_stopped')
            if self.dashboard:
                self.dashboard.close()

    def start_dashboard(self, handler):
        self.dashboard = Feed(self.paths[self.default].parent, handler, _atomic_write)

    def documents(self):
        documents = {key: {'path': path, 'kind': 'profile', 'profiles': [key]} for key, path in self.paths.items()}
        inventories = {}
        for key, path in self.paths.items():
            if value := config.read_toml(path).get('endpoints_file'):
                inventory = (path.parent / value).resolve()
                number = inventories.setdefault(inventory, f'inventory-{len(inventories) + 1}')
                document = documents.setdefault(number, {'path': inventory, 'kind': 'inventory', 'profiles': []})
                document['profiles'].append(key)
        return documents

    def workspace(self):
        with self.lock:
            documents = self.documents()
            profiles = []
            for key, settings in self.profiles.items():
                sources = {item['name']: document for document, details in documents.items() if key in details['profiles']
                           for item in config.read_toml(details['path']).get('endpoints', [])}
                profiles.append({'id': key, 'name': settings['connection_name'], 'service': self.service_state(key),
                                 'speed_configured': bool(settings['speed']),
                                 'speed_provider': (settings['speed'] or {}).get('provider'),
                                 'targets': [{**item, 'interval_s': item.get('interval_s', settings['interval_s']),
                                              'document': sources.get(item['name'], key)} for item in settings['endpoints']]})
            operating = self.roles.snapshot() if self.roles else None
            if operating:
                for profile in profiles:
                    key = profile['id']
                    profile['role'] = operating['roles'].get(key)
                    profile['addresses'] = telemetry.interface_ipv4(key)
                    profile['link'] = probes.carrier(key)
            return {'profiles': profiles, 'default': self.default, 'operating': operating,
                    'documents': [{'id': key, 'name': doc['path'].name, 'kind': doc['kind'], 'profiles': doc['profiles']}
                                  for key, doc in documents.items()]}

    def _document(self, key):
        document = self.documents().get(key)
        if document is None:
            raise ValueError('Unknown configuration document')
        return document

    def document(self, key):
        with self.lock:
            doc = self._document(key)
            text = doc['path'].read_text(encoding='utf-8')
            return {'id': key, 'kind': doc['kind'], 'text': text, 'revision': _revision(text),
                    'values': config.read_toml(doc['path'])}

    def _prepare(self, doc, existing, body):
        operation = body.get('operation')
        if operation == 'text':
            if not isinstance(body.get('text'), str):
                raise ValueError('Expected TOML text')
            return body['text']
        values = dict(existing)
        if operation == 'settings' and doc['kind'] == 'profile':
            patch = body.get('values')
            if not isinstance(patch, dict) or set(patch) - SETTINGS:
                raise ValueError('Unknown or unsupported settings')
            for key, value in patch.items():
                if value is None:
                    values.pop(key, None)
                else:
                    values[key] = value
        elif operation in ('target', 'remove-target'):
            targets = list(values.get('endpoints', []))
            name = body.get('original_name')
            index = next((i for i, item in enumerate(targets) if item['name'] == name), None)
            if name is not None and index is None:
                raise ValueError('The original target is not in this document')
            if operation == 'remove-target' and index is not None:
                targets.pop(index)
            elif operation == 'target' and isinstance(body.get('target'), dict):
                target = body['target']
                if index is None:
                    targets.append(target)
                else:
                    if target.get('name') != name:
                        raise ValueError('Keep the target ID to retain its monitoring identity')
                    targets[index] = target
            else:
                raise ValueError('Expected a target to save or remove')
            values['endpoints'] = targets
        else:
            raise ValueError('Unsupported configuration operation')
        return _render_toml(values)

    def save(self, body):
        with self.lock:
            doc = self._document(body.get('document'))
            path = doc['path']
            old = path.read_text(encoding='utf-8')
            if body.get('revision') != _revision(old):
                raise Conflict('The config changed on disk. Reopen it before saving.')
            existing = config.read_toml(path)
            candidate = self._prepare(doc, existing, body)
            overrides = {path: candidate}
            proposed = config.read_toml(path, overrides)
            if doc['kind'] == 'profile' and any(proposed.get(key) != existing.get(key) for key in IMMUTABLE):
                raise ValueError('Interface, database, and inventory path are managed by the deployment')
            if doc['kind'] == 'inventory' and set(proposed) != {'endpoints'}:
                raise ValueError('An inventory contains only [[endpoints]] entries')
            loaded = {key: config.load(profile, overrides) for key, profile in self.paths.items()}
            if path.read_text(encoding='utf-8') != old:
                raise Conflict('The config changed on disk. Reopen it before saving.')
            _atomic_write(path, candidate)
            self.profiles = loaded
            return {'message': 'Saved. Restart the affected collectors to use the new settings.',
                    'affected_profiles': doc['profiles']}

    def reset_configuration(self, body):
        if body.get('confirm') is not True:
            raise ValueError('Confirm the configuration reset')
        originals = {path: path.read_text(encoding='utf-8') for path in self.paths.values()}
        replacements = {}
        for path in originals:
            values = config.read_toml(path, originals)
            defaults = {key: values[key] for key in RESET_PRESERVE if key in values}
            defaults['endpoints'] = []
            if defaults != values:
                replacements[path] = _render_toml(defaults)
        loaded = {key: config.load(path, {**originals, **replacements}) for key, path in self.paths.items()}
        written = []
        try:
            for path, original in originals.items():
                if path.read_text(encoding='utf-8') != original:
                    raise Conflict('The configuration changed on disk. Review it before resetting.')
                if path in replacements:
                    _atomic_write(path, replacements[path])
                    written.append(path)
        except (ValueError, OSError):
            restore_failed = []
            for path in reversed(written):
                try:
                    if path.read_text(encoding='utf-8') == replacements[path]:
                        _atomic_write(path, originals[path])
                    else:
                        restore_failed.append(path.name)
                except OSError:
                    restore_failed.append(path.name)
            if restore_failed:
                self.profiles = {key: config.load(path) for key, path in self.paths.items()}
                raise ValueError('Reset could not restore these files: ' + ', '.join(restore_failed))
            raise
        self.profiles = loaded
        affected = [key for key, path in self.paths.items() if path in replacements]
        message = ('Configuration reset. Restart the affected collectors to apply it.'
                   if affected else 'Configuration already uses defaults.')
        return {'message': message, 'affected_profiles': affected}

    def _unit(self, key):
        stem = self.paths[key].stem
        return f'sentry@{stem}.service' if stem in ('wifi', 'home-ethernet') and shutil.which('systemctl') else None

    def service_state(self, key):
        unit = self._unit(key)
        if not unit:
            return {'available': False, 'state': 'external'}
        try:
            output = subprocess.run(['systemctl', '--user', 'show', unit, '-p', 'LoadState', '-p', 'ActiveState'],
                                    capture_output=True, text=True, timeout=2)
        except (OSError, subprocess.TimeoutExpired):
            return {'available': False, 'state': 'external'}
        properties = dict(line.split('=', 1) for line in output.stdout.splitlines() if '=' in line)
        return {'unit': unit, 'available': properties.get('LoadState') == 'loaded',
                'state': properties.get('ActiveState', 'external')}

    def action(self, body):
        with self.lock:
            return self._action(body)

    def _action(self, body):
        key, action = body.get('profile'), body.get('action')
        if action == 'reset-configuration':
            return self.reset_configuration(body)
        if self.roles and action in ('setup-arm', 'setup-cancel'):
            armed = action == 'setup-arm'
            self.roles.arm_setup(armed)
            return {'message': (f'Setup Mode is scheduled. After reboot, join {self.roles.hotspot_ssid}.'
                                if armed else 'Setup Mode request cancelled.')}
        if action == 'setup-exit' and self.roles:
            try:
                self.roles.exit_setup()
            finally:
                if self.portable:
                    self.portable.select(self._portable_interface(self.roles.roles) if self.roles.applied else None)
            return {'message': 'Exited Setup Mode. Saved interface roles are active.'}
        if action == 'roles' and self.roles:
            roles = validate_roles(body.get('roles'))
            current = self._portable_interface(self.roles.roles)
            selected = self._portable_interface(roles)
            if self.portable and current != selected:
                self.portable.select(None)
            try:
                self.roles.configure(roles)
            finally:
                if self.portable:
                    self.portable.select(self._portable_interface(self.roles.roles) if self.roles.applied else None)
            return {'message': ('Saved interface roles for after Setup Mode.' if self.roles.setup and self.roles.setup.active
                                else 'Interface roles saved.')}
        if action in ('portable-run', 'portable-stop', 'portable-script') and self.portable:
            return self.portable.action(action, body)
        if key not in self.profiles:
            raise ValueError('Unknown profile')
        if self.roles and action in ('start', 'restart', 'speed', 'baseline') and self.roles.roles.get(key) != 'sentry':
            raise ValueError('Set this interface to Sentry before requesting collector work')
        settings = self.profiles[key]
        if action in ('start', 'stop', 'restart'):
            service = self.service_state(key)
            if not service['available']:
                raise ValueError('This collector is managed outside systemd')
            result = subprocess.run(['systemctl', '--user', '--no-block', action, service['unit']],
                                    capture_output=True, text=True, timeout=5)
            if result.returncode:
                raise ValueError(result.stderr.strip() or 'The service request failed')
            return {'message': f'{action.capitalize()} requested for {settings["connection_name"]}.'}
        if action == 'speed':
            queued = self.request_speed(settings)
            return {'message': 'Speed request is queued. Review results in Logs.' if queued else
                               'A speed request is already queued.'}
        if action == 'baseline':
            minutes = body.get('minutes', settings['baseline_window_min'])
            fresh = body.get('fresh', False)
            speed = body.get('speed', False)
            if type(minutes) is not int or not 10 <= minutes <= 60 or type(fresh) is not bool or type(speed) is not bool:
                raise ValueError('Use a baseline window from 10 to 60 minutes')
            queued = baselines.queue(settings, minutes, fresh, speed)
            return {'message': 'Baseline request is queued. Review results in Logs.' if queued else
                               'A baseline request is already queued.'}
        raise ValueError('Unknown action')

    def handle(self, handler, path, method, query, raw=b''):
        authority = handler.headers.get('Host', '')
        if not _host_ok(authority):
            handler.send_payload(403, {'error': 'Local host required'})
            return
        if not path.startswith('/admin/api/'):
            handler.send_payload(404, {'error': 'Use the Sentry desktop administrator'})
            return
        auth = handler.headers.get('Authorization', '')
        if not auth.startswith('Bearer ') or not hmac.compare_digest(auth[7:].encode(), self.token.encode()):
            handler.send_payload(401, {'error': 'An admin token is required'})
            return
        try:
            if method == 'GET' and path == '/admin/api/workspace':
                payload = self.workspace()
            elif method == 'GET' and path == '/admin/api/document':
                payload = self.document(query.get('id', [''])[0])
            elif method == 'GET' and path == '/admin/api/dashboard' and self.dashboard:
                payload = self.dashboard.snapshot()
                if self.roles:
                    payload['grafana_port'] = grafana_setup.installed_port()
            elif method == 'GET' and self.portable and path in ('/admin/api/portable', '/admin/api/portable/report'):
                detail = path.endswith('/report')
                values = query.get('id' if detail else 'before', [])
                identifier = int(values[0]) if values else None
                if len(values) > 1 or (detail and identifier is None) or (
                        identifier is not None and not 1 <= identifier < 2**63):
                    raise ValueError('Invalid portable assessment ID')
                payload = self.portable.report(identifier) if detail else self.portable.history(identifier)
            elif method == 'POST' and path in ('/admin/api/save', '/admin/api/action', '/admin/api/dashboard'):
                if handler.headers.get('Origin') != 'http://' + authority:
                    handler.send_payload(403, {'error': 'Use the control panel on this origin'})
                    return
                if handler.headers.get_content_type() != 'application/json':
                    raise ValueError('Expected a JSON request')
                body = json.loads(raw)
                if not isinstance(body, dict):
                    raise ValueError('Expected a JSON object')
                if path.endswith('/dashboard'):
                    if not self.dashboard:
                        raise ValueError('Dashboard data settings are unavailable')
                    payload = self.dashboard.configure(body)
                    if payload is None:
                        raise Conflict('Dashboard settings changed. Reopen them before saving.')
                else:
                    payload = self.save(body) if path.endswith('/save') else self.action(body)
            else:
                handler.send_payload(404, {'error': 'Unknown admin route'})
                return
        except Conflict as exc:
            handler.send_payload(409, {'error': str(exc)})
            return
        except (TypeError, ValueError, OSError, sqlite3.Error, subprocess.TimeoutExpired) as exc:
            handler.send_payload(400, {'error': str(exc)})
            return
        handler.send_payload(200, payload)
