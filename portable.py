"""Connection-triggered, locally saved Portable assessments."""

import ipaddress
import json
import os
import sqlite3
import threading
import time
from contextlib import closing
from urllib.parse import urlsplit

import network_check
import portable_script
import probes
import telemetry
from resolver import Resolver
from storage import connect, utc
from target_details import display_destination


POLL_SECONDS = .5
ADDRESS_WAIT_SECONDS = 15
PAGE_SIZE = 30


def _assigned(addresses):
    return any(not ipaddress.IPv4Interface(address).ip.is_link_local for address in addresses)


class Sessions:
    def __init__(self, directory, profiles):
        self.path = directory / '.portable' / 'sessions.sqlite3'
        self.path.parent.mkdir(mode=0o700, exist_ok=True)
        self.script = directory / 'portable-diagnostic.sh'
        self.profiles = profiles
        self.lock = threading.RLock()
        self.interface = None
        self.connected = False
        self.watcher = self.worker = self.current = None
        self.stop_watcher = threading.Event()
        self.cancel = threading.Event()
        self.stop_reason = self.error = None
        with closing(connect(self.path)) as db, db:
            db.execute('CREATE TABLE IF NOT EXISTS sessions (id INTEGER PRIMARY KEY, report TEXT NOT NULL)')
            rows = db.execute("SELECT id,report FROM sessions WHERE json_extract(report,'$.state')='running'").fetchall()
            for row in rows:
                record = json.loads(row['report'])
                if record.get('script', {}).get('state') == 'running':
                    record['script'].update(state='aborted', reason='service_restart')
                ended = utc(time.time())
                record.update(state='aborted', stage='finished', reason='service_restart', ended_at=ended, updated_at=ended)
                db.execute('UPDATE sessions SET report=? WHERE id=?', (json.dumps(record), row['id']))

    def select(self, interface, *, reason='mode_changed'):
        if interface == self.interface:
            return
        with self.lock:
            self.stop_watcher.set()
            self._cancel(reason)
        if self.watcher:
            self.watcher.join()
        if self.worker:
            self.worker.join()
        with self.lock:
            self.interface, self.connected, self.current, self.error = interface, False, None, None
            self.watcher = self.worker = None
            if interface:
                self.stop_watcher = threading.Event()
                self.watcher = threading.Thread(target=self._watch, args=(interface,), daemon=True)
                self.watcher.start()

    def _cancel(self, reason):
        if self.worker and self.worker.is_alive() and not self.cancel.is_set():
            self.stop_reason = reason
            self.cancel.set()

    def _watch(self, interface):
        while not self.stop_watcher.is_set():
            link = probes.carrier(interface)
            with self.lock:
                if self.stop_watcher.is_set():
                    break
                up = link['result'] == 'pass'
                if not up and self.connected:
                    reason = link['reason'] or 'test_link_down'
                    if self._working():
                        self._cancel(reason)
                    elif self.current:
                        try:
                            self._save(self.current, disconnected_at=utc(time.time()), disconnect_reason=reason)
                        except (OSError, sqlite3.Error) as exc:
                            self.error = str(exc)
                    self.connected, self.current = False, None
                elif up and not self.connected and not self._working():
                    try:
                        self._start(interface, False)
                    except (OSError, sqlite3.Error) as exc:
                        self.error = str(exc)
                    else:
                        self.connected = True
            self.stop_watcher.wait(POLL_SECONDS)

    def _working(self):
        return self.worker is not None and self.worker.is_alive()

    def _save(self, record, **updates):
        with self.lock:
            updated = {**record, **updates, 'updated_at': utc(time.time())}
            with closing(connect(self.path)) as db, db:
                db.execute('UPDATE sessions SET report=? WHERE id=?', (json.dumps(updated), record['id']))
            record.update(updated)

    def _start(self, interface, include_targets):
        now = utc(time.time())
        record = {'interface': interface, 'state': 'running', 'stage': 'reading_link',
                  'started_at': now, 'updated_at': now, 'checks': {}, 'include_targets': include_targets}
        with closing(connect(self.path)) as db, db:
            identifier = db.execute('INSERT INTO sessions(report) VALUES(?)', (json.dumps(record),)).lastrowid
        record['id'] = identifier
        self.current = record
        self.error = None
        self._launch(record, self._assess, self.profiles()[interface])

    def _launch(self, record, work, *args):
        self.stop_reason = None
        self.cancel = threading.Event()
        self.worker = threading.Thread(target=self._run, args=(record, work, *args), daemon=True)
        self.worker.start()

    def _run(self, record, work, *args):
        error = None
        try:
            work(record, *args)
        except (ValueError, OSError, sqlite3.Error) as exc:
            error = str(exc)
        with self.lock:
            reason = self.stop_reason or error or record.get('connection_result')
            state = 'aborted' if self.cancel.is_set() else 'failed' if error else 'complete'
            script = record.get('script')
            updates = {}
            if script and script['state'] == 'running':
                updates['script'] = {**script, 'state': state, 'reason': reason}
            try:
                self._save(record, state=state, stage='finished', reason=reason, ended_at=utc(time.time()), **updates)
            except (OSError, sqlite3.Error) as exc:
                self.error = str(exc)

    def _assess(self, record, profile):
        interface = record['interface']
        if self.cancel.is_set():
            return
        facts = network_check.run(interface)
        self._save(record, facts=facts)
        if not _assigned(facts['link']['addresses']):
            self._save(record, stage='waiting_for_ipv4')
            deadline = time.monotonic() + ADDRESS_WAIT_SECONDS
            while time.monotonic() < deadline and not self.cancel.wait(POLL_SECONDS):
                if _assigned(telemetry.interface_ipv4_prefixes(interface)):
                    break
            if self.cancel.is_set():
                return
            facts = network_check.run(interface)
            self._save(record, facts=facts)
        link = facts['link']
        if link['carrier']['result'] != 'pass':
            with self.lock:
                self._cancel(link['carrier']['reason'] or 'test_link_down')
            return
        result = ('ipv4_assigned' if _assigned(link['addresses']) else
                  'link_local_only' if link['addresses'] else 'no_ipv4_address')
        self._save(record, connection_result=result)
        if not record['include_targets']:
            return
        self._save(record, stage='checking_targets')
        routes = telemetry.RouteInspector(interface)
        dns = next((server for server in link['dns_servers'] if routes.lookup(server)), None)
        resolver = Resolver(dns, interface) if dns else None
        for target in profile['endpoints']:
            options = [(target.get('ping') or target['url'], target)]
            if 'hourly_url' in target:
                options.append((target['hourly_url'], {'url': target['hourly_url'],
                                                       'expected_status': target.get('hourly_expected_status', 200),
                                                       'expected_body': target.get('hourly_expected_body')}))
            for index, (address, endpoint) in enumerate(options):
                if self.cancel.is_set():
                    return
                host = endpoint.get('ping') or urlsplit(address).hostname
                if not link['addresses']:
                    reading = probes.result('skipped', 'no_interface_ipv4', destination=display_destination(address))
                elif resolver is None and host != '@gateway' and network_check._ipv4(host) is None:
                    reading = probes.result('unavailable', 'dns_server_has_no_interface_route',
                                            destination=display_destination(address))
                else:
                    reading = probes.check(endpoint, interface, profile['probe_timeout_s'], resolver, routes)
                name = target['name'] + (':http' if index else '')
                self._save(record, checks={**record['checks'], name: {**reading, 'observed_at': utc(time.time())}})

    def _script_available(self):
        try:
            return os.name == 'posix' and portable_script.trusted(self.script.lstat())
        except OSError:
            return False

    def _run_script(self, record):
        if not self.cancel.is_set():
            result = portable_script.run(self.script, record['interface'], record['id'], self.cancel)
            self._save(record, script=result)

    def action(self, action, body):
        with self.lock:
            if action == 'portable-stop' and self._working():
                self._cancel('operator_stopped')
                return {'message': 'Stopping portable assessment.'}
            if not self.interface or not self.connected or probes.carrier(self.interface)['result'] != 'pass':
                raise ValueError('Connect the interface assigned to Portable')
            if self._working():
                raise ValueError('A portable assessment is already running')
            if action == 'portable-run':
                include_targets = body.get('include_targets', False)
                if type(include_targets) is not bool:
                    raise ValueError('Choose whether to include configured targets')
                self._start(self.interface, include_targets)
                return {'message': 'Portable assessment started.'}
            if action == 'portable-script':
                if (not self.current or self.current['state'] != 'complete' or 'script' in self.current
                        or type(body.get('id')) is not int or body['id'] != self.current['id']):
                    raise ValueError('Choose the current completed assessment')
                if not self._script_available():
                    raise ValueError('Install a regular, private portable-diagnostic.sh on the Pi')
                self._save(self.current, state='running', stage='running_script', ended_at=None, script={'state': 'running'})
                self._launch(self.current, self._run_script)
                return {'message': 'Local diagnostic started.'}
            raise ValueError('No portable assessment is running')

    def history(self, before=None):
        with self.lock, closing(connect(self.path, read_only=True)) as db:
            rows = db.execute(
                "SELECT id, json_remove(report,'$.facts.checks','$.checks','$.script.output') AS summary, "
                "(SELECT count(*) FROM json_each(report,'$.checks')) AS checks FROM sessions "
                "WHERE id<? ORDER BY id DESC LIMIT ?", (before or 2**63 - 1, PAGE_SIZE + 1)).fetchall()
            return {'interface': self.interface, 'connected': self.connected, 'running': self._working(),
                    'current_id': self.current['id'] if self.current else None,
                    'can_run_script': bool(self.current and self.current['state'] == 'complete'
                                           and 'script' not in self.current and self._script_available()),
                    'error': self.error,
                    'sessions': [{**json.loads(row['summary']), 'id': row['id'], 'check_count': row['checks']}
                                 for row in rows[:PAGE_SIZE]],
                    'before': rows[PAGE_SIZE - 1]['id'] if len(rows) > PAGE_SIZE else None}

    def report(self, identifier):
        with closing(connect(self.path, read_only=True)) as db:
            row = db.execute('SELECT report FROM sessions WHERE id=?', (identifier,)).fetchone()
        if row is None:
            raise ValueError('Unknown portable assessment')
        return {**json.loads(row['report']), 'id': identifier}
