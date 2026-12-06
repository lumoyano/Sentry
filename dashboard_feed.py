"""An independently bound, token-protected, read-only dashboard data feed."""

import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import telemetry


DEFAULT = {'enabled': False, 'address': '127.0.0.1', 'port': 8770, 'origin': '', 'token': ''}


def _addresses():
    assigned = {item['local'] for row in telemetry._ip_json('addr', 'show') for item in row.get('addr_info', [])
                if item.get('family') == 'inet' and 'local' in item}
    return sorted(assigned | {'127.0.0.1'})


def _validate(values):
    if (set(values) != set(DEFAULT) or type(values['enabled']) is not bool or type(values['port']) is not int
            or not isinstance(values['address'], str)):
        raise ValueError('Expected dashboard listener settings')
    address = ipaddress.IPv4Address(values['address'])
    if address.is_unspecified or address.is_multicast or int(address) == 0xffffffff or not 1024 <= values['port'] <= 65535:
        raise ValueError('Choose one interface IPv4 address and a port from 1024 to 65535')
    if not isinstance(values['token'], str) or (values['enabled'] and len(values['token']) < 32):
        raise ValueError('The dashboard feed requires a separate access token')
    origin = values['origin']
    if not isinstance(origin, str) or any(not char.isascii() or char.isspace() or not char.isprintable() for char in origin):
        raise ValueError('Use one HTTP or HTTPS dashboard origin')
    if origin:
        parsed = urlsplit(origin)
        if (parsed.scheme not in ('http', 'https') or not parsed.hostname or parsed.username is not None or parsed.path
                or parsed.query or parsed.fragment or origin != f'{parsed.scheme}://{parsed.netloc}'):
            raise ValueError('Use an origin such as https://dashboard.example, without a path')
        if parsed.port == 0:
            raise ValueError('The dashboard origin port must be between 1 and 65535')


def _revision(values):
    return hashlib.sha256(json.dumps(values, sort_keys=True).encode()).hexdigest()


class Feed:
    def __init__(self, directory, api_handler, write):
        self.path = Path(directory) / 'dashboard-feed.json'
        self.api_handler = api_handler
        self.write = write
        self.values = dict(DEFAULT)
        self.server = None
        self.error = None
        self.lock = threading.RLock()
        try:
            if self.path.exists():
                values = json.loads(self.path.read_text(encoding='utf-8'))
                if not isinstance(values, dict):
                    raise ValueError('Expected a dashboard settings object')
                _validate(values)
                self.values = values
                if values['enabled']:
                    self.server = self._listen(values)
        except (ValueError, TypeError, OSError) as exc:
            self.error = str(exc)

    def _listen(self, values):
        if values['address'] not in _addresses():
            raise ValueError('The dashboard address is not currently assigned to the Pi')

        class ReadOnly(self.api_handler):
            def log_message(self, *_args):
                pass

            def end_headers(self):
                origin = self.server.policy['origin']
                if origin and self.headers.get('Origin') == origin:
                    self.send_header('Access-Control-Allow-Origin', origin)
                    self.send_header('Vary', 'Origin')
                super().end_headers()

            def _accept_data_route(self):
                if not urlsplit(self.path).path.startswith('/v1/'):
                    self.send_payload(404, {'error': 'Only read-only data routes are served here'})
                    return False
                origin = self.headers.get('Origin')
                if origin is not None and origin != self.server.policy['origin']:
                    self.send_payload(403, {'error': 'Dashboard origin is not allowed'})
                    return False
                return True

            def do_GET(self):
                if not self._accept_data_route():
                    return
                expected = 'Bearer ' + self.server.policy['token']
                if not hmac.compare_digest(self.headers.get('Authorization', '').encode(), expected.encode()):
                    self.send_payload(401, {'error': 'A dashboard access token is required'})
                    return
                super().do_GET()

            def do_OPTIONS(self):
                if not self._accept_data_route():
                    return
                if (not self.headers.get('Origin') or self.headers.get('Access-Control-Request-Method') != 'GET'
                        or set(part.strip().lower() for part in
                               self.headers.get('Access-Control-Request-Headers', '').split(',') if part.strip())
                        - {'authorization'}):
                    self.send_payload(405, {'error': 'Only GET with an Authorization header is allowed'})
                    return
                self.send_response(204)
                self.send_header('Access-Control-Allow-Methods', 'GET')
                self.send_header('Access-Control-Allow-Headers', 'Authorization')
                self.end_headers()

            def do_POST(self):
                self.send_payload(405, {'error': 'The dashboard feed is read-only'})

        class Listener(ThreadingHTTPServer):
            allow_reuse_address = os.name != 'nt'

        try:
            server = Listener((values['address'], values['port']), ReadOnly)
        except OSError as exc:
            raise ValueError(f"Could not listen on {values['address']}:{values['port']}: {exc.strerror}") from exc
        server.policy = values
        threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .2}, daemon=True).start()
        return server

    def snapshot(self):
        with self.lock:
            return {**self.values, 'revision': _revision(self.values), 'addresses': _addresses(),
                    'listening': self.server is not None, 'error': self.error,
                    'url': f"http://{self.values['address']}:{self.values['port']}/v1/" if self.server else None}

    def configure(self, body):
        with self.lock:
            if body.get('revision') != _revision(self.values):
                return None
            values = {key: body.get(key) for key in ('enabled', 'address', 'port', 'origin')}
            rotate = body.get('rotate_token', False)
            if type(rotate) is not bool:
                raise ValueError('Invalid token rotation request')
            values['token'] = (secrets.token_urlsafe(32) if rotate or (values['enabled'] and not self.values['token'])
                               else self.values['token'])
            _validate(values)
            old = self.server
            server = None
            if values['enabled']:
                server = old if old and old.server_address == (values['address'], values['port']) else self._listen(values)
            try:
                self.write(self.path, json.dumps(values, indent=2) + '\n')
            except BaseException:
                if server is not None and server is not old:
                    self._stop(server)
                raise
            self.values, self.server, self.error = values, server, None
            if server:
                server.policy = values
            if old and old is not server:
                self._stop(old)
            return self.snapshot()

    @staticmethod
    def _stop(server):
        server.shutdown()
        server.server_close()

    def close(self):
        with self.lock:
            if self.server:
                self._stop(self.server)
                self.server = None
