"""Sentry management requests over a local port or an SSH tunnel."""

import http.client
import json
from urllib.parse import urlencode


class Client:
    def __init__(self, port, token=''):
        self.port = port
        self.token = token

    def request(self, path, body=None, *, text=False):
        headers = {}
        if self.token:
            headers['Authorization'] = 'Bearer ' + self.token
        data = None
        if body is not None:
            data = json.dumps(body, allow_nan=False).encode()
            headers.update({'Content-Type': 'application/json', 'Origin': f'http://127.0.0.1:{self.port}'})
        conn = http.client.HTTPConnection('127.0.0.1', self.port, timeout=6)
        try:
            conn.request('GET' if body is None else 'POST', path, body=data, headers=headers)
            response = conn.getresponse()
            raw = response.read().decode('utf-8')
        finally:
            conn.close()
        if response.status != 200:
            error = json.loads(raw).get('error') if response.headers.get_content_type() == 'application/json' else None
            raise ValueError(error or f'Sentry returned HTTP {response.status}')
        return raw if text else json.loads(raw)

    def admin(self, name, body=None):
        return self.request('/admin/api/' + name, body)

    def document(self, name):
        return self.admin('document?' + urlencode({'id': name}))
