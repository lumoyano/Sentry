"""Load and validate the operator's TOML configuration."""

import hashlib
import ipaddress
import json
import re
import tomllib
from urllib.parse import urlsplit


def _number(mapping, key, default, low, high, kind):
    value = mapping.get(key, default)
    if type(value) not in kind or not low <= value <= high:
        raise ValueError(f'{key} must be a number from {low} through {high}')
    return value


def _validate_url(url):
    if not isinstance(url, str) or any(ord(char) < 33 or ord(char) > 126 for char in url):
        raise ValueError('Use an ASCII HTTP URL with a literal IPv4 address')
    target = urlsplit(url)
    if target.scheme != 'http' or target.username is not None or target.fragment or target.port == 0:
        raise ValueError('Use an HTTP URL without credentials or a fragment')
    ipaddress.IPv4Address(target.hostname)


def load(path):
    with path.open('rb') as handle:
        raw = tomllib.load(handle)
    unknown = set(raw) - {
        'database', 'interface', 'interval_s', 'probe_timeout_s', 'latency_threshold_ms',
        'failure_confirmations', 'recovery_confirmations', 'raw_retention_days',
        'hourly_interval_s', 'hourly_speed', 'baseline_hour', 'endpoints', 'speed',
    }
    if unknown:
        raise ValueError(f'Unknown settings: {", ".join(sorted(unknown))}')
    interface = raw.get('interface')
    if interface is not None and (not isinstance(interface, str) or not re.fullmatch(r'[\w.-]{1,15}', interface, re.ASCII)
                                  or interface in ('.', '..') or interface.startswith('-')):
        raise ValueError('Invalid interface name')
    database = raw.get('database', '.state/sentry.sqlite3')
    if not isinstance(database, str) or not database.strip():
        raise ValueError('database must be a file path')
    if type(raw.get('hourly_speed', False)) is not bool:
        raise ValueError('hourly_speed must be true or false')
    endpoints = raw.get('endpoints', [])
    if not isinstance(endpoints, list) or not 1 <= len(endpoints) <= 16:
        raise ValueError('Configure 1–16 endpoints')
    seen = {'ethernet', 'speed_peer'}
    for endpoint in endpoints:
        if not isinstance(endpoint, dict) or set(endpoint) - {
            'name', 'role', 'url', 'ping', 'expected_body', 'hourly_url', 'hourly_expected_body',
        }:
            raise ValueError('Invalid endpoint settings')
        name = endpoint.get('name', '')
        if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,40}', name) or name in seen:
            raise ValueError(f'Invalid or duplicate endpoint name: {name}')
        seen.add(name)
        if endpoint.get('role') not in ('gateway', 'uplink', 'service') or ('ping' in endpoint) == ('url' in endpoint):
            raise ValueError(f'{name} needs a valid role and exactly one ping address or HTTP URL')
        if 'ping' in endpoint:
            if not isinstance(endpoint['ping'], str):
                raise ValueError(f'{name}: ping must be a literal IPv4 string')
            ipaddress.IPv4Address(endpoint['ping'])
            if not interface or 'expected_body' in endpoint:
                raise ValueError(f'{name}: ping requires an interface and accepts no expected body')
        else:
            _validate_url(endpoint['url'])
        if 'hourly_url' in endpoint:
            _validate_url(endpoint['hourly_url'])
            primary_ip = endpoint['ping'] if 'ping' in endpoint else urlsplit(endpoint['url']).hostname
            if urlsplit(endpoint['hourly_url']).hostname != primary_ip:
                raise ValueError(f'{name}: hourly_url must use the same IPv4 address as the regular check')
        elif 'hourly_expected_body' in endpoint:
            raise ValueError(f'{name}: hourly_expected_body requires hourly_url')
        for key in ('expected_body', 'hourly_expected_body'):
            body = endpoint.get(key, '')
            if not isinstance(body, str) or len(body.encode()) > 256:
                raise ValueError(f'{name}: {key} must be at most 256 bytes')
    interval = _number(raw, 'interval_s', 5, 1, 60, (int,))
    speed = raw.get('speed')
    if speed is not None:
        if not isinstance(speed, dict) or set(speed) - {'url', 'bytes', 'timeout_s', 'min_mbps', 'cooldown_s', 'confirmations', 'max_tests_per_day'}:
            raise ValueError('Invalid speed settings')
        _validate_url(speed.get('url'))
        speed = {
            'url': speed['url'], 'bytes': _number(speed, 'bytes', 2 * 1024**2, 64 * 1024, 4 * 1024**2, (int,)),
            'timeout_s': _number(speed, 'timeout_s', 8, 1, 30, (int, float)),
            'min_mbps': _number(speed, 'min_mbps', 10, 0.01, 10000, (int, float)),
            'cooldown_s': _number(speed, 'cooldown_s', 300, 30, 3600, (int,)),
            'max_tests_per_day': _number(speed, 'max_tests_per_day', 12, 1, 24, (int,)),
            'confirmations': _number(speed, 'confirmations', 2, 2, 10, (int,)),
        }
    if raw.get('hourly_speed') and speed is None:
        raise ValueError('hourly_speed requires a speed peer')
    passive_endpoints = [{key: value for key, value in endpoint.items() if not key.startswith('hourly_')}
                         for endpoint in endpoints]
    measurement_setup = {'interface': interface, 'endpoints': sorted(passive_endpoints, key=lambda endpoint: endpoint['name']),
                         'speed': {'url': speed['url'], 'bytes': speed['bytes']} if speed else None}
    configuration_id = hashlib.sha256(json.dumps(measurement_setup, sort_keys=True).encode()).hexdigest()
    return {
        'database': (path.parent / database).resolve(), 'interface': interface, 'endpoints': endpoints,
        'configuration_id': configuration_id,
        'interval_s': interval, 'probe_timeout_s': _number(raw, 'probe_timeout_s', 1, 0.05, min(interval, 5), (int, float)),
        'latency_threshold_ms': _number(raw, 'latency_threshold_ms', 250, 1, 60000, (int, float)),
        'failure_confirmations': _number(raw, 'failure_confirmations', 2, 1, 10, (int,)),
        'recovery_confirmations': _number(raw, 'recovery_confirmations', 2, 1, 10, (int,)),
        'raw_retention_days': _number(raw, 'raw_retention_days', 7, 1, 30, (int,)),
        'hourly_interval_s': _number(raw, 'hourly_interval_s', 3600, 60, 86400, (int,)),
        'hourly_speed': raw.get('hourly_speed', False), 'speed': speed,
        'baseline_hour': _number(raw, 'baseline_hour', 3, 0, 23, (int,)),
    }
