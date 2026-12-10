"""Load and validate the operator's TOML configuration."""

import hashlib
import ipaddress
import json
import re
import tomllib
from urllib.parse import urlencode, urlsplit


CLOUDFLARE = 'https://speed.cloudflare.com'
CHECK_SWITCHES = ('regular_checks', 'hourly_checks', 'baseline_capture')


def _number(mapping, key, default, low, high, kind):
    value = mapping.get(key, default)
    if type(value) not in kind or not low <= value <= high:
        raise ValueError(f'{key} must be a number from {low} through {high}')
    return value


def _validate_host(host, dns_server, *, require_dns=True):
    if not isinstance(host, str) or not host:
        raise ValueError('Use an IPv4 address or DNS name')
    try:
        ipaddress.IPv4Address(host)
        return
    except ipaddress.AddressValueError:
        pass
    name = host.rstrip('.')
    if len(name) > 253 or any(not re.fullmatch(r'[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?', label)
                              for label in name.split('.')):
        raise ValueError(f'Invalid IPv4 address or DNS name: {host}')
    if require_dns and not dns_server:
        raise ValueError(f'{host}: configure dns_server to use DNS names')


def _validate_url(url, dns_server, *, require_dns=True):
    if not isinstance(url, str) or any(ord(char) < 33 or ord(char) > 126 for char in url):
        raise ValueError('Use an ASCII HTTP or HTTPS URL')
    target = urlsplit(url)
    if target.scheme not in ('http', 'https') or target.username is not None or target.fragment or target.port == 0:
        raise ValueError('Use an HTTP or HTTPS URL without credentials or a fragment')
    _validate_host(target.hostname, dns_server, require_dns=require_dns)


def read_toml(path, overrides=None):
    path = path.resolve()
    if overrides and path in overrides:
        return tomllib.loads(overrides[path])
    with path.open('rb') as handle:
        return tomllib.load(handle)


def load(path, overrides=None):
    raw = read_toml(path, overrides)
    unknown = set(raw) - {
        'database', 'interface', 'interval_s', 'probe_timeout_s', 'latency_threshold_ms',
        'failure_confirmations', 'recovery_confirmations', 'raw_retention_days',
        'hourly_interval_s', 'hourly_speed', 'baseline_hour', 'baseline_window_min', 'baseline_min_coverage',
        'baseline_speed', 'endpoints', 'speed', 'excluded_targets', *CHECK_SWITCHES,
        'connection_name', 'connection_medium', 'record_ssid', 'dns_server',
        'required_ipv4_subnet', 'allowed_ipv4_subnets', 'endpoints_file', 'endpoint_intervals', 'route_anchor',
    }
    if unknown:
        raise ValueError(f'Unknown settings: {", ".join(sorted(unknown))}')
    interface = raw.get('interface')
    if interface is not None and (not isinstance(interface, str) or not re.fullmatch(r'[\w.-]{1,15}', interface, re.ASCII)
                                  or interface in ('.', '..') or interface.startswith('-')):
        raise ValueError('Invalid interface name')
    medium = raw.get('connection_medium', ('wifi' if interface and interface.startswith('wl') else
                                           'ethernet' if interface else 'system'))
    if medium not in ('wifi', 'ethernet', 'system') or (interface is None) != (medium == 'system'):
        raise ValueError('connection_medium must match the configured interface (wifi, ethernet, or system)')
    connection_name = raw.get('connection_name', interface or 'System connection')
    if not isinstance(connection_name, str) or not 1 <= len(connection_name) <= 60 or not connection_name.isprintable():
        raise ValueError('connection_name must be 1–60 printable characters')
    if type(raw.get('record_ssid', False)) is not bool:
        raise ValueError('record_ssid must be true or false')
    required_subnet = raw.get('required_ipv4_subnet')
    if required_subnet is not None:
        if not interface or not isinstance(required_subnet, str) or '/' not in required_subnet:
            raise ValueError('required_ipv4_subnet needs an interface and IPv4 prefix in CIDR form')
        required_subnet = ipaddress.IPv4Network(required_subnet)
    allowed_subnets = raw.get('allowed_ipv4_subnets')
    if allowed_subnets is not None:
        if (required_subnet is not None or not interface or not isinstance(allowed_subnets, list)
                or not 1 <= len(allowed_subnets) <= 8
                or any(not isinstance(item, str) or '/' not in item for item in allowed_subnets)):
            raise ValueError('allowed_ipv4_subnets needs an interface and 1–8 CIDR prefixes, without required_ipv4_subnet')
        allowed_subnets = tuple(ipaddress.IPv4Network(item) for item in allowed_subnets)
    else:
        allowed_subnets = (required_subnet,) if required_subnet else ()
    dns_server = raw.get('dns_server')
    if dns_server is not None:
        if not isinstance(dns_server, str):
            raise ValueError('dns_server must be an IPv4 address')
        ipaddress.IPv4Address(dns_server)
    database = raw.get('database', '.state/sentry.sqlite3')
    if not isinstance(database, str) or not database.strip():
        raise ValueError('database must be a file path')
    for key in (*CHECK_SWITCHES, 'hourly_speed', 'baseline_speed'):
        if key in raw and type(raw[key]) is not bool:
            raise ValueError(f'{key} must be true or false')
    excluded = raw.get('excluded_targets', [])
    if (not isinstance(excluded, list) or len(excluded) > 64 or
            any(not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,40}', name) for name in excluded)):
        raise ValueError('excluded_targets must be a list of target IDs')
    endpoints = raw.get('endpoints', [])
    if not isinstance(endpoints, list):
        raise ValueError('endpoints must be an array of tables')
    if 'endpoints_file' in raw:
        inventory_path = raw['endpoints_file']
        if not isinstance(inventory_path, str) or not inventory_path.strip():
            raise ValueError('endpoints_file must be a TOML file path')
        inventory = read_toml(path.parent / inventory_path, overrides)
        if set(inventory) != {'endpoints'} or not isinstance(inventory['endpoints'], list):
            raise ValueError('endpoints_file must contain only [[endpoints]] entries')
        endpoints = [*endpoints, *inventory['endpoints']]
    if len(endpoints) > 64 or not endpoints and raw.get('endpoints') != []:
        raise ValueError('Configure 1–64 endpoints or set endpoints = [] for an empty profile')
    interval_overrides = raw.get('endpoint_intervals', {})
    if not isinstance(interval_overrides, dict):
        raise ValueError('endpoint_intervals must map endpoint names to intervals in seconds')
    # Old profiles without a base interval may have explicit five-second multiples.
    cadences = [*interval_overrides.values(), *(item.get('interval_s') for item in endpoints if isinstance(item, dict))]
    base_interval = 5 if any(type(value) is int and value % 30 for value in cadences) else 30
    interval = _number(raw, 'interval_s', base_interval, 1, 60, (int,))
    seen = {'ethernet', 'wifi', 'speed_peer'}
    for endpoint in endpoints:
        if not isinstance(endpoint, dict) or set(endpoint) - {
            'name', 'role', 'url', 'ping', 'expected_body', 'expected_status', 'interval_s',
            'hourly_url', 'hourly_expected_body', 'hourly_expected_status', 'incident_on_failure', 'label',
        }:
            raise ValueError('Invalid endpoint settings')
        name = endpoint.get('name', '')
        if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,40}', name) or name in seen:
            raise ValueError(f'Invalid or duplicate endpoint name: {name}')
        seen.add(name)
        if type(endpoint.get('incident_on_failure', True)) is not bool:
            raise ValueError(f'{name}: incident_on_failure must be true or false')
        label = endpoint.get('label', name)
        if not isinstance(label, str) or not 1 <= len(label) <= 60 or not label.isprintable():
            raise ValueError(f'{name}: label must be 1–60 printable characters')
        if endpoint.get('role') not in ('gateway', 'uplink', 'host', 'service') or ('ping' in endpoint) == ('url' in endpoint):
            raise ValueError(f'{name} needs a valid role and exactly one ping target or HTTP(S) URL')
        if name in interval_overrides:
            endpoint['interval_s'] = interval_overrides[name]
        cadence = _number(endpoint, 'interval_s', interval, interval, 86400, (int,))
        if cadence % interval:
            raise ValueError(f'{name}: interval_s must be a multiple of the collector interval ({interval})')
        if 'ping' in endpoint:
            if endpoint['ping'] == '@gateway':
                if endpoint['role'] != 'gateway' or 'hourly_url' in endpoint:
                    raise ValueError(f'{name}: @gateway is for an interface gateway ping')
            else:
                _validate_host(endpoint['ping'], dns_server)
            if not interface or {'expected_body', 'expected_status'} & endpoint.keys():
                raise ValueError(f'{name}: ping requires an interface and accepts no HTTP expectations')
        else:
            _validate_url(endpoint['url'], dns_server)
            _number(endpoint, 'expected_status', 200, 200, 599, (int,))
        if 'hourly_url' in endpoint:
            _validate_url(endpoint['hourly_url'], dns_server)
            _number(endpoint, 'hourly_expected_status', 200, 200, 599, (int,))
            primary_ip = endpoint['ping'] if 'ping' in endpoint else urlsplit(endpoint['url']).hostname
            if urlsplit(endpoint['hourly_url']).hostname.rstrip('.').lower() != primary_ip.rstrip('.').lower():
                raise ValueError(f'{name}: hourly_url must use the same IPv4 address or DNS name as the regular check')
        elif {'hourly_expected_body', 'hourly_expected_status'} & endpoint.keys():
            raise ValueError(f'{name}: hourly HTTP expectations require hourly_url')
        for key in ('expected_body', 'hourly_expected_body'):
            body = endpoint.get(key, '')
            if not isinstance(body, str) or len(body.encode()) > 256:
                raise ValueError(f'{name}: {key} must be at most 256 bytes')
    if set(interval_overrides) - seen or {'ethernet', 'wifi', 'speed_peer'} & interval_overrides.keys():
        raise ValueError('endpoint_intervals must use configured endpoint names')
    route_anchor = raw.get('route_anchor')
    if route_anchor is not None and (not interface or not any(
            item['name'] == route_anchor and item['role'] == 'gateway' and 'ping' in item
            and item['ping'] != '@gateway' and 'hourly_url' not in item for item in endpoints)):
        raise ValueError('route_anchor must name a configured gateway ping to the upstream network')
    speed = raw.get('speed')
    if speed is not None:
        if not isinstance(speed, dict) or set(speed) - {
            'url', 'bytes', 'timeout_s', 'min_mbps', 'cooldown_s', 'confirmations', 'max_tests_per_day', 'automatic',
            'upload_url', 'upload_bytes', 'provider',
        }:
            raise ValueError('Invalid speed settings')
        provider = speed.get('provider', 'custom' if 'url' in speed else 'cloudflare')
        if provider not in ('cloudflare', 'custom'):
            raise ValueError('Choose the Cloudflare or Custom speed provider')
        size = _number(speed, 'bytes', 2 * 1024**2, 64 * 1024, 4 * 1024**2, (int,))
        upload = {}
        if provider == 'cloudflare':
            if not interface:
                raise ValueError('Cloudflare speed tests require a collection interface')
            if {'url', 'upload_url'} & speed.keys():
                raise ValueError('Use the Custom provider to enter speed URLs')
            upload_size = _number(speed, 'upload_bytes', 1024**2, 64 * 1024, 4 * 1024**2, (int,))
            download_url = f'{CLOUDFLARE}/__down?' + urlencode({'bytes': size})
            upload = {'upload_url': f'{CLOUDFLARE}/__up?' + urlencode({'bytes': upload_size}),
                      'upload_bytes': upload_size}
        else:
            download_url = speed.get('url')
            _validate_url(download_url, dns_server)
        if provider == 'custom' and 'upload_url' in speed:
            _validate_url(speed['upload_url'], dns_server)
            upload = {'upload_url': speed['upload_url'],
                      'upload_bytes': _number(speed, 'upload_bytes', 1024**2, 64 * 1024, 4 * 1024**2, (int,))}
        elif provider == 'custom' and 'upload_bytes' in speed:
            raise ValueError('speed.upload_bytes requires an upload URL')
        if type(speed.get('automatic', True)) is not bool:
            raise ValueError('speed.automatic must be true or false')
        legacy_custom = provider == 'custom' and 'provider' not in speed
        speed = {
            'provider': provider, 'url': download_url, 'bytes': size,
            'timeout_s': _number(speed, 'timeout_s', 8, 1, 30, (int, float)),
            'min_mbps': _number(speed, 'min_mbps', 10, 0.01, 10000, (int, float)),
            'cooldown_s': _number(speed, 'cooldown_s', 300, 30, 3600, (int,)),
            'max_tests_per_day': _number(speed, 'max_tests_per_day', 12 if legacy_custom else 30, 1, 48, (int,)),
            'confirmations': _number(speed, 'confirmations', 2, 2, 10, (int,)),
            'automatic': speed.get('automatic', legacy_custom),
            **upload,
        }
    if (raw.get('hourly_speed') or raw.get('baseline_speed')) and speed is None:
        raise ValueError('Scheduled speed measurements require a speed provider')
    active_endpoints = [endpoint for endpoint in endpoints if endpoint['name'] not in excluded]
    passive_endpoints = [{key: value for key, value in endpoint.items()
                         if not key.startswith('hourly_') and key not in ('incident_on_failure', 'label')}
                         for endpoint in active_endpoints]
    measurement_setup = {'interface': interface, 'endpoints': sorted(passive_endpoints, key=lambda endpoint: endpoint['name']),
                         'speed': {'url': speed['url'], 'bytes': speed['bytes']} if speed else None}
    if not raw.get('regular_checks', True):
        measurement_setup['regular_checks'] = False
    if speed and 'upload_url' in speed:
        measurement_setup['speed'].update(upload_url=speed['upload_url'], upload_bytes=speed['upload_bytes'])
    if dns_server:
        measurement_setup['dns_server'] = dns_server
    configuration_id = hashlib.sha256(json.dumps(measurement_setup, sort_keys=True).encode()).hexdigest()
    return {
        'database': (path.parent / database).resolve(), 'interface': interface, 'endpoints': endpoints,
        'configuration_id': configuration_id, 'collection_targets': active_endpoints,
        'excluded_targets': excluded, **{key: raw.get(key, True) for key in CHECK_SWITCHES},
        'connection_name': connection_name, 'connection_medium': medium, 'record_ssid': raw.get('record_ssid', False),
        'dns_server': dns_server, 'required_ipv4_subnet': required_subnet, 'allowed_ipv4_subnets': allowed_subnets,
        'route_anchor': route_anchor,
        'interval_s': interval, 'probe_timeout_s': _number(raw, 'probe_timeout_s', 1, 0.05, min(interval, 5), (int, float)),
        'latency_threshold_ms': _number(raw, 'latency_threshold_ms', 250, 1, 60000, (int, float)),
        'failure_confirmations': _number(raw, 'failure_confirmations', 2, 1, 10, (int,)),
        'recovery_confirmations': _number(raw, 'recovery_confirmations', 2, 1, 10, (int,)),
        'raw_retention_days': _number(raw, 'raw_retention_days', 0, 0, 30, (int,)),
        'hourly_interval_s': _number(raw, 'hourly_interval_s', 3600, 60, 86400, (int,)),
        'hourly_speed': raw.get('hourly_speed', False), 'speed': speed,
        'baseline_hour': _number(raw, 'baseline_hour', 3, 0, 23, (int,)),
        'baseline_window_min': _number(raw, 'baseline_window_min', 30, 10, 60, (int,)),
        'baseline_min_coverage': _number(raw, 'baseline_min_coverage', .8, .5, 1, (int, float)),
        'baseline_speed': raw.get('baseline_speed', False),
    }
