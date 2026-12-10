"""Passive counters and network identity for the monitored interface."""

import ipaddress
import json
import re
import subprocess
import threading
import time
from pathlib import Path


COUNTERS = ('rx_bytes', 'tx_bytes', 'rx_dropped', 'tx_dropped', 'rx_errors', 'tx_errors')


def identity(settings):
    interface = settings['interface']
    result = {'name': settings.get('connection_name', interface or 'System connection'),
              'interface': interface, 'medium': settings.get('connection_medium', 'ethernet' if interface else 'system')}
    if subnet := settings.get('required_ipv4_subnet'):
        result['required_ipv4_subnet'] = str(subnet)
    elif subnets := settings.get('allowed_ipv4_subnets'):
        result['allowed_ipv4_subnets'] = [str(network) for network in subnets]
    return result


def link_key(settings):
    return identity(settings)['medium']


def parse_wifi(output, show_ssid=False):
    if not output:
        return None
    values = {'associated': any(line.startswith('Connected to ') for line in output.splitlines())}
    if not values['associated']:
        return values
    for key, label, cast in [('signal_dbm', 'signal', float), ('frequency_mhz', 'freq', int),
                             ('rx_link_mbps', 'rx bitrate', float), ('tx_link_mbps', 'tx bitrate', float)]:
        match = re.search(rf'^\s*{label}:\s*(-?\d+(?:\.\d+)?)', output, re.M)
        values[key] = cast(match[1]) if match else None
    if show_ssid:
        match = re.search(r'^\s*SSID:[ \t]*(.*)$', output, re.M)
        values['ssid'] = match[1] if match else None
    return values


def _command(*args):
    try:
        result = subprocess.run(args, capture_output=True, text=True, errors='replace', timeout=0.5)
        return result.stdout if result.returncode == 0 else ''
    except (OSError, subprocess.TimeoutExpired):
        return ''


def _ip_json(*args, missing=()):
    output = _command('ip', '-j', '-4', *args)
    if not output:
        return missing
    try:
        rows = json.loads(output)
        return rows if isinstance(rows, list) else missing
    except json.JSONDecodeError:
        return missing


def _ipv4_records(interface):
    rows = _ip_json('addr', 'show', 'dev', interface)
    return [address for row in rows for address in row.get('addr_info', []) if 'local' in address]


def interface_ipv4(interface):
    return [address['local'] for address in _ipv4_records(interface)]


def interface_ipv4_prefixes(interface):
    return [f"{address['local']}/{address['prefixlen']}" if 'prefixlen' in address else address['local']
            for address in _ipv4_records(interface)]


def configured_subnets(settings):
    return settings.get('allowed_ipv4_subnets') or ((settings['required_ipv4_subnet'],) if settings.get('required_ipv4_subnet') else ())


def in_configured_subnet(settings, addresses=None):
    subnets = configured_subnets(settings)
    if not subnets:
        return True
    if addresses is None:
        addresses = interface_ipv4(settings['interface'])
    return any(ipaddress.IPv4Address(address) in subnet for address in addresses for subnet in subnets)


def _default_gateway(interface):
    routes = _ip_json('route', 'show', 'default', 'dev', interface)
    return min((route for route in routes if 'gateway' in route), key=lambda route: route.get('metric', 0),
               default={}).get('gateway')


def _ipv4(interface):
    return interface_ipv4(interface), _default_gateway(interface)


def neighbors(interface):
    rows = _ip_json('neigh', 'show', 'dev', interface)
    return [{'ipv4': row['dst'], 'state': row.get('state', [])} for row in rows
            if 'dst' in row and row.get('lladdr') and not {'FAILED', 'INCOMPLETE'}.intersection(row.get('state', []))][:64]


def ipv4_neighbor_rows(interface, address):
    return _ip_json('neigh', 'show', 'to', address, 'dev', interface, missing=None)


class RouteInspector:
    def __init__(self, interface):
        self.interface = interface
        self.lock = threading.Lock()
        self.cache = {}
        self.anchor = None
        self.generation = 0

    def reset(self):
        with self.lock:
            self.cache.clear()
            self.anchor = None
            self.generation += 1

    def _cached(self, key, read):
        now = time.monotonic()
        with self.lock:
            record = self.cache.get(key)
            if record and now < record[0]:
                return record[1]
            generation = self.generation
        value = read()
        with self.lock:
            if generation == self.generation:
                self.cache = {name: item for name, item in self.cache.items() if item[0] > now}
                self.cache[key] = (now + (30 if value else 5), value)
        return value

    def gateway(self):
        return self._cached(None, lambda: _default_gateway(self.interface))

    def lookup(self, address):
        def lookup():
            rows = _ip_json('route', 'get', address, 'oif', self.interface)
            if not rows or rows[0].get('dev') != self.interface:
                return None
            route = rows[0]
            gateway = route.get('gateway')
            return {'destination_ipv4': address, 'interface': self.interface,
                    'source_ipv4': route.get('prefsrc') or route.get('src'),
                    'next_hop': gateway, 'kind': 'routed' if gateway else 'on_link'}
        return self._cached(address, lookup)

    def observe_anchor(self, result, max_age):
        with self.lock:
            self.anchor = (result == 'pass', time.monotonic() + max_age)

    def anchor_passes(self):
        with self.lock:
            return bool(self.anchor and self.anchor[0] and time.monotonic() < self.anchor[1])


def _counters(interface):
    directory = Path('/sys/class/net') / interface / 'statistics'
    try:
        return {key: int((directory / key).read_text()) for key in COUNTERS}
    except (OSError, ValueError):
        return None


class ConnectionSampler:
    def __init__(self, settings):
        self.identity = identity(settings)
        self.record_ssid = settings.get('record_ssid', False)
        self.last_refresh = float('-inf')
        self.updated_at = None
        self.last_state = None
        self.previous = None
        self.wifi = None
        self.addresses = []
        self.gateway = None

    def capture(self, monotonic, at, link_result, reset=False):
        interface = self.identity['interface']
        data = {**self.identity, 'link': link_result}
        if not interface:
            return data
        neighbor_snapshot = None
        if link_result != self.last_state or monotonic - self.last_refresh >= 30 or reset:
            self.addresses, self.gateway = _ipv4(interface)
            if self.identity['medium'] == 'wifi':
                self.wifi = parse_wifi(_command('iw', 'dev', interface, 'link'), self.record_ssid)
            self.last_refresh = monotonic
            self.updated_at = at
            neighbor_snapshot = neighbors(interface)
        self.last_state = link_result
        values = _counters(interface)
        traffic = None
        if self.previous and values and not reset and link_result == 'pass':
            then, previous = self.previous
            elapsed = monotonic - then
            delta = {key: values[key] - previous[key] for key in COUNTERS}
            if elapsed > 0 and all(value >= 0 for value in delta.values()):
                traffic = {'interval_s': round(elapsed, 3),
                           'rx_mbps': round(delta['rx_bytes'] * 8 / elapsed / 1_000_000, 4),
                           'tx_mbps': round(delta['tx_bytes'] * 8 / elapsed / 1_000_000, 4),
                           **{key: delta[key] for key in COUNTERS[2:]}}
        self.previous = (monotonic, values) if values and link_result == 'pass' else None
        return {**data, 'ipv4': self.addresses, 'gateway': self.gateway, 'wifi': self.wifi,
                'metadata_observed_at': self.updated_at, 'traffic': traffic, 'counters': values,
                **({'neighbors': neighbor_snapshot} if neighbor_snapshot is not None else {})}
