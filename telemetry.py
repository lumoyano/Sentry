"""Passive counters and network identity for the monitored interface."""

import ipaddress
import json
import re
import subprocess
from pathlib import Path


COUNTERS = ('rx_bytes', 'tx_bytes', 'rx_dropped', 'tx_dropped', 'rx_errors', 'tx_errors')


def identity(settings):
    interface = settings['interface']
    result = {'name': settings.get('connection_name', interface or 'System connection'),
              'interface': interface, 'medium': settings.get('connection_medium', 'ethernet' if interface else 'system')}
    if subnet := settings.get('required_ipv4_subnet'):
        result['required_ipv4_subnet'] = str(subnet)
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


def interface_ipv4(interface):
    addresses = json.loads(_command('ip', '-j', '-4', 'addr', 'show', 'dev', interface) or '[]')
    return [address['local'] for row in addresses for address in row.get('addr_info', []) if 'local' in address]


def in_configured_subnet(settings):
    subnet = settings.get('required_ipv4_subnet')
    return subnet is None or any(ipaddress.IPv4Address(address) in subnet for address in interface_ipv4(settings['interface']))


def _ipv4(interface):
    routes = json.loads(_command('ip', '-j', '-4', 'route', 'show', 'default', 'dev', interface) or '[]')
    gateway = next((route['gateway'] for route in routes if 'gateway' in route), None)
    return interface_ipv4(interface), gateway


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
        if link_result != self.last_state or monotonic - self.last_refresh >= 30 or reset:
            self.addresses, self.gateway = _ipv4(interface)
            if self.identity['medium'] == 'wifi':
                self.wifi = parse_wifi(_command('iw', 'dev', interface, 'link'), self.record_ssid)
            self.last_refresh = monotonic
            self.updated_at = at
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
                'metadata_observed_at': self.updated_at, 'traffic': traffic, 'counters': values}
