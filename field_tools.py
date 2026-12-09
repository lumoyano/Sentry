"""Local, on-demand diagnostics with small, structured reports."""

import csv
import ipaddress
import json
import re
import subprocess
import time
from datetime import datetime, timezone

import config
import network_check
import probes
import telemetry
from resolver import DNSError, Resolver


def _report(kind, interface, **data):
    return {'schema_version': 1, 'kind': kind, 'interface': interface,
            'observed_at': datetime.now(timezone.utc).isoformat(timespec='seconds'), **data}


def _visible(text):
    return ''.join(char for char in text if char.isprintable()) or None


def wifi_survey(interface, refresh=False):
    directory = network_check._interface_files(interface)
    if not ((directory / 'phy80211').exists() or (directory / 'wireless').exists()):
        raise ValueError(f'{interface} is not a wireless interface')
    raw = network_check._nmcli('-m', 'tabular', '--escape', 'yes', '-f', 'IN-USE,SSID,BSSID,CHAN,FREQ,SIGNAL,SECURITY',
                               'device', 'wifi', 'list', 'ifname', interface, '--rescan', 'yes' if refresh else 'no',
                               timeout=15 if refresh else network_check.TIMEOUT)
    points = []
    for row in csv.reader((raw or '').splitlines(), delimiter=':', escapechar='\\', quoting=csv.QUOTE_NONE):
        if len(row) != 7:
            continue
        used, ssid, bssid, channel, frequency, signal, security = row
        if not re.fullmatch(r'(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}', bssid):
            continue
        points.append({'associated': used == '*', 'ssid': _visible(ssid), 'bssid': bssid.lower(),
                       'channel': network_check._positive_int(channel),
                       'frequency_mhz': network_check._positive_int(frequency.split(' ', 1)[0]),
                       'signal_pct': int(signal) if re.fullmatch(r'(?:100|[0-9]{1,2})', signal) else None,
                       'security': _visible(security)})
    points.sort(key=lambda point: (not point['associated'], -(point['signal_pct'] or 0), point['bssid']))
    link = telemetry._command('iw', 'dev', interface, 'link')
    association = telemetry.parse_wifi(link, show_ssid=True)
    if association and association['associated']:
        association['ssid'] = _visible(association['ssid'] or '')
        peer = re.search(r'^Connected to ([\da-fA-F:]{17})\b', link)
        station = telemetry._command('iw', 'dev', interface, 'station', 'get', peer[1]) if peer else ''
        for key, label in (('tx_packets', 'tx packets'), ('tx_retries', 'tx retries'),
                           ('tx_failed', 'tx failed'), ('beacon_loss', 'beacon loss')):
            match = re.search(rf'^\s*{label}:\s*(\d+)\s*$', station, re.M)
            association[key] = int(match[1]) if match else None
        association['bssid'] = peer[1].lower() if peer else None
    return _report('wifi_survey', interface, state='observed' if raw is not None else 'unavailable',
                   refresh_requested=refresh, source='NetworkManager', association=association, access_points=points)


def local_devices(interface):
    network_check._interface_files(interface)
    carrier = probes.carrier(interface)
    return _report('local_devices', interface, carrier=carrier, source='kernel_ipv4_neighbor_cache',
                   devices=telemetry.neighbors(interface) if carrier['result'] == 'pass' else [])


def wan_speed(interface, download_url, upload_url, dns_server=None):
    network_check._interface_files(interface)
    if dns_server is not None and not network_check._ipv4(dns_server):
        raise ValueError('The DNS server must be an IPv4 address')
    for url in (download_url, upload_url):
        config._validate_url(url, dns_server, require_dns=False)
    carrier = probes.carrier(interface)
    if carrier['result'] != 'pass':
        return _report('wan_speed', interface, carrier=carrier, reason='carrier_not_ready')
    if dns_server is None:
        servers, _lease = network_check._network_manager(interface)
        dns_server = next(iter(servers), None)
    for url in (download_url, upload_url):
        config._validate_url(url, dns_server)
    settings = {'url': download_url, 'bytes': 2 * 1024**2, 'upload_url': upload_url,
                'upload_bytes': 1024**2, 'timeout_s': 8, 'min_mbps': 0}
    download = probes.measure_speed(settings, interface, Resolver(dns_server, interface),
                                    telemetry.RouteInspector(interface), require_routed=True)
    upload = download.pop('upload')
    return _report('wan_speed', interface, carrier=carrier, download=download, upload=upload)


def observe_neighbor(interface, target):
    network_check._interface_files(interface)
    address = str(ipaddress.IPv4Address(target))
    carrier = probes.carrier(interface)
    rows = telemetry.ipv4_neighbor_rows(interface, address) if carrier['result'] == 'pass' else None
    entries = []
    state = 'unavailable' if rows is None else 'not_cached'
    for row in rows or []:
        if row.get('dst') != address:
            continue
        states = row.get('state', [])
        mac = row.get('lladdr', '').lower()
        usable = bool(re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', mac))
        if not usable or {'INCOMPLETE', 'FAILED'}.intersection(states):
            mac = None
        entries.append({'mac': mac, 'cache_states': states})
    if entries:
        state = 'observed' if any(entry['mac'] for entry in entries) else 'unresolved'
    return _report('neighbor_observation', interface, target=address, carrier=carrier, state=state,
                   source='kernel_ipv4_neighbor_cache', entries=entries)


def compare_dns(interface, name, servers):
    network_check._interface_files(interface)
    config._validate_host(name, None, require_dns=False)
    if network_check._ipv4(name):
        raise ValueError('Use a DNS name for the lookup')
    if len(servers) != 2 or len(set(servers)) != 2 or any(not network_check._ipv4(server) for server in servers):
        raise ValueError('Specify two different IPv4 DNS servers')
    routes = telemetry.RouteInspector(interface)
    carrier = probes.carrier(interface)
    results = []
    for server in servers:
        route = routes.lookup(server) if carrier['result'] == 'pass' else None
        if not route:
            reading = probes.result('unavailable', 'no_interface_route' if carrier['result'] == 'pass' else 'carrier_not_ready')
        else:
            started = time.monotonic()
            try:
                addresses = Resolver(server, interface).resolve_all_ipv4(name, network_check.TIMEOUT)
            except DNSError as exc:
                reading = probes.result('fail', str(exc), network_check._elapsed(started))
            else:
                reading = probes.result('pass', latency_ms=network_check._elapsed(started), addresses=addresses)
        results.append({'server_ipv4': server, 'route': route, **reading})
    left, right = results
    same = left['addresses'] == right['addresses'] if left['result'] == right['result'] == 'pass' else None
    return _report('dns_comparison', interface, name=name, same_ipv4_answers=same, queries=results)


def throughput(interface, target, port, download):
    network_check._interface_files(interface)
    address = ipaddress.IPv4Address(target)
    if address.is_multicast or address.is_unspecified or int(address) == 0xffffffff or not 1 <= port <= 65535:
        raise ValueError('Use one on-link unicast IPv4 iperf3 peer and a valid port')
    route = telemetry.RouteInspector(interface).lookup(str(address)) if probes.carrier(interface)['result'] == 'pass' else None
    data = {'target': str(address), 'port': port, 'route': route, 'direction': 'download' if download else 'upload',
            'requested_seconds': 4, 'requested_mbps_cap': 10}
    if not route or route['next_hop'] or not route['source_ipv4']:
        reading = probes.result('unavailable', 'on_link_route_required')
    else:
        args = ['iperf3', '-4', '-J', '-c', str(address), '-p', str(port),
                '-B', f"{route['source_ipv4']}%{interface}", '--connect-timeout', '2000', '-t', '4', '-b', '10M']
        if download:
            args.append('-R')
        try:
            completed = subprocess.run(args, capture_output=True, text=True, errors='replace', timeout=10)
            output = json.loads(completed.stdout)
            totals = output.get('end', {}).get('sum_received', {})
            if completed.returncode or output.get('error') or not totals:
                reading = probes.result('fail', 'iperf3_failed', detail=_visible(str(output.get('error', ''))[:250]))
            else:
                reading = probes.result('pass', bytes=totals['bytes'], seconds=totals['seconds'],
                                        mbps=round(totals['bits_per_second'] / 1_000_000, 3))
        except FileNotFoundError:
            reading = probes.result('unavailable', 'iperf3_not_installed')
        except subprocess.TimeoutExpired:
            reading = probes.result('unavailable', 'iperf3_timeout')
        except (OSError, ValueError, TypeError, KeyError, AttributeError):
            reading = probes.result('unavailable', 'iperf3_output_unavailable')
    return _report('lan_throughput', interface, **data, measurement=reading)


def _comparable(path):
    with path.open(encoding='utf-8-sig') as handle:
        report = json.load(handle)
    if not isinstance(report, dict) or report.get('schema_version') != 1:
        raise ValueError('Use a Sentry schema-version 1 JSON snapshot')
    if report.get('kind') == 'local_devices':
        data = {'devices': sorted({entry['ipv4'] for entry in report['devices']})}
        return report, 'local_devices', data
    if report.get('kind') == 'neighbor_observation':
        macs = sorted({entry['mac'] for entry in report['entries'] if entry['mac']})
        return report, 'neighbor_observation', {'macs': macs}
    if 'kind' in report or not {'checks', 'link', 'target', 'mode'}.issubset(report):
        raise ValueError('Use a Network Check, local-devices, or observe-neighbor snapshot')
    fields = ('carrier', 'addresses', 'gateway_ipv4', 'dns_servers', 'speed_mbps', 'duplex', 'lldp')
    data = {key: report['link'].get(key) for key in fields}
    data['route'] = report.get('route')
    if 'expectations' in report:
        data['expectations'] = report['expectations']
    data.update({f'check.{name}': value for name, value in report['checks'].items()
                 if value.get('reason') != 'not_requested'})
    return report, report['mode'], data


def compare_snapshots(before, after):
    try:
        left, left_kind, left_data = _comparable(before)
        right, right_kind, right_data = _comparable(after)
        if left_kind != right_kind or left.get('target') != right.get('target'):
            raise ValueError('Compare the same type of check and destination')
        if left_kind in ('local_devices', 'neighbor_observation') and left['interface'] != right['interface']:
            raise ValueError('Compare neighbor observations from the same interface')
        fields = sorted(left_data.keys() | right_data.keys())
        comparison = {key: {'before': left_data.get(key), 'after': right_data.get(key)} for key in fields
                      if left_data.get(key) != right_data.get(key)}
        if left_kind == 'local_devices':
            previous, current = set(left_data['devices']), set(right_data['devices'])
            comparison = {'newly_seen_ipv4': sorted(current - previous), 'no_longer_cached_ipv4': sorted(previous - current)}
        elif left_kind == 'neighbor_observation':
            a, b = left_data['macs'], right_data['macs']
            status = 'unknown'
            if left['state'] == right['state'] == 'observed' and len(a) == len(b) == 1:
                status = 'unchanged' if a == b else 'changed'
            comparison = {'mac': {'status': status,
                                  'before': {'state': left['state'], 'entries': left['entries']},
                                  'after': {'state': right['state'], 'entries': right['entries']}}}
        return {'schema_version': 1, 'kind': 'snapshot_comparison', 'check_kind': left_kind,
                'target': left.get('target'), 'before': {key: left[key] for key in ('interface', 'observed_at')},
                'after': {key: right[key] for key in ('interface', 'observed_at')}, 'changes': comparison}
    except (TypeError, KeyError, AttributeError) as exc:
        raise ValueError('Invalid fields in the Sentry snapshot') from exc
