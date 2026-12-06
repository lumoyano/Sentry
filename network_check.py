"""One-off, interface-bound network diagnostics for the Pi."""

import csv
import ipaddress
import json
import os
import re
import socket
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import config
import probes
import telemetry
from resolver import DNSError, Resolver


TIMEOUT = 2
LLDP_FIELDS = 'DEVICE,CHASSIS-ID,PORT-ID,SYSTEM-NAME,IEEE-802-1-PVID'
TRACE_HOPS = 12


def _nmcli(*args, timeout=TIMEOUT):
    try:
        response = subprocess.run(['nmcli', '-t', *args], capture_output=True, text=True,
                                  errors='replace', timeout=timeout, env={**os.environ, 'LC_ALL': 'C'})
    except (OSError, subprocess.TimeoutExpired):
        return None
    return response.stdout if response.returncode == 0 else None


def _interface_files(interface):
    if not re.fullmatch(r'[a-zA-Z0-9_.][a-zA-Z0-9_.-]{0,14}', interface) or interface in ('.', '..'):
        raise ValueError('Use a Linux network interface name such as eth0 or wlan0')
    directory = Path('/sys/class/net') / interface
    if not directory.is_dir():
        raise ValueError(f'Interface {interface} was not found on this Linux host')
    return directory


def _read_sysfs(path):
    try:
        return path.read_text().strip()
    except OSError:
        return None


def _positive_int(value):
    return int(value) if value and value.isascii() and value.isdecimal() and int(value) > 0 else None


def _ipv4(value):
    try:
        return str(ipaddress.IPv4Address(value))
    except ipaddress.AddressValueError:
        return None


def _network_manager(interface):
    raw = _nmcli('--escape', 'no', '-f', 'IP4.DNS,DHCP4.OPTION', 'device', 'show', interface)
    dns, lease = [], {}
    for row in (raw or '').splitlines():
        field, _, value = row.partition(':')
        if field.startswith('IP4.DNS[') and (address := _ipv4(value.strip())):
            dns.append(address)
        elif field.startswith('DHCP4.OPTION['):
            key, _, option = value.partition(' = ')
            if key in ('dhcp_server_identifier', 'dhcp_lease_time', 'expiry'):
                lease[key] = option.strip()
    return dns, ({'server_ipv4': _ipv4(lease.get('dhcp_server_identifier')),
                  'lease_seconds': _positive_int(lease.get('dhcp_lease_time')),
                  'expires_at_unix': _positive_int(lease.get('expiry'))} if lease else None)


def _lldp(interface):
    raw = _nmcli('-m', 'tabular', '--escape', 'yes', '-f', LLDP_FIELDS, 'device', 'lldp', 'list',
                 'ifname', interface)
    entries = []
    for row in csv.reader((raw or '').splitlines(), delimiter=':', escapechar='\\', quoting=csv.QUOTE_NONE):
        if len(row) != 5 or row[0] != interface:
            continue
        _, chassis, port, system, vlan = [''.join(char for char in value if char.isprintable()) for value in row]
        entries.append({'chassis_id': chassis or None, 'port_id': port or None, 'system_name': system or None,
                        'advertised_pvid': _positive_int(vlan)})
    state = 'observed' if entries else 'no_advertisement' if raw is not None else 'unavailable'
    return {'state': state, 'source': 'NetworkManager', 'neighbors': entries}


def _link(interface, directory, routes):
    carrier = probes.carrier(interface)
    wifi = (directory / 'phy80211').exists() or (directory / 'wireless').exists()
    addresses = telemetry.interface_ipv4_prefixes(interface)
    dns, lease = _network_manager(interface)
    speed = _read_sysfs(directory / 'speed') if carrier['result'] == 'pass' and not wifi else None
    duplex = _read_sysfs(directory / 'duplex') if speed else None
    return {'carrier': carrier, 'medium': 'wifi' if wifi else 'wired_or_virtual',
            'speed_mbps': _positive_int(speed), 'duplex': duplex if duplex in ('full', 'half') else None,
            'wifi': telemetry.parse_wifi(telemetry._command('iw', 'dev', interface, 'link')) if wifi else None,
            'addresses': addresses, 'gateway_ipv4': routes.gateway(), 'dns_servers': dns, 'dhcp_lease': lease,
            'counters': telemetry._counters(interface),
            'lldp': (_lldp(interface) if not wifi and carrier['result'] == 'pass' else
                     {'state': 'skipped', 'source': 'NetworkManager', 'neighbors': []})}


def _destination(report, routes, interface, host, dns_server):
    """Resolve and look up a route without falling back to another interface."""
    stages = report['checks']
    link = report['link']
    if link['carrier']['result'] != 'pass':
        return 'carrier_not_ready'
    if not link['addresses']:
        return 'no_interface_ipv4'
    address = _ipv4(host)
    if not address:
        candidates = [dns_server] if dns_server else link['dns_servers']
        server = next((candidate for candidate in candidates if routes.lookup(candidate)), None)
        if server is None:
            reason = 'dns_server_has_no_interface_route' if candidates else 'dns_server_unknown'
            stages['dns'] = probes.result('unavailable', reason, candidates=candidates)
            return reason
        started = time.monotonic()
        try:
            address = Resolver(server, interface).resolve(host, TIMEOUT)
        except DNSError as exc:
            stages['dns'] = probes.result('fail', str(exc), server_ipv4=server)
            return 'dns_failed'
        stages['dns'] = probes.result('pass', latency_ms=_elapsed(started), server_ipv4=server, ipv4=address)
    else:
        stages['dns'] = probes.result('skipped', 'literal_ipv4')

    report['resolved_ipv4'] = address
    report['route'] = routes.lookup(address)
    if report['route'] is None:
        stages['route'] = probes.result('unavailable', 'no_interface_route')
        return 'no_interface_route'
    stages['route'] = probes.result('pass')
    return None


def _elapsed(started):
    return round((time.monotonic() - started) * 1000, 2)


def _tcp(address, port, interface):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            probes._bind(sock, interface)
        except (AttributeError, OSError):
            return probes.result('unavailable', 'bind_failed')
        sock.settimeout(TIMEOUT)
        started = time.monotonic()
        try:
            sock.connect((address, port))
        except ConnectionRefusedError:
            return probes.result('fail', 'connection_refused')
        except TimeoutError:
            return probes.result('fail', 'timeout')
        except OSError:
            return probes.result('fail', 'transport_error')
        return probes.result('pass', latency_ms=_elapsed(started))


def _trace(address, interface, source):
    if not source:
        return probes.result('unavailable', 'source_ipv4_unknown', hops=[])
    hops = []
    for ttl in range(1, TRACE_HOPS + 1):
        hop = {'hop': ttl, 'ipv4': None, 'rtt_ms': None, 'annotation': None}
        hops.append(hop)
        try:
            response = subprocess.run(
                ['ping', '-4', '-n', '-c', '1', '-I', interface, '-t', str(ttl), '-W', '0.6', address],
                capture_output=True, text=True, errors='replace', timeout=1.2, env={**os.environ, 'LC_ALL': 'C'},
            )
        except subprocess.TimeoutExpired:
            continue
        except OSError:
            return probes.result('unavailable', 'ping_unavailable', hops=hops[:-1])
        if response.returncode == 0:
            rtt = re.search(r'time[=<]\s*(\d+(?:\.\d+)?)\s*ms', response.stdout)
            hop.update(ipv4=address, rtt_ms=float(rtt[1]) if rtt else None)
            return probes.result('pass', hops=hops)
        if response.returncode != 1:
            return probes.result('unavailable', 'trace_probe_error', hops=hops[:-1])
        reply = re.search(r'^From\s+([\d.]+)\s+icmp_seq=\d+\s+([^\r\n]+)', response.stdout, re.M)
        if reply:
            hop.update(ipv4=_ipv4(reply[1]), annotation=reply[2].strip())
            if reply[2].strip().lower() != 'time to live exceeded':
                return probes.result('inconclusive', 'icmp_path_error', hops=hops)
    return probes.result('inconclusive', 'no_final_reply', hops=hops)


def _expected_values(subnet, gateway, vlan, http_status):
    expected = {}
    if subnet is not None:
        if '/' not in subnet or not subnet.partition('/')[2].isdecimal():
            raise ValueError('Use an IPv4 subnet in CIDR notation, such as 192.0.2.0/24')
        expected['subnet'] = str(ipaddress.IPv4Network(subnet))
    if gateway is not None:
        expected['gateway'] = str(ipaddress.IPv4Address(gateway))
    if vlan is not None:
        if not 1 <= vlan <= 4094:
            raise ValueError('Expected VLAN ID must be between 1 and 4094')
        expected['advertised_pvid'] = vlan
    if http_status is not None:
        if not 200 <= http_status <= 599:
            raise ValueError('Expected HTTP status must be between 200 and 599')
        expected['http_status'] = http_status
    return expected


def _compare_expectations(report, expected):
    link = report['link']
    carrier_up = link['carrier']['result'] == 'pass'
    subnets = sorted({str(ipaddress.IPv4Interface(cidr).network) for cidr in link['addresses'] if '/' in cidr})
    vlans = sorted({pvid for peer in link.get('lldp', {}).get('neighbors', [])
                    if (pvid := peer['advertised_pvid']) is not None and 1 <= pvid <= 4094})
    values = {'subnet': subnets, 'gateway': link.get('gateway_ipv4'), 'advertised_pvid': vlans,
              'http_status': report['checks']['http'].get('http_status')}
    outcomes = {}
    for name, wanted in expected.items():
        observed = values[name]
        if not carrier_up or not observed or (name == 'advertised_pvid' and len(vlans) > 1):
            status = 'unknown'
        else:
            match = wanted in observed if isinstance(observed, list) else wanted == observed
            status = 'match' if match else 'mismatch'
        outcomes[name] = {'status': status, 'expected': wanted, 'observed': observed if carrier_up else None}
    return outcomes


def run(interface, target=None, *, port=None, dns_server=None, trace=False, expect_subnet=None,
        expect_gateway=None, expect_vlan=None, expect_http_status=None):
    directory = _interface_files(interface)
    url = None
    host = target
    expected = _expected_values(expect_subnet, expect_gateway, expect_vlan, expect_http_status)
    if target is None:
        if not expected or trace or port is not None or dns_server is not None:
            raise ValueError('Supply a destination or run a link-only check with an expectation')
    elif '://' in target and not trace:
        config._validate_url(target, None, require_dns=False)
        if port is not None:
            raise ValueError('Put the port in the URL when checking HTTP or HTTPS')
        url = urlsplit(target)
        host = url.hostname
        port = url.port or (443 if url.scheme == 'https' else 80)
    else:
        config._validate_host(host, None, require_dns=False)
    if expect_http_status is not None and url is None:
        raise ValueError('An HTTP status expectation requires an HTTP or HTTPS URL')
    if url and expected:
        expected.setdefault('http_status', 200)
    if port is not None and not 1 <= port <= 65535:
        raise ValueError('TCP port must be between 1 and 65535')
    if dns_server is not None and not _ipv4(dns_server):
        raise ValueError('DNS server must be a literal IPv4 address')

    routes = telemetry.RouteInspector(interface)
    mode = 'trace' if trace else 'application' if url else 'tcp' if port else 'icmp' if target else 'link'
    stages = {stage: probes.result('skipped', 'not_requested')
              for stage in ('dns', 'route', 'icmp', 'tcp', 'tls', 'http', 'trace')}
    report = {'schema_version': 1, 'observed_at': datetime.now(timezone.utc).isoformat(timespec='seconds'),
              'interface': interface, 'mode': mode, 'target': {'host': host, 'port': port},
              'link': _link(interface, directory, routes), 'resolved_ipv4': None, 'route': None, 'checks': stages}
    if url:
        report['target'].update(scheme=url.scheme, path=url.path or '/')
    if trace:
        report['firewall'] = {'state': 'unknown', 'reason': 'hop_responses_do_not_identify_firewall_role'}
    if target is not None:
        _check_target(report, routes, target, dns_server, expect_http_status or 200)
    if expected:
        report['expectations'] = _compare_expectations(report, expected)
    return report


def _check_target(report, routes, target, dns_server, expected_http):
    mode = report['mode']
    interface = report['interface']
    host = report['target']['host']
    port = report['target']['port']
    stages = report['checks']
    blocked = _destination(report, routes, interface, host, dns_server)
    application_stages = ('tcp', 'tls', 'http') if report['target'].get('scheme') == 'https' else ('tcp', 'http')
    requested = {'trace': ('trace',), 'application': application_stages, 'tcp': ('tcp',), 'icmp': ('icmp',)}[mode]
    if blocked:
        for stage in ('dns', 'route', *requested):
            if stages[stage]['reason'] == 'not_requested':
                stages[stage] = probes.result('skipped', blocked)
        return

    address = report['resolved_ipv4']
    if mode == 'trace':
        stages['trace'] = _trace(address, interface, report['route']['source_ipv4'])
    elif mode == 'application':
        reading = probes._http(target, address, interface, TIMEOUT, expected_status=expected_http, stages=stages)
        for index, stage in enumerate(requested):
            if stages[stage]['result'] != 'pass':
                stages[stage] = reading
                for pending in requested[index + 1:]:
                    stages[pending] = probes.result('skipped', f'{stage}_did_not_complete')
                break
    elif port:
        stages['tcp'] = _tcp(address, port, interface)
    else:
        stages['icmp'] = probes._ping(address, interface, TIMEOUT)


def render(report, as_json=False):
    if as_json:
        return json.dumps(report, indent=2, ensure_ascii=True)

    def describe(reading):
        details = [reading['result']]
        if reading.get('http_status') is not None:
            details.append(f"HTTP {reading['http_status']}")
        if reading.get('latency_ms') is not None:
            details.append(f"{reading['latency_ms']} ms")
        if reading.get('reason'):
            details.append(reading['reason'].replace('_', ' '))
        return ' · '.join(details)

    link, target, route = (report[key] for key in ('link', 'target', 'route'))
    lines = [f"Network Check · {report['interface']} · {report['observed_at']}"]
    if target['host']:
        host = target['host'] + (f":{target['port']}" if target['port'] else '')
        lines.append(f"Target       {host} ({report['mode']})")
    lines.extend([f"Link         {describe(link['carrier'])}",
             f"IPv4         {', '.join(link['addresses']) or 'unknown'}",
             f"Gateway      {link['gateway_ipv4'] or 'unknown'}", f"DNS servers  {', '.join(link['dns_servers']) or 'unknown'}"])
    if link['speed_mbps']:
        lines.append(f"Negotiated   {link['speed_mbps']} Mbps, {link['duplex'] or 'unknown'} duplex")
    if link['wifi'] and link['wifi']['associated']:
        wifi = link['wifi']
        lines.append(f"Wi-Fi        {wifi['signal_dbm'] or 'unknown'} dBm / {wifi['frequency_mhz'] or 'unknown'} MHz")
    if link['dhcp_lease']:
        lease = link['dhcp_lease']
        lines.append(f"DHCP         {lease['server_ipv4'] or 'unknown'} / {lease['lease_seconds'] or 'unknown'} s lease")
    for neighbor in link['lldp']['neighbors']:
        switch = neighbor['system_name'] or neighbor['chassis_id'] or 'unknown'
        lines.append(f"LLDP         {switch} / port {neighbor['port_id'] or 'unknown'} / advertised PVID {neighbor['advertised_pvid'] or 'unknown'}")
    if not link['lldp']['neighbors']:
        lines.append(f"LLDP         unknown ({link['lldp']['state'].replace('_', ' ')})")
    if route:
        lines.append(f"Route        {route['source_ipv4'] or 'unknown'} -> {route['next_hop'] or 'on-link'} -> {route['destination_ipv4']}")
    for stage, reading in report['checks'].items():
        if reading['reason'] != 'not_requested':
            lines.append(f'{stage.upper():12} {describe(reading)}')
    for name, verdict in report.get('expectations', {}).items():
        value = verdict['observed']
        observed = ', '.join(map(str, value)) if isinstance(value, list) else value
        label = name.replace('_', ' ')
        lines.append(f"Expected {label:16} {verdict['status']} · {verdict['expected']} expected, {observed or 'unknown'} observed")
    for hop in report['checks']['trace'].get('hops', []):
        rtt = f" {hop['rtt_ms']} ms" if hop['rtt_ms'] is not None else ''
        annotation = f" {hop['annotation']}" if hop['annotation'] else ''
        lines.append(f"  {hop['hop']:2}         {hop['ipv4'] or '*'}{rtt}{annotation}")
    if report['mode'] == 'trace':
        lines.append('Firewall     unknown (hop responses cannot identify firewall roles)')
    return '\n'.join(lines)
