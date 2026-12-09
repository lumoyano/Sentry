"""Bounded probes for an operator-configured IPv4 bench."""

import http.client
import ipaddress
import math
import os
import re
import socket
import ssl
import subprocess
import time
from functools import lru_cache
from pathlib import Path
from threading import Timer
from urllib.parse import urlsplit

from resolver import DNSError
from target_details import display_destination


def result(state, reason=None, latency_ms=None, **metrics):
    return {"result": state, "reason": reason, "latency_ms": latency_ms, **metrics}


def carrier(interface):
    try:
        state = (Path('/sys/class/net') / interface / 'carrier').read_text().strip()
    except OSError:
        return result('unavailable', 'carrier_unavailable')
    return result('pass') if state == '1' else result('fail', 'carrier_down')


def _ping(address, interface, timeout):
    if not interface:
        return result('unavailable', 'ping_requires_interface')
    try:
        completed = subprocess.run(
            ['ping', '-n', '-c', '1', '-W', str(math.ceil(timeout)), '-I', interface, address],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout, text=True,
            env={**os.environ, 'LC_ALL': 'C'},
        )
    except OSError:
        return result('unavailable', 'ping_unavailable')
    except subprocess.TimeoutExpired:
        return result('fail', 'timeout')
    if completed.returncode == 0:
        rtt = re.search(r'time[=<]\s*(\d+(?:\.\d+)?)\s*ms', completed.stdout)
        return result('pass', latency_ms=float(rtt[1]) if rtt else None)
    if completed.returncode == 1:
        return result('fail', 'network_unreachable' if 'Destination Net Unreachable' in completed.stdout else 'no_reply')
    return result('unavailable', 'ping_error')


def _interrupt(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


@lru_cache(maxsize=1)
def _tls_context():
    return ssl.create_default_context()


def _bind(sock, interface):
    if interface:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode() + b'\0')


def _http(url, address, interface, timeout, expected_body=None, expected_status=200, speed_bytes=None,
          stages=None, upload_bytes=None):
    target = urlsplit(url)
    body = os.urandom(upload_bytes) if upload_bytes is not None else None
    started = time.monotonic()
    received = 0
    https = target.scheme == 'https'
    port = target.port or (443 if https else 80)
    connection = (http.client.HTTPSConnection(target.hostname, port, timeout=timeout, context=_tls_context())
                  if https else http.client.HTTPConnection(target.hostname, port, timeout=timeout))
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            _bind(sock, interface)
        except (AttributeError, OSError):
            return result('unavailable', 'bind_failed')
        sock.settimeout(timeout)
        transport = sock
        timer = Timer(timeout, lambda: _interrupt(transport))
        timer.daemon = True
        timer.start()
        try:
            sock.connect((address, port))
            if stages is not None:
                stages['tcp'] = result('pass', latency_ms=round((time.monotonic() - started) * 1000, 2))
            connection.sock = sock
            if https:
                tls_started = time.monotonic()
                transport = _tls_context().wrap_socket(sock, server_hostname=target.hostname, do_handshake_on_connect=False)
                connection.sock = transport
                remaining = timeout - (time.monotonic() - started)
                if remaining <= 0:
                    raise TimeoutError
                connection.sock.settimeout(remaining)
                connection.sock.do_handshake()
                if stages is not None:
                    stages['tls'] = result('pass', latency_ms=round((time.monotonic() - tls_started) * 1000, 2),
                                           version=transport.version())
            path = target.path or '/'
            if target.query:
                path += '?' + target.query
            headers = {'Accept-Encoding': 'identity'}
            if body is not None:
                headers['Content-Type'] = 'application/octet-stream'
            connection.request('POST' if body is not None else 'GET', path, body=body, headers=headers)
            with connection.getresponse() as response:
                latency = round((time.monotonic() - started) * 1000, 2)
                accepted = 200 <= response.status < 300 if body is not None else response.status == expected_status
                if not accepted:
                    return result('fail', 'unexpected_status', latency, http_status=response.status)
                if body is not None:
                    elapsed = time.monotonic() - started
                    if elapsed >= timeout:
                        return result('unavailable', 'speed_timeout', complete=False)
                    return result('pass', latency_ms=latency, http_status=response.status, bytes=len(body),
                                  complete=True, elapsed_s=round(elapsed, 3),
                                  mbps=round(len(body) * 8 / elapsed / 1_000_000, 2))
                if speed_bytes is not None:
                    while received < speed_bytes:
                        chunk = response.read1(min(65536, speed_bytes - received))
                        if not chunk:
                            break
                        received += len(chunk)
                    elapsed = time.monotonic() - started
                    if elapsed >= timeout:
                        return _speed_timeout(received, elapsed)
                    if received < speed_bytes:
                        return result('unavailable', 'short_payload', latency, bytes=received)
                    return result('pass', latency_ms=latency, bytes=received, complete=True, elapsed_s=round(elapsed, 3),
                                  mbps=round(received * 8 / elapsed / 1_000_000, 2))
                if expected_body is not None and response.read(257).strip() != expected_body.encode():
                    return result('fail', 'unexpected_body', latency, http_status=response.status)
                if time.monotonic() - started >= timeout:
                    return result('fail', 'timeout')
                return result('pass', latency_ms=latency, http_status=response.status)
        except ssl.SSLCertVerificationError:
            return result('fail', 'certificate_invalid')
        except (TimeoutError, OSError, http.client.HTTPException) as exc:
            elapsed = time.monotonic() - started
            if isinstance(exc, TimeoutError) or elapsed >= timeout:
                if speed_bytes is not None or body is not None:
                    return _speed_timeout(received, elapsed)
                return result('fail', 'timeout')
            if isinstance(exc, ConnectionRefusedError):
                return result('fail', 'connection_refused')
            if isinstance(exc, OSError) and exc.errno in (99, 101, 113, 10049, 10051, 10065):
                return result('unavailable', 'route_unavailable')
            return result('fail', 'transport_error')
        finally:
            timer.cancel()
            connection.close()


def _speed_timeout(received, elapsed):
    if received:
        return result('unavailable', 'speed_timeout', bytes=received, complete=False, elapsed_s=round(elapsed, 3),
                      mbps=round(received * 8 / elapsed / 1_000_000, 2))
    return result('unavailable', 'speed_timeout', bytes=0, complete=False)


def _route_context(routes, address, require_upstream):
    if routes is None:
        return None, None
    route = routes.lookup(address)
    if route is None:
        return None, result('unavailable', 'no_interface_route')
    if route['next_hop'] and require_upstream and not routes.anchor_passes():
        return route, result('skipped', 'upstream_path_unverified', route=route)
    return route, None


def check(endpoint, interface, timeout, resolver=None, routes=None, require_upstream=False):
    ping = 'ping' in endpoint
    target = endpoint['ping'] if ping else endpoint['url']
    destination = {'destination': display_destination(target)}
    host = target if ping else urlsplit(target).hostname
    started = time.monotonic()
    if host == '@gateway':
        host = routes.gateway() if routes else None
        if host is None:
            return result('unavailable', 'no_default_gateway', **destination)
    try:
        address = resolver.resolve(host, timeout) if resolver else host
    except DNSError as exc:
        return result('unavailable', str(exc), **destination)
    try:
        destination['destination_ipv4'] = str(ipaddress.IPv4Address(address))
    except ipaddress.AddressValueError:
        pass
    route, blocked = _route_context(routes, address, require_upstream)
    if blocked:
        return {**blocked, **destination}
    remaining = timeout - (time.monotonic() - started)
    if remaining <= 0:
        return result('unavailable', 'probe_setup_timeout', route=route, **destination)
    reading = (_ping(address, interface, remaining) if ping else
               _http(endpoint['url'], address, interface, remaining, endpoint.get('expected_body'),
                     endpoint.get('expected_status', 200)))
    if address != host:
        reading['resolved_ipv4'] = address
    if route:
        reading['route'] = route
    return {**reading, **destination}


def _measure_transfer(url, size, timeout, interface, resolver, routes, require_upstream, require_routed, *, upload=False):
    host = urlsplit(url).hostname
    destination = {'destination': display_destination(url)}
    started = time.monotonic()
    try:
        address = resolver.resolve(host, timeout) if resolver else host
    except DNSError as exc:
        return result('unavailable', str(exc), **destination)
    try:
        destination['destination_ipv4'] = str(ipaddress.IPv4Address(address))
    except ipaddress.AddressValueError:
        pass
    route, blocked = _route_context(routes, address, require_upstream)
    if blocked:
        return {**blocked, **destination}
    if require_routed and (not route or not route.get('next_hop')):
        return result('unavailable', 'routed_path_required', route=route, **destination)
    remaining = timeout - (time.monotonic() - started)
    if remaining <= 0:
        return result('unavailable', 'dns_timeout', route=route, **destination)
    transfer = {'upload_bytes' if upload else 'speed_bytes': size}
    reading = {**_http(url, address, interface, remaining, **transfer), **destination}
    if route:
        reading['route'] = route
    if reading['result'] != 'pass':
        reading['result'] = 'unavailable'
    return reading


def measure_speed(settings, interface, resolver=None, routes=None, require_upstream=False, *, require_routed=False):
    path = (settings['timeout_s'], interface, resolver, routes, require_upstream, require_routed)
    reading = _measure_transfer(settings['url'], settings['bytes'], *path)
    if 'mbps' in reading and reading['mbps'] < settings['min_mbps']:
        reading.update(result='fail', reason='below_speed_threshold')
    if settings.get('upload_url'):
        reading['upload'] = _measure_transfer(settings['upload_url'], settings['upload_bytes'], *path, upload=True)
    return reading
