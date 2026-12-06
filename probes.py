"""Bounded probes for an operator-configured IPv4 bench."""

import http.client
import math
import socket
import subprocess
import time
from pathlib import Path
from threading import Timer
from urllib.parse import urlsplit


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
    started = time.monotonic()
    try:
        completed = subprocess.run(
            ['ping', '-n', '-c', '1', '-W', str(math.ceil(timeout)), '-I', interface, address],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout,
        )
    except OSError:
        return result('unavailable', 'ping_unavailable')
    except subprocess.TimeoutExpired:
        return result('fail', 'timeout')
    if completed.returncode == 0:
        return result('pass', latency_ms=round((time.monotonic() - started) * 1000, 2))
    if completed.returncode == 1:
        return result('fail', 'no_reply')
    return result('unavailable', 'ping_error')


def _interrupt(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def _http(url, interface, timeout, expected_body=None, speed_bytes=None):
    target = urlsplit(url)
    started = time.monotonic()
    received = 0
    connection = http.client.HTTPConnection(target.hostname, target.port or 80, timeout=timeout)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        if interface:
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode() + b'\0')
            except (AttributeError, OSError):
                return result('unavailable', 'bind_failed')
        sock.settimeout(timeout)
        timer = Timer(timeout, _interrupt, args=(sock,))
        timer.daemon = True
        timer.start()
        try:
            sock.connect((target.hostname, target.port or 80))
            connection.sock = sock
            path = target.path or '/'
            if target.query:
                path += '?' + target.query
            connection.request('GET', path, headers={'Accept-Encoding': 'identity'})
            with connection.getresponse() as response:
                latency = round((time.monotonic() - started) * 1000, 2)
                if response.status != 200:
                    return result('fail', 'unexpected_status', latency, http_status=response.status)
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
                    return result('pass', latency_ms=latency, bytes=received, complete=True,
                                  mbps=round(received * 8 / elapsed / 1_000_000, 2))
                if expected_body is not None and response.read(257).strip() != expected_body.encode():
                    return result('fail', 'unexpected_body', latency)
                if time.monotonic() - started >= timeout:
                    return result('fail', 'timeout')
                return result('pass', latency_ms=latency)
        except (TimeoutError, OSError, http.client.HTTPException) as exc:
            elapsed = time.monotonic() - started
            if isinstance(exc, TimeoutError) or elapsed >= timeout:
                if speed_bytes is not None:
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
        return result('unavailable', 'speed_timeout', bytes=received, complete=False,
                      mbps=round(received * 8 / elapsed / 1_000_000, 2))
    return result('unavailable', 'speed_timeout', bytes=0, complete=False)


def check(endpoint, interface, timeout):
    if 'ping' in endpoint:
        return _ping(endpoint['ping'], interface, timeout)
    return _http(endpoint['url'], interface, timeout, endpoint.get('expected_body'))


def measure_speed(settings, interface):
    reading = _http(settings['url'], interface, settings['timeout_s'], speed_bytes=settings['bytes'])
    if 'mbps' in reading and reading['mbps'] < settings['min_mbps']:
        return {**reading, 'result': 'fail', 'reason': 'below_speed_threshold'}
    if reading['result'] != 'pass':
        return {**reading, 'result': 'unavailable'}
    return reading
