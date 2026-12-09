"""SSH transport for the native admin and opt-in LAN discovery hints."""

import http.client
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import threading
import time

from admin_client import Client


GROUP = '239.255.77.76'
PORT = 48766
MAGIC = b'sentry-admin/1 '
MAX_MESSAGE = 512
USER = re.compile(r'[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}')


def _port(value):
    if type(value) is not int or not 1 <= value <= 65535:
        raise ValueError('Ports must be between 1 and 65535')
    return value


def _validate_host(host):
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not 1 <= len(host) <= 253 or any(not re.fullmatch(r'[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?', label)
                                              for label in host.removesuffix('.').split('.')):
            raise ValueError('Enter an IP address or a DNS hostname') from None


def _ssh_args(remote, host, user, ssh_port, identity, local):
    _validate_host(host)
    if not USER.fullmatch(user):
        raise ValueError('Enter the SSH username for the Pi')
    _port(ssh_port)
    _port(remote)
    args = ['-N', '-p', str(ssh_port), '-l', user, '-L', f'127.0.0.1:{local}:127.0.0.1:{remote}',
            '-o', 'ExitOnForwardFailure=yes', '-o', 'StrictHostKeyChecking=ask', '-o', 'ConnectTimeout=8',
            '-o', 'ServerAliveInterval=15', '-o', 'ServerAliveCountMax=2', '-o', 'ControlPath=none']
    if identity:
        args.extend(('-i', identity, '-o', 'IdentitiesOnly=yes'))
    if os.name != 'nt':
        args.extend(('-o', 'BatchMode=yes'))
    return [*args, host]


class Tunnel:
    def __init__(self, host, user, ssh_port=22, remote=8766, identity=''):
        binary = shutil.which('ssh')
        if not binary:
            raise ValueError('OpenSSH Client is required for direct connections')
        with socket.socket() as candidate:
            candidate.bind(('127.0.0.1', 0))
            self.port = candidate.getsockname()[1]
        args = _ssh_args(remote, host, user, ssh_port, identity, self.port)
        self.host = host
        self.closed = threading.Event()
        self.process = subprocess.Popen([binary, *args], creationflags=(subprocess.CREATE_NEW_CONSOLE if os.name == 'nt' else 0))

    def wait(self, timeout=60):
        end = time.monotonic() + timeout
        while not self.closed.is_set() and time.monotonic() < end:
            if self.process.poll() is not None:
                raise ValueError('SSH closed before Sentry replied. Check the OpenSSH sign-in and the Pi address.')
            try:
                result = Client(self.port).request('/v1/connections')
                if isinstance(result, dict) and isinstance(result.get('profiles'), dict) and self.process.poll() is None:
                    return
            except (OSError, ValueError, http.client.HTTPException):
                pass
            self.closed.wait(.25)
        self.close()
        raise ValueError('No Sentry response. Verify SSH sign-in and the management API port on the Pi.')

    def close(self):
        self.closed.set()
        if self.process.poll() is None:
            try:
                self.process.terminate()
            except ProcessLookupError:
                pass


def _read_offer(data, sender, nonce):
    if len(data) > MAX_MESSAGE or sender[1] != PORT:
        return None
    try:
        if not data.startswith(MAGIC):
            return None
        answer = json.loads(data[len(MAGIC):])
        if not isinstance(answer, dict) or answer.get('nonce') != nonce:
            return None
        host = ipaddress.IPv4Address(sender[0])
        label = answer['name']
        user = answer['user']
        if (host.is_multicast or host.is_unspecified or host.is_loopback or not isinstance(label, str)
                or not 1 <= len(label) <= 64 or not label.isprintable() or not isinstance(user, str)
                or not USER.fullmatch(user)):
            return None
        return {'address': str(host), 'name': label, 'user': user,
                'ssh_port': _port(answer['ssh_port']), 'api_port': _port(answer['api_port'])}
    except (ValueError, KeyError, TypeError):
        return None


def discover(source='', timeout=1.5):
    nonce = secrets.token_hex(16)
    offers = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        if source:
            interface = ipaddress.IPv4Address(source.strip())
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, interface.packed)
            sock.bind((str(interface), 0))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        sock.sendto(MAGIC + nonce.encode('ascii'), (GROUP, PORT))
        end = time.monotonic() + timeout
        while (remaining := end - time.monotonic()) > 0 and len(offers) < 32:
            sock.settimeout(remaining)
            try:
                data, sender = sock.recvfrom(MAX_MESSAGE + 1)
            except socket.timeout:
                break
            if result := _read_offer(data, sender, nonce):
                offers[(result['address'], result['ssh_port'])] = result
    return sorted(offers.values(), key=lambda value: (value['name'], value['address']))


def announce(addresses, name, user, ssh_port, api_port):
    if not USER.fullmatch(user) or not 1 <= len(name) <= 64 or not name.isprintable():
        raise ValueError('Use a printable device name and a valid SSH username')
    _port(ssh_port)
    _port(api_port)
    answer = {'name': name, 'user': user, 'ssh_port': ssh_port, 'api_port': api_port}
    group = socket.inet_aton(GROUP)
    next_reply = 0.0
    while True:
        address = next((ipaddress.IPv4Interface(cidr) for cidr in addresses() if '/' in cidr), None)
        if address is None:
            time.sleep(5)
            continue
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reply:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((GROUP, PORT))
            listener.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, group + address.ip.packed)
            reply.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            reply.bind((str(address.ip), PORT))
            refresh = 0.0
            while True:
                now = time.monotonic()
                if now >= refresh:
                    if str(address) not in addresses():
                        break
                    refresh = now + 5
                listener.settimeout(max(.01, refresh - now))
                try:
                    message, sender = listener.recvfrom(MAX_MESSAGE + 1)
                except socket.timeout:
                    continue
                nonce = message.removeprefix(MAGIC)
                if (time.monotonic() < next_reply or not message.startswith(MAGIC) or not re.fullmatch(rb'[a-f0-9]{32}', nonce)
                        or ipaddress.IPv4Address(sender[0]) not in address.network):
                    continue
                response = MAGIC + json.dumps({**answer, 'nonce': nonce.decode('ascii')}, ensure_ascii=False).encode('utf-8')
                try:
                    reply.sendto(response, sender)
                except OSError:
                    break
                next_reply = time.monotonic() + .1
