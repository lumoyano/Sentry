"""SSH transport for the native admin and opt-in LAN discovery hints."""

import base64
import hashlib
import http.client
import ipaddress
import json
import re
import secrets
import selectors
import socket
import sys
import threading
import time
from contextlib import ExitStack
from pathlib import Path

from admin_client import Client
import telemetry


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


class UnknownHost(ValueError):
    def __init__(self, hostname, key):
        digest = base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip('=')
        self.hostname = hostname
        self.key = key
        self.fingerprint = 'SHA256:' + digest
        super().__init__(f'{hostname} has an unverified SSH host key.')


class SignInRequired(ValueError):
    def __init__(self, passphrase=False):
        self.passphrase = passphrase
        super().__init__('The selected SSH key needs a passphrase.' if passphrase else
                         'The Pi did not accept the available SSH credentials.')


class _SSHConnection(http.client.HTTPConnection):
    def __init__(self, transport, port, timeout):
        super().__init__('127.0.0.1', port, timeout=timeout)
        self.transport = transport
        self.forward = None

    def connect(self):
        self.sock = self.forward = self.transport.channel(self.timeout)

    def close(self):
        # HTTP/1.0 detaches the socket after reading headers. ChannelFile reads from the same SSH channel,
        # so keep it open until Client has consumed the response body.
        self.sock = None
        super().close()

    def finish(self):
        self.close()
        if self.forward:
            try:
                self.forward.close()
            except (OSError, EOFError):
                pass


class Tunnel:
    """Run HTTP directly over SSH channels without opening a local listening port."""

    def __init__(self, host, user, ssh_port=22, remote=8766, identity=''):
        _validate_host(host)
        if not USER.fullmatch(user):
            raise ValueError('Enter the SSH username for the Pi')
        self.host, self.user, self.identity = host, user, identity
        self.ssh_port, self.port = _port(ssh_port), _port(remote)
        self.ssh = None
        self.closed = False
        self.verified_key = None

    def wait(self, known_hosts, trusted=None, password=None, passphrase=None):
        try:
            import paramiko
        except ImportError as error:
            raise ValueError('Install the Sentry Admin desktop dependencies or use the Windows installer.') from error

        class VerifyHost(paramiko.MissingHostKeyPolicy):
            def missing_host_key(self, client, hostname, key):
                if trusted is None:
                    raise UnknownHost(hostname, key)
                if trusted.hostname != hostname or trusted.key != key:
                    raise ValueError('The Pi SSH identity changed during sign-in. Verify the address and try again.')

        if self.closed:
            raise ValueError('Connection cancelled.')
        ssh = paramiko.SSHClient()
        self.ssh = ssh
        openssh = Path.home() / '.ssh' / 'known_hosts'
        if openssh.is_file():
            ssh.load_system_host_keys(str(openssh))
        if known_hosts.is_file():
            ssh.load_host_keys(str(known_hosts))
        ssh.set_missing_host_key_policy(VerifyHost())
        connected = False
        try:
            ssh.connect(self.host, port=self.ssh_port, username=self.user, key_filename=self.identity or None,
                        allow_agent=not self.identity and password is None,
                        look_for_keys=not self.identity and password is None,
                        password=password, passphrase=passphrase, timeout=8, banner_timeout=8, auth_timeout=12)
            transport = ssh.get_transport()
            transport.set_keepalive(15)
            data = Client(self.port, transport=self).request('/v1/connections')
            if not isinstance(data, dict) or not isinstance(data.get('profiles'), dict):
                raise ValueError('SSH is connected, but the selected port did not return a Sentry API.')
            if self.closed:
                raise ValueError('Connection cancelled.')
            if trusted:
                self.verified_key = trusted
            connected = True
        except paramiko.BadHostKeyException as error:
            raise ValueError('The Pi SSH fingerprint changed. Verify its identity before updating the known host key.') from error
        except paramiko.PasswordRequiredException as error:
            raise SignInRequired(passphrase=True) from error
        except paramiko.AuthenticationException as error:
            raise SignInRequired() from error
        except EOFError as error:
            raise ValueError('The Pi closed the SSH connection before responding.') from error
        except paramiko.SSHException as error:
            if str(error) == 'No authentication methods available':
                raise SignInRequired() from error
            raise ValueError(f'SSH connection failed: {error}') from error
        finally:
            if not connected:
                ssh.close()

    def save_trust(self, path):
        trusted = self.verified_key
        if trusted:
            self.ssh.get_host_keys().add(trusted.hostname, trusted.key.get_name(), trusted.key)
            path.parent.mkdir(parents=True, exist_ok=True)
            temporary = path.with_suffix('.tmp')
            self.ssh.save_host_keys(str(temporary))
            temporary.replace(path)

    def connection(self, timeout):
        return _SSHConnection(self, self.port, timeout)

    def channel(self, timeout):
        transport = self.ssh.get_transport() if self.ssh else None
        if self.closed or not transport or not transport.is_active():
            raise OSError('Pi connection was lost. Choose Connect to reconnect.')
        try:
            channel = transport.open_channel('direct-tcpip', ('127.0.0.1', self.port),
                                             ('127.0.0.1', 0), timeout=timeout)
            channel.settimeout(timeout)
            return channel
        except Exception as error:
            raise OSError('Could not reach the Sentry API over SSH. Check that the Pi API service is running.') from error

    def grafana_setup(self, port, progress, *, acknowledge=False):
        _port(port)
        if self.closed or not self.ssh:
            raise OSError('Connect to the Pi before starting Grafana setup.')
        command = f'/usr/bin/python3 "$HOME/sentry-wifi/current/grafana_setup.py" --port {port}'
        if acknowledge:
            command += ' --ack-bootstrap'
        try:
            stdin, output, errors = self.ssh.exec_command(command, timeout=180)
            stdin.close()
            drain = threading.Thread(target=lambda: _discard_stream(errors), daemon=True)
            drain.start()
            result = None
            with output:
                for line in output:
                    event = json.loads(line)
                    if event.get('progress'):
                        progress(event['progress'])
                    elif event.get('error'):
                        raise ValueError(event['error'])
                    else:
                        result = event
                if output.channel.recv_exit_status() != 0 or result is None:
                    raise ValueError('Grafana setup did not complete. Verify that the Pi runs this Sentry release.')
            return result
        except (ValueError, OSError):
            raise
        except Exception as error:
            raise OSError('The SSH connection closed during Grafana setup. Reconnect and retry.') from error

    def close(self):
        self.closed = True
        if self.ssh:
            self.ssh.close()


def _discard_stream(stream):
    try:
        with stream:
            while stream.read(8192):
                pass
    except OSError:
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


def _discovery_sources():
    if sys.platform.startswith('linux'):
        entries = [(row.get('ifname', 'Network'), address['local'])
                   for row in telemetry._ip_json('addr', 'show')
                   if 'UP' in row.get('flags', ('UP',))
                   for address in row.get('addr_info', [])
                   if address.get('family') == 'inet' and 'local' in address]
    else:
        try:
            import psutil
        except ImportError as error:
            raise ValueError('Install the Sentry Admin desktop dependencies to search local adapters.') from error
        status = psutil.net_if_stats()
        entries = [(name, address.address) for name, addresses in psutil.net_if_addrs().items()
                   if name in status and status[name].isup
                   for address in addresses if address.family == socket.AF_INET]
    sources = {}
    for name, value in entries:
        address = ipaddress.IPv4Address(value)
        if not (address.is_unspecified or address.is_loopback or address.is_multicast):
            sources.setdefault(address, name)
    return sources


def _query_socket(source):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, source.packed)
        sock.bind((str(source), 0))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
    except OSError:
        sock.close()
        raise
    return sock


def discover(source='', timeout=2.5):
    nonce = secrets.token_hex(16)
    query = MAGIC + nonce.encode('ascii')
    offers, searched, failed = {}, [], []
    selected = source.strip()
    addresses = {ipaddress.IPv4Address(selected): selected} if selected else _discovery_sources()
    with ExitStack() as resources:
        pending = resources.enter_context(selectors.DefaultSelector())
        for address, name in addresses.items():
            try:
                sock = resources.enter_context(_query_socket(address))
                sock.sendto(query, (GROUP, PORT))
            except OSError:
                failed.append(f'{name} ({address})')
            else:
                pending.register(sock, selectors.EVENT_READ, (name, str(address)))
                searched.append(f'{name} ({address})')
        end = time.monotonic() + timeout
        retry_at = time.monotonic() + timeout / 2
        while pending.get_map() and (remaining := end - time.monotonic()) > 0 and len(offers) < 32:
            wait = min(remaining, max(0, retry_at - time.monotonic())) if retry_at else remaining
            for key, _events in pending.select(wait):
                try:
                    data, sender = key.fileobj.recvfrom(MAX_MESSAGE + 1)
                except OSError:
                    continue
                if result := _read_offer(data, sender, nonce):
                    name, source_ip = key.data
                    entry = offers.setdefault((result['address'], result['ssh_port']), {**result, 'adapters': []})
                    adapter = f'{name} ({source_ip})'
                    if adapter not in entry['adapters']:
                        entry['adapters'].append(adapter)
            if retry_at and time.monotonic() >= retry_at:
                retry_at = None
                for key in pending.get_map().values():
                    try:
                        key.fileobj.sendto(query, (GROUP, PORT))
                    except OSError:
                        continue
    return {'devices': sorted(offers.values(), key=lambda value: (value['name'], value['address'])),
            'searched': searched, 'failed': failed}


def _announcement_sockets(resources, address):
    group = socket.inet_aton(GROUP)
    listener = resources.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    reply = resources.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    # Linux must deliver only traffic for this socket's membership, not other local memberships of the group.
    listener.setsockopt(socket.IPPROTO_IP, getattr(socket, 'IP_MULTICAST_ALL', 49), 0)
    listener.bind((GROUP, PORT))
    listener.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, group + address.ip.packed)
    reply.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    reply.bind((str(address.ip), PORT))
    return listener, reply


def announce(addresses, name, user, ssh_port, api_port, *, active=lambda: True):
    if not USER.fullmatch(user) or not 1 <= len(name) <= 64 or not name.isprintable():
        raise ValueError('Use a printable device name and a valid SSH username')
    answer = {'name': name, 'user': user, 'ssh_port': _port(ssh_port), 'api_port': _port(api_port)}
    sockets = {}
    next_reply = {}
    with selectors.DefaultSelector() as pending:
        try:
            while active():
                current = {ipaddress.IPv4Interface(cidr) for cidr in addresses() if '/' in cidr}
                for address in sockets.keys() - current:
                    resources, listener = sockets.pop(address)
                    pending.unregister(listener)
                    resources.close()
                    next_reply.pop(address, None)
                for address in current - sockets.keys():
                    with ExitStack() as resources:
                        try:
                            listener, reply = _announcement_sockets(resources, address)
                        except OSError:
                            continue  # An address may disappear during a reconnect. Try again on the next refresh.
                        pending.register(listener, selectors.EVENT_READ, (address, reply))
                        sockets[address] = resources.pop_all(), listener
                end = time.monotonic() + 2
                while (remaining := end - time.monotonic()) > 0:
                    for key, _events in pending.select(remaining):
                        address, reply = key.data
                        try:
                            message, sender = key.fileobj.recvfrom(MAX_MESSAGE + 1)
                            nonce = message.removeprefix(MAGIC)
                            if (not active() or time.monotonic() < next_reply.get(address, 0) or not message.startswith(MAGIC)
                                    or not re.fullmatch(rb'[a-f0-9]{32}', nonce)
                                    or ipaddress.IPv4Address(sender[0]) not in address.network):
                                continue
                            response = MAGIC + json.dumps({**answer, 'nonce': nonce.decode()}, ensure_ascii=False).encode()
                            reply.sendto(response, sender)
                            next_reply[address] = time.monotonic() + .1
                        except OSError:
                            break
        finally:
            for resources, _listener in sockets.values():
                resources.close()
