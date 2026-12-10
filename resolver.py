"""Resolve explicitly configured IPv4 targets through a connection's DNS server."""

import ipaddress
import secrets
import socket
import struct
import threading
import time


class DNSError(Exception):
    pass


def _question(host):
    labels = host.rstrip('.').encode('ascii').split(b'.')
    return b''.join(bytes([len(label)]) + label for label in labels) + b'\0\0\1\0\1'


def _skip_name(packet, offset):
    while offset < len(packet):
        size = packet[offset]
        offset += 1
        if size == 0:
            return offset
        if size & 0xc0 == 0xc0 and offset < len(packet):
            return offset + 1
        if size > 63:
            break
        offset += size
    raise DNSError('dns_invalid_reply')


def parse_reply(packet, identifier, question, *, all_addresses=False):
    if len(packet) < 12:
        raise DNSError('dns_invalid_reply')
    response_id, flags, questions, answers, _, _ = struct.unpack_from('!6H', packet)
    offset = 12 + len(question)
    if response_id != identifier or flags & 0xf800 != 0x8000 or questions != 1 or packet[12:offset] != question:
        raise DNSError('dns_invalid_reply')
    if flags & 0x0200:
        raise DNSError('dns_truncated')
    if flags & 0xf == 3:
        raise DNSError('dns_name_not_found')
    if flags & 0xf:
        raise DNSError('dns_server_error')
    ttl_limit = 300
    addresses = set()
    for _ in range(answers):
        offset = _skip_name(packet, offset)
        if offset + 10 > len(packet):
            raise DNSError('dns_invalid_reply')
        kind, record_class, ttl, count = struct.unpack_from('!HHIH', packet, offset)
        offset += 10
        if offset + count > len(packet):
            raise DNSError('dns_invalid_reply')
        ttl_limit = min(ttl_limit, ttl)
        if kind == record_class == 1 and count == 4:
            address = socket.inet_ntoa(packet[offset:offset + count])
            if not all_addresses:
                return address, ttl_limit
            addresses.add(address)
        offset += count
    if addresses:
        return sorted(addresses), ttl_limit
    raise DNSError('dns_no_ipv4')


class Resolver:
    def __init__(self, server, interface):
        self.server = server
        self.interface = interface
        self.cache = {}
        self.locks = {}
        self.lock = threading.Lock()

    def resolve(self, target, timeout):
        try:
            return str(ipaddress.IPv4Address(target))
        except ipaddress.AddressValueError:
            pass
        if not self.server:
            raise DNSError('dns_not_configured')
        host = target.rstrip('.').lower()
        deadline = time.monotonic() + timeout
        with self.lock:
            host_lock = self.locks.setdefault(host, threading.Lock())
        if not host_lock.acquire(timeout=timeout):
            raise DNSError('dns_timeout')
        try:
            return self._resolve_cached(host, deadline)
        finally:
            host_lock.release()

    def _resolve_cached(self, host, deadline):
        now = time.monotonic()
        expires, address, error = self.cache.get(host, (0, None, None))
        if now < expires:
            if error:
                raise DNSError(error)
            return address
        if now >= deadline:
            raise DNSError('dns_timeout')
        try:
            address, ttl = self._query(host, deadline - now)
        except (OSError, DNSError) as exc:
            reason = ('dns_timeout' if isinstance(exc, TimeoutError) else
                      str(exc) if isinstance(exc, DNSError) else 'dns_unavailable')
            self.cache[host] = (time.monotonic() + 5, None, reason)
            raise DNSError(reason) from exc
        self.cache[host] = (time.monotonic() + ttl, address, None)
        return address

    def resolve_all_ipv4(self, host, timeout):
        try:
            return self._query(host.rstrip('.').lower(), timeout, all_addresses=True)[0]
        except TimeoutError as exc:
            raise DNSError('dns_timeout') from exc
        except OSError as exc:
            raise DNSError('dns_unavailable') from exc

    def _query(self, host, timeout, *, all_addresses=False):
        identifier = secrets.randbelow(65536)
        question = _question(host)
        query = struct.pack('!6H', identifier, 0x0100, 1, 0, 0, 0) + question
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            if self.interface:
                try:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, self.interface.encode() + b'\0')
                except (AttributeError, OSError) as exc:
                    raise DNSError('dns_bind_failed') from exc
            sock.settimeout(timeout)
            sock.connect((self.server, 53))
            sock.sendall(query)
            return parse_reply(sock.recv(512), identifier, question, all_addresses=all_addresses)
