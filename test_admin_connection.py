import importlib.util
import json
import socket
import tempfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import admin_connection as connection


class AdminConnectionTest(unittest.TestCase):
    def test_windows_discovery_uses_active_adapters_and_includes_link_local(self):
        def interface(ip):
            return [SimpleNamespace(family=socket.AF_INET, address=ip)]

        api = SimpleNamespace(net_if_stats=lambda: {name: SimpleNamespace(isup=name != 'Offline')
                                                    for name in ('Wi-Fi', 'Ethernet', 'Loopback', 'Offline')},
                              net_if_addrs=lambda: {'Wi-Fi': interface('192.0.2.8'),
                                                   'Ethernet': interface('169.254.1.5'),
                                                   'Loopback': interface('127.0.0.1'),
                                                   'Offline': interface('198.51.100.14')})
        with patch.object(connection.sys, 'platform', 'win32'), patch.dict(connection.sys.modules, psutil=api):
            sources = {str(ip): name for ip, name in connection._discovery_sources().items()}
        self.assertEqual(sources, {'192.0.2.8': 'Wi-Fi', '169.254.1.5': 'Ethernet'})

    def test_linux_discovery_reads_assigned_interface_addresses(self):
        with patch.object(connection.sys, 'platform', 'linux'), patch.object(connection.telemetry, '_ip_json', return_value=[
            {'ifname': 'eth0', 'flags': ['UP'], 'addr_info': [
                {'family': 'inet', 'local': '192.0.2.8'}, {'family': 'inet6', 'local': '::1'}]},
        ]) as kernel, patch.object(connection.socket, 'getaddrinfo') as resolver:
            self.assertEqual({str(ip): name for ip, name in connection._discovery_sources().items()}, {'192.0.2.8': 'eth0'})
        kernel.assert_called_once_with('addr', 'show')
        resolver.assert_not_called()

    def test_discovery_uses_sender_address_and_matches_the_query(self):
        body = {'nonce': 'abcd', 'name': 'Pi', 'user': 'operator', 'ssh_port': 22, 'api_port': 8766,
                'address': '203.0.113.25'}
        packet = connection.MAGIC + json.dumps(body).encode()
        sender = ('192.0.2.4', connection.PORT)
        self.assertEqual(connection._read_offer(packet, sender, 'abcd'), {
            'address': sender[0], 'name': 'Pi', 'user': 'operator', 'ssh_port': 22, 'api_port': 8766})
        self.assertIsNone(connection._read_offer(packet, sender, 'other'))
        self.assertIsNone(connection._read_offer(packet, ('192.0.2.4', 22), 'abcd'))
        malformed = connection.MAGIC + json.dumps({**body, 'ssh_port': 0}).encode()
        self.assertIsNone(connection._read_offer(malformed, sender, 'abcd'))

    def test_ssh_validates_inputs(self):
        for host, user, port in (('-oFoo', 'operator', 22), ('pi.example', 'some user', 22),
                                  ('pi.example', 'operator', 0)):
            with self.subTest(host=host, user=user, port=port), self.assertRaises(ValueError):
                connection.Tunnel(host, user, port)

    @unittest.skipUnless(importlib.util.find_spec('paramiko'), 'install the desktop dependencies to exercise SSH')
    def test_ssh_verifies_before_auth_and_forwards_http_without_local_listener(self):
        import paramiko

        trusted = paramiko.RSAKey.generate(2048)
        replacement = paramiko.RSAKey.generate(2048)
        attempts, destinations = [], []
        listener = socket.socket()
        self.addCleanup(listener.close)
        listener.bind(('127.0.0.1', 0))
        listener.listen()
        listener.settimeout(6)
        port = listener.getsockname()[1]

        class Server(paramiko.ServerInterface):
            def check_auth_password(self, username, password):
                attempts.append((username, password))
                return paramiko.AUTH_SUCCESSFUL if password == 'fixture' else paramiko.AUTH_FAILED

            def check_channel_direct_tcpip_request(self, channel_id, origin, destination):
                destinations.append(destination)
                return paramiko.OPEN_SUCCEEDED

        def run():
            for key in (trusted, trusted, replacement):
                try:
                    client, _ = listener.accept()
                except OSError:
                    return
                with client, paramiko.Transport(client) as server:
                    server.add_server_key(key)
                    try:
                        server.start_server(server=Server())
                        channel = server.accept(2)
                        if channel:
                            with channel:
                                request = channel.recv(4096)
                                if request:
                                    channel.sendall(b'HTTP/1.0 200 OK\r\nContent-Length: 15\r\n\r\n')
                                    time.sleep(.05)
                                    channel.sendall(b'{"profiles":{}}')
                    except (EOFError, OSError, paramiko.SSHException):
                        pass

        worker = threading.Thread(target=run, daemon=True)
        worker.start()
        with tempfile.TemporaryDirectory() as directory, patch.object(Path, 'home', return_value=Path(directory)):
            known = Path(directory) / 'known_hosts'
            first = connection.Tunnel('127.0.0.1', 'tester', port)
            with self.assertRaises(connection.UnknownHost) as confirmation:
                first.wait(known, password='fixture')
            self.assertEqual(attempts, [])
            self.assertTrue(confirmation.exception.fingerprint.startswith('SHA256:'))
            client = connection.Tunnel('127.0.0.1', 'tester', port)
            self.addCleanup(client.close)
            client.wait(known, trusted=confirmation.exception, password='fixture')
            client.save_trust(known)
            self.assertIn(f'[127.0.0.1]:{port}', known.read_text())
            self.assertEqual(attempts, [('tester', 'fixture')])
            self.assertEqual(destinations, [('127.0.0.1', 8766)])
            client.close()
            changed = connection.Tunnel('127.0.0.1', 'tester', port)
            with self.assertRaisesRegex(ValueError, 'fingerprint changed'):
                changed.wait(known, password='fixture')
        worker.join(3)
