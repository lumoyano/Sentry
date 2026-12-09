import json
import unittest
from unittest.mock import Mock, patch

import admin_connection as connection


class AdminConnectionTest(unittest.TestCase):
    def test_discovery_checks_distinct_local_adapters_without_using_link_local(self):
        addresses = ['192.0.2.8', '169.254.1.5', '127.0.0.1', '192.0.2.8', '198.51.100.14']
        with patch.object(connection.telemetry, '_ip_json', return_value=[]), \
             patch.object(connection.socket, 'getaddrinfo', return_value=[(None, None, None, None, (ip, 0)) for ip in addresses]):
            self.assertEqual([str(ip) for ip in connection._discovery_sources()], ['192.0.2.8', '198.51.100.14'])

    def test_linux_discovery_reads_assigned_interface_addresses(self):
        with patch.object(connection.sys, 'platform', 'linux'), patch.object(connection.telemetry, '_ip_json', return_value=[
            {'addr_info': [{'family': 'inet', 'local': '192.0.2.8'}, {'family': 'inet6', 'local': '::1'}]},
        ]) as kernel, patch.object(connection.socket, 'getaddrinfo') as resolver:
            self.assertEqual([str(ip) for ip in connection._discovery_sources()], ['192.0.2.8'])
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

    def test_ssh_validates_inputs_and_forwards_only_to_loopback(self):
        command = connection._ssh_args(8766, 'pi.example', 'operator', 22, 'C:/keys/pi key', 12345)
        self.assertIn('127.0.0.1:12345:127.0.0.1:8766', command)
        self.assertIn('StrictHostKeyChecking=ask', command)
        self.assertEqual(command[command.index('-i') + 1], 'C:/keys/pi key')
        self.assertEqual(command[-1], 'pi.example')
        for host, user, port in (('-oFoo', 'operator', 22), ('pi.example', 'some user', 22), ('pi.example', 'operator', 0)):
            with self.subTest(host=host, user=user, port=port), self.assertRaises(ValueError):
                connection._ssh_args(8766, host, user, port, '', 12345)

    def test_ssh_wait_checks_sentry_and_terminates_its_process(self):
        proc = Mock()
        proc.poll.return_value = None
        with patch.object(connection.shutil, 'which', return_value='ssh'), \
             patch.object(connection.subprocess, 'Popen', return_value=proc), patch.object(connection, 'Client') as client:
            client.return_value.request.return_value = {'profiles': {}}
            tunnel = connection.Tunnel('pi.example', 'operator')
            tunnel.wait(timeout=.1)
            client.return_value.request.assert_called_once_with('/v1/connections')
            tunnel.close()
            proc.terminate.assert_called_once()
