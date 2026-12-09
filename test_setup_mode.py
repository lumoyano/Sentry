import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from interface_roles import DEFAULT, InterfaceRoles


BOTH = {'eth0': 'sentry', 'wlan0': 'sentry'}


class SetupModeTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.saved = self.root / 'interface-roles.json'
        self.saved.write_text(json.dumps(BOTH), encoding='utf-8')
        self.next_boot = 'one'
        self.usb = False
        self.wifi = 'Work network'
        self.reject_exit = False
        self.reject_wired = False
        self.security = 'wpa-psk'
        self.calls = []
        patches = (
            patch('setup_mode.boot_id', side_effect=lambda: self.next_boot),
            patch('setup_mode.usb_requested', side_effect=lambda: self.usb),
            patch('interface_roles._run', side_effect=self.command),
        )
        for source in patches:
            source.start()
            self.addCleanup(source.stop)

    def command(self, *args, **options):
        self.calls.append(args)
        if 'GENERAL.CONNECTION' in args:
            return self.wifi
        if '802-11-wireless.mode' in args:
            return 'ap'
        if '802-11-wireless-security.key-mgmt' in args:
            return self.security
        if '802-11-wireless.ssid' in args:
            return 'Sentry'
        if self.reject_wired and args == ('systemctl', '--user', 'start', 'wired'):
            raise ValueError('Wired service failed')
        if args[:5] == ('nmcli', '--wait', '15', 'connection', 'up'):
            self.wifi = 'Sentry Management'
        if args[:5] == ('nmcli', '--wait', '15', 'connection', 'down'):
            if self.reject_exit:
                raise ValueError('NetworkManager rejected the change')
            self.wifi = 'Work network'
        return ''

    def roles(self):
        return InterfaceRoles(self.saved, {'eth0': 'wired', 'wlan0': 'wifi'},
                              {'eth0': self.root / 'e.db', 'wlan0': self.root / 'w.db'},
                              lambda path, body: path.write_text(body, encoding='utf-8'))

    def test_arm_survives_service_restart_and_activates_on_next_boot(self):
        roles = self.roles()
        roles.arm_setup(True)
        self.assertEqual(roles.roles, BOTH)
        self.assertTrue(self.roles().snapshot()['setup']['armed'])
        self.next_boot = 'two'
        roles = self.roles()
        self.assertEqual(roles.roles, DEFAULT)
        self.assertEqual(roles.snapshot()['setup']['ssid'], 'Sentry')
        self.assertIn(('systemctl', '--user', 'stop', 'wifi'), self.calls)
        self.assertIn(('systemctl', '--user', 'start', 'wired'), self.calls)
        self.assertFalse(roles.snapshot()['setup']['armed'])
        self.assertEqual(json.loads(self.saved.read_text()), BOTH)
        self.next_boot = 'three'
        self.assertTrue(self.roles().setup_applied)

    def test_usb_overrides_roles_before_startup_and_exit_restores_saved_roles(self):
        self.usb = True
        roles = self.roles()
        self.assertTrue(roles.setup_applied)
        self.assertNotIn(('systemctl', '--user', 'start', 'wired', 'wifi'), self.calls)
        self.usb = False
        roles.exit_setup()
        self.assertEqual(self.wifi, 'Work network')
        self.assertEqual(self.roles().roles, BOTH)
        self.assertFalse(roles.setup_applied)

    def test_save_after_setup_and_rollback_failed_exit(self):
        self.usb = True
        roles = self.roles()
        roles.configure(BOTH)
        self.assertEqual(roles.roles, DEFAULT)
        self.reject_exit = True
        with self.assertRaisesRegex(ValueError, 'rejected'):
            roles.exit_setup()
        self.assertTrue(roles.snapshot()['setup']['active'])
        self.assertEqual(roles.roles, DEFAULT)
        self.assertEqual(json.loads(self.saved.read_text()), BOTH)
        self.reject_exit = False
        roles.exit_setup()
        self.assertEqual(roles.roles, BOTH)

    def test_cancelled_or_unprotected_hotspot_does_not_change_saved_roles(self):
        roles = self.roles()
        roles.arm_setup(True)
        roles.arm_setup(False)
        self.next_boot = 'two'
        self.assertEqual(self.roles().roles, BOTH)
        self.security = 'none'
        with self.assertRaisesRegex(ValueError, 'password-protected'):
            roles.arm_setup(True)
        self.usb = True
        self.next_boot = 'three'
        fallback = self.roles()
        self.assertFalse(fallback.setup_applied)
        self.assertEqual(fallback.roles, BOTH)
        self.assertIn('password-protected', fallback.error)


    def test_ethernet_failure_keeps_setup_hotspot_available(self):
        self.usb = True
        self.reject_wired = True
        roles = self.roles()
        self.assertTrue(roles.setup_applied)
        self.assertEqual(self.wifi, 'Sentry Management')
        self.assertIn('Wired service failed', roles.error)
