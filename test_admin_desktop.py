import json
import os
import tkinter as tk
import unittest
from datetime import datetime, timedelta, timezone
from tempfile import TemporaryDirectory
from tkinter import ttk
from unittest.mock import patch

import admin_desktop


STAMP = '2026-12-09T00:04:05.000Z'
EARLIER = '2026-12-08T23:02:03.000Z'


def descendants(parent, kind):
    for widget in parent.winfo_children():
        if isinstance(widget, kind):
            yield widget
        yield from descendants(widget, kind)


class DesktopTablesTest(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        env = patch.dict(os.environ, LOCALAPPDATA=directory.name)
        env.start()
        self.addCleanup(env.stop)
        try:
            self.root = tk.Tk()
        except tk.TclError as exc:
            self.skipTest(str(exc))
        self.addCleanup(self.close_root, self.root)
        self.root.geometry('1100x640')
        with patch.object(admin_desktop.Desktop, 'refresh'):
            self.app = admin_desktop.Desktop(self.root, 8766)
            self.root.update()
        fixed = timezone(timedelta(hours=-7))
        original_stamp = admin_desktop._timestamp

        class LocalStamp(datetime):
            def astimezone(self, tz=None):
                return super().astimezone(tz or fixed)

        def stamp(value):
            result = original_stamp(value)
            return LocalStamp.fromtimestamp(result.timestamp(), tz=timezone.utc) if result else None

        times = patch.object(admin_desktop, '_timestamp', stamp)
        times.start()
        self.addCleanup(times.stop)

    @staticmethod
    def close_root(root):
        for job in root.tk.call('after', 'info'):
            root.after_cancel(job)
        root.destroy()

    def heading(self, table, *keys):
        columns = tuple(table.cget('displaycolumns'))
        wanted = {f'#{columns.index(key) + 1}': key for key in keys}
        for step in range(21):
            table.xview_moveto(step / 20)
            self.root.update_idletasks()
            seen = {}
            for x in range(6, table.winfo_width() - 6, 4):
                if table.identify_region(x, 8) == 'heading':
                    seen[wanted.get(table.identify_column(x))] = x
            if all(key in seen for key in keys):
                return [seen[key] for key in keys]
        self.fail(f'Could not locate headings {keys} at {columns}')

    def click_heading(self, table, key):
        x, = self.heading(table, key)
        table.event_generate('<ButtonPress-1>', x=x, y=8)
        table.event_generate('<ButtonRelease-1>', x=x, y=8)

    def move_heading(self, table, source, target):
        start, end = self.heading(table, source, target)
        table.event_generate('<ButtonPress-1>', x=start, y=8)
        table.event_generate('<ButtonRelease-1>', x=end, y=8)

    def test_every_page_and_readable_grid_has_movable_sortable_columns(self):
        app = self.app
        profile = {'id': 'eth0', 'name': 'Home Ethernet', 'role': 'sentry', 'speed_configured': False,
                   'service': {'state': 'inactive', 'available': True}, 'targets': []}
        connections = {'eth0': {'connection': {'name': profile['name']}, 'status': 'normal',
                                'last_sample_at': STAMP, 'stale': False}}
        roles = {'roles': {'eth0': 'sentry', 'wlan0': 'admin'}, 'error': None}
        app.profile = 'eth0'
        app.token = 'test'
        workspace = {'profiles': [profile], 'operating': roles, 'documents': []}
        entry = {'id': 2, 'kind': 'hourly', 'started_at': STAMP, 'completed_at': STAMP, 'measurements': {}}
        data = {
            'paths': {'targets': [{'label': 'host', 'paths': {'eth0': {'result': 'pass', 'observed_at': STAMP}}}]},
            'samples': {'samples': [{'observed_at': STAMP, 'checks': {'host': {'result': 'pass'}}}]},
            'diagnostics': {'diagnostics': [entry]},
            'baseline-status': {'recent': [{**entry, 'kind': 'baseline', 'measurements': {
                'from': STAMP, 'through': STAMP, 'kind': 'daily'}}], 'queued': None},
            'speed': {'tests': [entry], 'enabled': False},
            'incidents': {'incidents': [{'id': 1, 'opening': {}, 'target': 'host', 'kind': 'unreachable',
                                         'status': 'open', 'started_at': STAMP, 'ended_at': None}]},
            'gaps': {'gaps': [{'last_sample_at': EARLIER, 'next_sample_at': STAMP, 'between_samples_s': 3722}]},
            'portable': {'interface': 'wlan0', 'connected': False, 'running': False, 'sessions': [{'id': 1, 'state': 'completed', 'started_at': STAMP,
                                       'interface': 'wlan0', 'check_count': 0}],
                         'current_id': None, 'can_run_script': False, 'error': None, 'before': None,
                         'has_more': False},
            'dashboard': {'url': None, 'listening': False, 'address': '127.0.0.1', 'port': 8767,
                          'origin': '', 'error': None, 'token': ''},
        }
        tables = 0
        zones = ('UTC', 'Local')
        formats = ('Full', 'Short')

        def assert_controls(table):
            cols = tuple(table.cget('columns'))
            for column in cols:
                self.click_heading(table, column)
                self.assertTrue(table.heading(column, 'text').endswith(' ▲'))
                self.click_heading(table, column)
                self.assertTrue(table.heading(column, 'text').endswith(' ▼'))
                displayed = tuple(table.cget('displaycolumns'))
                index = displayed.index(column)
                neighbor = displayed[index + 1] if index + 1 < len(displayed) else displayed[index - 1]
                self.move_heading(table, column, neighbor)
                self.assertEqual(tuple(table.cget('displaycolumns')).index(column), displayed.index(neighbor))

        for scale in (120 / 72, 144 / 72):
            self.root.tk.call('tk', 'scaling', scale)
            admin_desktop._configure_type(self.root)
            for pages in admin_desktop.PAGES.values():
                for page in pages:
                    with self.subTest(page=page, scale=scale):
                        for widget in (*app.content.winfo_children(), *app.actions.winfo_children()):
                            widget.destroy()
                        app.page = page
                        app.display(page, 'eth0', (connections, workspace, 'eth0', data), '')
                        self.root.update()
                        selectors = [menu for menu in descendants(self.root, ttk.Combobox)
                                     if tuple(menu.cget('values')) in (zones, formats)]
                        self.assertEqual(len(selectors), 2)
                        zone, _ = selectors
                        app.zone.set('UTC')
                        app.precision.set('Full')
                        zone.event_generate('<<ComboboxSelected>>')
                        for table in descendants(app.content, ttk.Treeview):
                            notebook = next((parent for parent in descendants(app.content, ttk.Notebook)
                                             if str(table.master.master) in parent.tabs()), None)
                            if notebook:
                                notebook.select(table.master.master)
                                self.root.update()
                            assert_controls(table)
                            stamped = [(item, key) for item in table.get_children() for key in table.cget('columns')
                                       if table.set(item, key) == '2026-12-09 00:04:05.000 UTC']
                            if page in ('Collection settings', 'Logs', 'Incidents', 'Collection gaps', 'Portable sessions'):
                                self.assertTrue(stamped)
                            for timezone_name, precision, expected in (
                                    ('Local', 'Short', '12-08 17:04'),
                                    ('Local', 'Full', '2026-12-08 17:04:05.000-07:00'),
                                    ('UTC', 'Short', '12-09 00:04'),
                                    ('UTC', 'Full', '2026-12-09 00:04:05.000 UTC')):
                                app.zone.set(timezone_name)
                                app.precision.set(precision)
                                zone.event_generate('<<ComboboxSelected>>')
                                for item, key in stamped:
                                    self.assertEqual(table.set(item, key), expected)
                            tables += 1
        self.assertEqual(tables, 26)
        app.show_event('Recorded evidence', {'when': STAMP, 'nested': {'when': EARLIER, 'value': 10}})
        self.root.update()
        details, = [grid for grid in descendants(self.root, ttk.Treeview) if tuple(grid.cget('columns')) == ('field', 'value')]
        assert_controls(details)
        parent = next(row for row in details.get_children() if details.get_children(row))
        children = set(details.get_children(parent))
        self.assertEqual(len(children), 2)
        self.click_heading(details, 'field')
        self.assertEqual(set(details.get_children(parent)), children)
        with app.prefs_path.open(encoding='utf-8') as handle:
            self.assertIn('Readable record details', json.load(handle)['column_order'])

    def test_preference_refresh_keeps_identity_and_raw_json(self):
        app = self.app
        app.time_views.clear()
        callbacks = []
        selected = app.table(('Observation', 'Number'), [(STAMP, 10), (EARLIER, 2), (None, None)],
                             open_row=callbacks.append)
        table, = descendants(app.content, ttk.Treeview)
        app.show_event('Evidence', {'observed_at': STAMP})
        self.root.update()
        detail, = [grid for grid in descendants(self.root, ttk.Treeview)
                   if tuple(grid.cget('columns')) == ('field', 'value')]
        raw, = [view for view in descendants(self.root, tk.Text) if STAMP in view.get('1.0', 'end')]
        menu = next(menu for menu in descendants(self.root, ttk.Combobox)
                    if tuple(menu.cget('values')) == ('UTC', 'Local'))
        for zone, precision, expected in (
                ('UTC', 'Full', '2026-12-09 00:04:05.000 UTC'),
                ('UTC', 'Short', '12-09 00:04'),
                ('Local', 'Full', '2026-12-08 17:04:05.000-07:00'),
                ('Local', 'Short', '12-08 17:04')):
            app.zone.set(zone)
            app.precision.set(precision)
            menu.event_generate('<<ComboboxSelected>>')
            self.assertEqual(table.set('0', '0'), expected)
            self.assertEqual(detail.set(detail.get_children()[0], 'value'), expected)
            self.assertIn(STAMP, raw.get('1.0', 'end'))
        self.click_heading(table, '1')
        self.assertEqual(table.get_children(), ('1', '0', '2'))
        self.click_heading(table, '1')
        self.assertEqual(table.get_children(), ('0', '1', '2'))
        self.click_heading(table, '0')
        self.assertEqual(table.get_children(), ('1', '0', '2'))
        self.assertEqual(selected(), 0)
        table.focus_force()
        self.root.update()
        table.event_generate('<Return>')
        self.assertEqual(callbacks, [0])
        self.move_heading(table, '0', '1')
        saved = app.column_orders.copy()
        fresh = tk.Toplevel(self.root)
        with patch.object(admin_desktop.Desktop, 'refresh'):
            reopened = admin_desktop.Desktop(fresh, 8766)
            reopened.table(('Observation', 'Number'), [(STAMP, 10), (EARLIER, 2)])
        table, = descendants(reopened.content, ttk.Treeview)
        self.assertEqual(tuple(table.cget('displaycolumns')), ('1', '0'))
        self.assertEqual(reopened.column_orders, saved)
        self.assertEqual((reopened.zone.get(), reopened.precision.get()), ('Local', 'Short'))
        fresh.destroy()

    def test_speed_settings_enable_the_default_provider_without_enabling_schedules(self):
        profile = {'id': 'eth0', 'name': 'Home Ethernet'}
        self.app.edit_settings({'values': {}}, profile)
        dialog, = [widget for widget in self.root.winfo_children() if isinstance(widget, tk.Toplevel)]
        provider, = descendants(dialog, ttk.Combobox)
        self.assertEqual(provider.get(), 'Cloudflare')
        self.assertTrue(provider.instate(['disabled']))
        enabled = next(control for control in descendants(dialog, ttk.Checkbutton)
                       if str(control.master.grid_slaves(row=int(control.grid_info()['row']), column=0)[0]['text']) ==
                       'Enable speed tests')
        enabled.invoke()
        self.assertTrue(provider.instate(['!disabled']))
        with patch.object(self.app, 'save') as save:
            button = next(item for item in descendants(dialog, ttk.Button) if item['text'] == 'Save')
            button.invoke()
        values = save.call_args.args[1]['values']
        self.assertEqual(values['speed']['provider'], 'cloudflare')
        self.assertEqual(values['speed']['max_tests_per_day'], 30)
        self.assertFalse(any((values['hourly_speed'], values['baseline_speed'], values['speed']['automatic'])))

    def test_grafana_links_follow_each_live_pi_interface(self):
        app = self.app
        feed = {'url': 'http://127.0.0.1:8770/v1/', 'listening': True, 'token': '', 'error': None,
                'grafana_port': 3100}
        app.workspace = {'profiles': [{'id': 'wlan0', 'addresses': ['192.0.2.8']},
                                      {'id': 'eth0', 'addresses': ['169.254.17.4']}]}
        with patch('admin_desktop.webbrowser.open') as browser:
            app.dashboard({}, None, {'dashboard': feed})
            buttons = {button['text']: button for button in descendants(app.actions, ttk.Button)}
            buttons['Open via Wi-Fi'].invoke()
            browser.assert_called_with('http://192.0.2.8:3100/d/sentry-network-health/sentry-network-health')
            buttons['Open via Ethernet'].invoke()
            browser.assert_called_with('http://169.254.17.4:3100/d/sentry-network-health/sentry-network-health')
            for widget in (*app.content.winfo_children(), *app.actions.winfo_children()):
                widget.destroy()
            app.workspace['profiles'][0]['addresses'] = []
            app.workspace['profiles'][1]['addresses'] = ['198.51.100.7']
            app.dashboard({}, None, {'dashboard': feed})
            buttons = {button['text']: button for button in descendants(app.actions, ttk.Button)}
            self.assertTrue(buttons['Open via Wi-Fi'].instate(['disabled']))
            buttons['Open via Ethernet'].invoke()
            browser.assert_called_with('http://198.51.100.7:3100/d/sentry-network-health/sentry-network-health')
            self.root.update_idletasks()
