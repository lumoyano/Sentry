"""Native administration for Sentry over a local SSH tunnel."""

import argparse
from contextlib import closing
import ctypes
import http.client
import ipaddress
import json
import os
import queue
import re
import sys
import threading
import tkinter as tk
import webbrowser
from datetime import datetime, timezone
from pathlib import Path
from tkinter import filedialog, font, messagebox, simpledialog, ttk
from urllib.parse import urlencode, urlsplit
from weakref import WeakKeyDictionary

from admin_client import Client
from config import CHECK_SWITCHES
from admin_connection import SignInRequired, Tunnel, UnknownHost, discover
from interface_roles import HOTSPOT, ROLES, validate_roles
from setup_mode import USB_LABEL, USB_MARKER
from target_details import destination_text, display_destination, evidence_path, route_text


SETUP_GUIDE = Path(__file__).resolve().parent / 'docs' / 'ADMIN.md'
GRAFANA_DASHBOARD = Path(__file__).resolve().parent / 'dashboards' / 'sentry-network-health.json'
GRAFANA_SETUP_HEADING = 'Import the network health dashboard'
GRAFANA_DASHBOARD_PATH = '/d/sentry-network-health/sentry-network-health'

PAGES = {
    'Monitoring': ('Collection settings', 'Monitored targets'),
    'Operations': ('Logs', 'Incidents', 'Collection gaps', 'Portable sessions'),
    'Configuration': ('Administration', 'Configuration files', 'Dashboard data'),
}

COLLECTION = (
    ('Collector interval (s)', 'interval_s', 30), ('Probe timeout (s)', 'probe_timeout_s', 1.0),
    ('Retention (days, 0 keeps history)', 'raw_retention_days', 0),
    ('Failures to open an incident', 'failure_confirmations', 2), ('Passes to close an incident', 'recovery_confirmations', 2),
    ('Hourly check interval (s)', 'hourly_interval_s', 3600), ('Baseline start hour', 'baseline_hour', 3),
    ('Baseline window (minutes)', 'baseline_window_min', 30), ('Baseline minimum coverage', 'baseline_min_coverage', .8),
)
SPEED = (
    ('Payload bytes', 'bytes', 2097152), ('Deadline (s)', 'timeout_s', 8.0),
    ('Low speed (Mbps)', 'min_mbps', 10.0), ('Cooldown (s)', 'cooldown_s', 300),
    ('Maximum attempts per day', 'max_tests_per_day', 30), ('Low-speed confirmations', 'confirmations', 2),
)


def _pixels(widget, logical_pixels):
    return round(logical_pixels * widget.winfo_fpixels('1i') / 96)


def _size_window(window, preferred, minimum):
    available = window.maxsize()
    limit = tuple(max(1, size - _pixels(window, 12)) for size in available)
    window.minsize(*(min(_pixels(window, size), space) for size, space in zip(minimum, limit)))
    if preferred:
        width, height = (min(_pixels(window, size), space) for size, space in zip(preferred, limit))
        window.geometry(f'{width}x{height}')


def _configure_type(root):
    for name in ('TkDefaultFont', 'TkTextFont', 'TkFixedFont', 'TkMenuFont'):
        font.nametofont(name, root=root).configure(size=12)
    font.nametofont('TkHeadingFont', root=root).configure(size=12, weight='bold')
    root.option_add('*TCombobox*Listbox.font', 'TkDefaultFont')
    style = ttk.Style(root)
    style.configure('.', font='TkDefaultFont')
    row_height = font.nametofont('TkDefaultFont', root=root).metrics('linespace') + _pixels(root, 8)
    style.configure('Treeview', rowheight=row_height)
    style.configure('Treeview.Heading', font='TkHeadingFont')


def _shown(value):
    return '—' if value is None or value == '' else str(value)


def _portable_page(before):
    return 'portable' if before is None else 'portable?' + urlencode({'before': before})


def _collector_state(connection, profile=None):
    if profile:
        if profile.get('role') in ('admin', 'portable'):
            return 'Idle'
        service = profile['service']
        states = {'inactive': 'Stopped', 'failed': 'Failed', 'activating': 'Starting', 'deactivating': 'Stopping'}
        if service['available'] and service['state'] in states:
            return states[service['state']]
    if connection['status'] == 'unavailable':
        return 'Unavailable'
    if not connection['last_sample_at']:
        return 'No readings'
    if connection['stale']:
        return 'Stale'
    return {'standby': 'Standby', 'flag': 'Current · flagged'}.get(connection['status'], 'Current')


_EVENT_TERMS = {'ip': 'IP', 'ipv4': 'IPv4', 'http': 'HTTP', 'https': 'HTTPS', 'dns': 'DNS', 'tcp': 'TCP',
                'icmp': 'ICMP', 'tls': 'TLS', 'id': 'ID', 'mac': 'MAC', 'ssid': 'SSID', 'bssid': 'BSSID',
                'lldp': 'LLDP', 'pvid': 'PVID', 'wifi': 'Wi-Fi', 'rx': 'RX', 'tx': 'TX'}
_EVENT_UNITS = {'ms': 'ms', 's': 's', 'mbps': 'Mbps', 'dbm': 'dBm', 'mhz': 'MHz', 'pct': '%'}
_EVENT_STATES = {'result', 'reason', 'state', 'status', 'kind', 'coverage', 'closure_reason',
                 'speed_skip_reason', 'capture_state', 'medium', 'direction'}


def _event_label(key):
    words = key.split('_')
    unit = _EVENT_UNITS.get(words[-1]) if len(words) > 1 else None
    if unit:
        words.pop()
    label = ' '.join(_EVENT_TERMS.get(word, word) for word in words)
    return label[:1].upper() + label[1:] + (f' ({unit})' if unit else '')


def _diagnostic_kind(entry):
    kind = entry['kind'].removesuffix('_aborted').removesuffix('_interrupted')
    if kind == 'baseline':
        return 'Manual baseline' if (entry.get('measurements') or {}).get('kind') == 'manual' else 'Overnight reference'
    labels = {'baseline_snapshot': 'Daily snapshot', 'hourly': 'Hourly service checks', 'hourly_speed': 'Hourly speed',
              'daily_speed': 'Daily baseline speed', 'manual': 'On demand', 'triggered': 'Automatic'}
    return labels.get(kind, _event_label(kind))


def _speed_reason(reason):
    labels = {'speed_cooldown': 'Speed-test cooldown', 'speed_budget_exhausted': '24-hour speed-test budget used',
              'no_speed_peer': 'Choose a speed provider in Collection settings',
              'outside_configured_subnet': 'Reconnect to the configured network',
              'carrier_not_ready': 'Reconnect the selected interface',
              'routed_path_required': 'Restore the WAN route on this interface',
              'dns_not_configured': 'Set DNS for this interface',
              'dns_no_interface_route': 'Restore the interface route to its DNS server',
              'dns_timeout': 'The selected interface DNS server did not respond',
              'speed_transfer_busy': 'Another interface is running a speed test',
              'collector_interrupted': 'Collector restarted during the check',
              'baseline_snapshot_missed': 'Daily snapshot missed'}
    return labels.get(reason, _event_label(reason))


def _incident_check_type(incident, reading, path):
    match incident['kind']:
        case 'hourly_http':
            return 'Hourly HTTP'
        case 'slow_speed':
            return 'Speed test'
        case 'unreachable':
            if incident['target'] in ('ethernet', 'wifi'):
                return 'Link'
            target = reading.get('destination') or path.get('destination') or ''
            if target.startswith(('http://', 'https://')) or reading.get('http_status') is not None:
                return 'Regular HTTP'
            return 'Ping' if target else 'Reachability'
        case kind:
            return _event_label(kind)


def _event_value(key, value):
    if value is None:
        return 'Not recorded'
    if isinstance(value, bool):
        return 'Yes' if value else 'No'
    if isinstance(value, str):
        if not value:
            return '(empty)'
        if key in _EVENT_STATES:
            return _event_label(value)
    return str(value)


def _event_rows(record, depth=0):
    if isinstance(record, dict):
        items = record.items()
    else:
        items = ((f'Item {index}', value) for index, value in enumerate(record, 1))
    for key, value in items:
        label = _event_label(key)
        group = isinstance(value, (dict, list))
        if group:
            yield depth, label, '' if value else ('No items' if isinstance(value, list) else 'No fields'), bool(value), ''
            yield from _event_rows(value, depth + 1)
        else:
            yield depth, label, value, False, key


def _timestamp(value):
    if isinstance(value, str) and re.fullmatch(
            r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})', value):
        try:
            return datetime.fromisoformat(value)
        except ValueError:
            pass
    return None


def _format_cell(value, zone, precision):
    stamp = _timestamp(value)
    if stamp is None:
        return _shown(value)
    stamp = stamp.astimezone(timezone.utc) if zone == 'UTC' else stamp.astimezone()
    if precision == 'Short':
        return stamp.strftime('%m-%d %H:%M')
    return stamp.isoformat(sep=' ', timespec='milliseconds') if zone == 'Local' else (
        stamp.replace(tzinfo=None).isoformat(sep=' ', timespec='milliseconds') + ' UTC')


def _sort_value(value):
    if stamp := _timestamp(value):
        return 0, stamp.timestamp()
    if isinstance(value, (int, float)):
        return 1, value
    if isinstance(value, str) and re.fullmatch(r'#\d+|\d+/\d+', value):
        return 1, int(value.lstrip('#').split('/')[0])
    return 2, str(value).casefold()


def _ordered_rows(items, value, descending):
    present = [item for item in items if value(item) not in (None, '')]
    missing = [item for item in items if value(item) in (None, '')]
    return sorted(present, key=lambda item: _sort_value(value(item)), reverse=descending) + missing


def _field_text(key, value, zone, precision):
    return _format_cell(value, zone, precision) if _timestamp(value) else _event_value(key, value)


def _show_guide(view, markdown):
    default = font.nametofont('TkDefaultFont')
    view.tag_configure('heading', font='TkHeadingFont', spacing1=9, spacing3=4)
    view.tag_configure('bold', font=(default.cget('family'), default.cget('size'), 'bold'))
    view.tag_configure('code', font='TkFixedFont')
    view.tag_configure('code-block', font='TkFixedFont', lmargin1=14, lmargin2=14)
    code_block = False
    for line in markdown.splitlines():
        if line.startswith('```'):
            code_block = not code_block
        elif code_block:
            view.insert('end', line + '\n', 'code-block')
        elif line.startswith('#'):
            view.insert('end', line.lstrip('# ') + '\n', 'heading')
        else:
            if line.startswith('- '):
                line = '• ' + line[2:]
            for part in re.split(r'(\*\*[^*]+\*\*|`[^`]+`)', line):
                if part.startswith('**') and part.endswith('**'):
                    view.insert('end', part[2:-2], 'bold')
                elif part.startswith('`') and part.endswith('`'):
                    view.insert('end', part[1:-1], 'code')
                else:
                    view.insert('end', part)
            view.insert('end', '\n')
    view.configure(state='disabled')


class Editor:
    def __init__(self, app, title):
        self.window = tk.Toplevel(app.root)
        self.window.title(title)
        self.window.transient(app.root)
        _size_window(self.window, None, (420, 160))
        self.window.columnconfigure(0, weight=1)
        self.window.rowconfigure(0, weight=1)
        self.body = ttk.Frame(self.window, padding=12)
        self.body.grid(sticky='nsew')
        self.body.columnconfigure(1, weight=1)
        self.buttons = ttk.Frame(self.window, padding=(12, 0, 12, 10))
        self.buttons.grid(sticky='ew')
        self.values = {}
        self.focus = None
        self.error = tk.StringVar()
        ttk.Label(self.window, textvariable=self.error, wraplength=_pixels(self.window, 405)).grid(sticky='ew', padx=12)
        self.window.bind('<Escape>', lambda _event: self.window.destroy())
        self.window.grab_set()

    def field(self, parent, label, name, value=None, *, choices=None, readonly=False):
        row = parent.grid_size()[1]
        ttk.Label(parent, text=label).grid(column=0, row=row, sticky='w', pady=3, padx=(0, 12))
        if isinstance(value, bool):
            var = tk.BooleanVar(self.window, value)
            control = ttk.Checkbutton(parent, variable=var, takefocus=True)
            sticky = 'w'
        else:
            var = tk.StringVar(self.window, '' if value is None else str(value))
            control = (ttk.Combobox(parent, textvariable=var, values=choices, state='readonly') if choices else
                       ttk.Entry(parent, textvariable=var, state='readonly' if readonly else 'normal'))
            sticky = 'ew'
        control.grid(column=1, row=row, sticky=sticky, pady=3)
        self.focus = self.focus or control
        self.values[name] = var
        return control

    def get(self):
        return {key: var.get() for key, var in self.values.items()}

    def finish(self, label, action):
        ttk.Button(self.buttons, text='Cancel', command=self.window.destroy).pack(side='right')
        button = ttk.Button(self.buttons, text=label, command=action)
        button.pack(side='right', padx=6)
        if self.focus:
            self.focus.focus_set()
        return button


class Desktop:
    def __init__(self, root, port, *, managed_start=False):
        self.root, self.port = root, port
        self.local_port, self.tunnel, self.pending_tunnel = port, None, None
        self.token = ''
        self.profile = ''
        self.workspace = None
        self.pending = set()
        self.page = 'Collection settings'
        self.prefs_path = Path(os.getenv('LOCALAPPDATA') or Path.home() / '.config') / 'Sentry' / 'desktop.json'
        try:
            self.prefs = json.loads(self.prefs_path.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            self.prefs = {}
        if not isinstance(self.prefs, dict):
            self.prefs = {}
        self.saved_connection = self.prefs.get('connection') or {}
        if not isinstance(self.saved_connection, dict):
            self.saved_connection = {}
        self.known_hosts = self.prefs_path.with_name('known_hosts')
        self.column_orders = self.prefs.get('column_order', {})
        if not isinstance(self.column_orders, dict):
            self.column_orders = {}
        self.zone = tk.StringVar(value='Local' if self.prefs.get('zone') == 'Local' else 'UTC')
        self.precision = tk.StringVar(value='Short' if self.prefs.get('precision') == 'Short' else 'Full')
        self.time_views = WeakKeyDictionary()
        self.busy = False
        self.completed = queue.Queue()
        self.progress = queue.SimpleQueue()
        self.setup_window = None
        self.setup_view = None
        self.portable_before = None
        self.portable_snapshot = None
        self.portable_selected = None
        _configure_type(root)
        root.title('Sentry Administration')
        _size_window(root, (1060, 660), (620, 420))
        root.columnconfigure(0, weight=1)
        root.rowconfigure(1, weight=1)

        toolbar = ttk.Frame(root, padding=(8, 5))
        toolbar.grid(sticky='ew')
        toolbar.columnconfigure(1, weight=1)
        profile_controls = ttk.Frame(toolbar)
        profile_controls.grid(row=0, column=0, sticky='w')
        toolbar_actions = ttk.Frame(toolbar)
        toolbar_actions.grid(row=0, column=1, sticky='ew')
        ttk.Label(profile_controls, text='Connection profile').pack(side='left', padx=(0, 6))
        self.selector = ttk.Combobox(profile_controls, state='readonly', width=22)
        self.selector.pack(side='left')
        self.selector.bind('<<ComboboxSelected>>', self.change_profile)
        ttk.Button(toolbar_actions, text='Refresh', command=self.refresh).pack(side='left', padx=6)
        ttk.Button(toolbar_actions, text='Connect…', command=self.connect_dialog).pack(side='left', padx=(0, 6))
        self.access = ttk.Button(toolbar_actions, text='Unlock', command=self.unlock)
        self.access.pack(side='left')
        self.apply = ttk.Button(toolbar_actions, text='Restart changed collectors', command=self.restart_changed)
        self.apply.pack(side='left', padx=6)
        self.apply.state(['disabled'])
        ttk.Button(toolbar_actions, text='ⓘ Setup', command=self.show_setup).pack(side='right')

        def fit_toolbar(event):
            needed = profile_controls.winfo_reqwidth() + toolbar_actions.winfo_reqwidth() + 16
            if event.width < needed:
                toolbar_actions.grid_configure(row=1, column=0, columnspan=2, pady=(4, 0))
            else:
                toolbar_actions.grid_configure(row=0, column=1, columnspan=1, pady=0)

        toolbar.bind('<Configure>', fit_toolbar)
        time_controls = ttk.Frame(toolbar)
        time_controls.grid(row=2, column=0, columnspan=2, sticky='w', pady=(4, 0))
        self.time_controls(time_controls)

        divider = ttk.Panedwindow(root, orient='horizontal')
        divider.grid(row=1, sticky='nsew', padx=5)
        navigation = ttk.Frame(divider)
        navigation.columnconfigure(0, weight=1)
        navigation.rowconfigure(0, weight=1)
        self.tree = ttk.Treeview(navigation, show='tree', selectmode='browse')
        nav_scroll = ttk.Scrollbar(navigation, command=self.tree.yview)
        self.tree.configure(yscrollcommand=nav_scroll.set)
        nav_scroll.grid(row=0, column=1, sticky='ns')
        self.tree.grid(row=0, column=0, sticky='nsew')
        metrics = font.nametofont('TkDefaultFont')
        widest_page = max(metrics.measure(page) for pages in PAGES.values() for page in pages)
        self.tree.column('#0', width=widest_page + _pixels(root, 46), minwidth=_pixels(root, 120), stretch=True)
        divider.add(navigation, weight=0)
        pane = ttk.Frame(divider, padding=(9, 2, 4, 2))
        divider.add(pane, weight=1)
        pane.columnconfigure(0, weight=1)
        pane.rowconfigure(2, weight=1)
        self.title = ttk.Label(pane, text=self.page, font='TkHeadingFont')
        self.title.grid(sticky='w', pady=(3, 6))
        self.actions = ttk.Frame(pane)
        self.actions.grid(row=1, sticky='ew')
        self.actions.bind('<Configure>', self.layout_tools)
        self.content = ttk.Frame(pane)
        self.content.grid(row=2, sticky='nsew')
        self.content.columnconfigure(0, weight=1)
        self.content.rowconfigure(0, weight=1)
        for group, children in PAGES.items():
            self.tree.insert('', 'end', group, text=group, open=True)
            for page in children:
                self.tree.insert(group, 'end', page, text=page)
        self.tree.selection_set(self.page)
        self.tree.bind('<<TreeviewSelect>>', self.navigate)

        footer = ttk.Frame(root, padding=(8, 5))
        footer.grid(row=2, sticky='ew')
        self.status = tk.StringVar(value='Connecting to Sentry…')
        self.access_text = tk.StringVar(value=f'127.0.0.1:{port}  |  Read-only')
        ttk.Label(footer, textvariable=self.access_text).pack(side='right')
        ttk.Label(footer, textvariable=self.status).pack(side='left', fill='x', expand=True)
        root.bind('<F5>', lambda _event: self.refresh())
        root.bind('<F1>', lambda _event: self.show_setup())
        root.protocol('WM_DELETE_WINDOW', self.close)
        root.after(40, self.receive)
        root.after(2000, self.poll_portable)
        if managed_start:
            root.after_idle(lambda: self.connect_dialog(auto=bool(self.saved_connection)))
        else:
            root.after_idle(self.refresh)

    def show_setup(self, section=None):
        def focus(view):
            if section and (position := view.search(section, '1.0', exact=True, stopindex='end')):
                view.yview(position)
            view.focus_set()

        if self.setup_window is not None and self.setup_window.winfo_exists():
            self.setup_window.deiconify()
            self.setup_window.lift()
            focus(self.setup_view)
            return
        try:
            guide = SETUP_GUIDE.read_text(encoding='utf-8')
        except (OSError, UnicodeError) as exc:
            messagebox.showerror('Sentry setup', f'Could not open the setup guide.\n\n{exc}', parent=self.root)
            return
        window = self.setup_window = tk.Toplevel(self.root)
        window.title('Sentry Setup')
        window.transient(self.root)
        _size_window(window, (720, 550), (480, 300))
        window.columnconfigure(0, weight=1)
        window.rowconfigure(0, weight=1)

        view = self.setup_view = tk.Text(window, wrap='word', padx=14, pady=10, font='TkDefaultFont', spacing2=3)
        view.grid(sticky='nsew', padx=(8, 0), pady=(8, 0))
        scroll = ttk.Scrollbar(window, command=view.yview)
        scroll.grid(row=0, column=1, sticky='ns', padx=(0, 8), pady=(8, 0))
        view.configure(yscrollcommand=scroll.set)
        _show_guide(view, guide)
        ttk.Button(window, text='Close', command=window.destroy).grid(row=1, columnspan=2, sticky='e', padx=8, pady=8)
        window.bind('<Escape>', lambda _event: window.destroy())
        focus(view)

    def close(self):
        for tunnel in (self.pending_tunnel, self.tunnel):
            if tunnel:
                tunnel.close()
        self.root.destroy()

    def use_transport(self, tunnel=None):
        if self.tunnel and self.tunnel is not tunnel:
            self.tunnel.close()
        self.tunnel = tunnel
        self.port = tunnel.port if tunnel else self.local_port
        self.token, self.profile, self.workspace = '', '', None
        self.portable_before = self.portable_snapshot = None
        self.pending.clear()
        self.refresh()

    def connect_dialog(self, *, auto=False):
        if self.busy:
            return
        editor = Editor(self, 'Connect to Sentry')
        saved = self.saved_connection
        host = editor.field(editor.body, 'Pi address or hostname', 'host', saved.get('host'))
        editor.field(editor.body, 'Pi username', 'user', saved.get('user'))
        results = editor.field(editor.body, 'Discovered devices', 'device', '', choices=('No devices found',))
        results.configure(state='disabled')
        choices = {}
        advanced = ttk.LabelFrame(editor.body, text='Advanced connection settings', padding=6)
        advanced.columnconfigure(1, weight=1)
        editor.field(advanced, 'SSH port', 'ssh_port', saved.get('ssh_port', 22))
        editor.field(advanced, 'Pi management API port', 'api_port', saved.get('api_port', 8766))
        editor.field(advanced, 'SSH key file', 'identity', saved.get('identity'))
        ttk.Button(advanced, text='Browse for key…', command=lambda: browse()).grid(sticky='w')
        editor.field(advanced, 'Desktop IPv4 for discovery', 'source')

        def browse():
            if path := filedialog.askopenfilename(parent=editor.window, title='Select SSH private key'):
                editor.values['identity'].set(path)

        def choose(_event):
            device = choices.get(results.get())
            if device:
                for key, value in (('host', device['address']), ('user', device['user']),
                                   ('ssh_port', device['ssh_port']), ('api_port', device['api_port'])):
                    editor.values[key].set(value)
                host.focus_set()

        results.bind('<<ComboboxSelected>>', choose)

        def search():
            source = editor.values['source'].get().strip()

            def found(result):
                if not editor.window.winfo_exists():
                    return
                choices.clear()
                for item in result['devices']:
                    paths = ', '.join(item['adapters'])
                    choices[f"{item['name']} ({item['address']}:{item['ssh_port']}) via {paths}"] = item
                results.configure(values=tuple(choices), state='readonly' if choices else 'disabled')
                editor.values['device'].set('')
                if len(choices) == 1:
                    results.current(0)
                    choose(None)
                searched = ', '.join(result['searched']) or 'no active IPv4 adapters'
                failed = ', '.join(result['failed'])
                message = f"Searched {searched}."
                if failed:
                    message += f' Could not search {failed}.'
                if not choices:
                    message += ' No Pi replied. Enter its address above.'
                editor.error.set(message)

            self.submit(lambda _client: discover(source), found, editor=editor)

        def connect(trusted=None, password=None, passphrase=None, attempt=0):
            if self.busy or not editor.window.winfo_exists():
                return
            values = editor.get()
            try:
                options = {'host': values['host'].strip(), 'user': values['user'].strip(),
                           'ssh_port': int(values['ssh_port']), 'api_port': int(values['api_port']),
                           'identity': values['identity'].strip()}
                tunnel = Tunnel(options['host'], options['user'], options['ssh_port'],
                                options['api_port'], options['identity'])
            except (ValueError, OSError) as exc:
                editor.error.set(str(exc))
                return
            self.pending_tunnel = tunnel

            def start(_client):
                try:
                    tunnel.wait(self.known_hosts, trusted, password, passphrase)
                except (UnknownHost, SignInRequired) as prompt:
                    return prompt
                except (ValueError, OSError, http.client.HTTPException):
                    tunnel.close()
                    raise

            def ready(prompt):
                self.pending_tunnel = None
                if not editor.window.winfo_exists():
                    tunnel.close()
                    return
                if isinstance(prompt, UnknownHost):
                    tunnel.close()
                    if messagebox.askyesno('Verify Pi identity',
                                           f'{prompt.hostname}\n{prompt.fingerprint}\n\n'
                                           'Compare this fingerprint with a trusted copy. Does it match?',
                                           parent=editor.window, default=messagebox.NO):
                        connect(trusted=prompt)
                    else:
                        editor.error.set('Connection cancelled. The Pi fingerprint was not saved.')
                elif isinstance(prompt, SignInRequired):
                    tunnel.close()
                    if attempt >= 1:
                        editor.error.set(str(prompt) + ' Check the Pi username and selected key, then retry.')
                        return
                    label = 'SSH key passphrase' if prompt.passphrase else 'Pi SSH password'
                    secret = simpledialog.askstring(label, label, show='*', parent=editor.window)
                    if secret:
                        if prompt.passphrase:
                            connect(trusted, passphrase=secret, attempt=attempt + 1)
                        else:
                            connect(trusted, password=secret, attempt=attempt + 1)
                    else:
                        editor.error.set('Sign-in cancelled.')
                else:
                    try:
                        tunnel.save_trust(self.known_hosts)
                    except OSError as error:
                        tunnel.close()
                        editor.error.set(f'Could not save the Pi fingerprint. {error}')
                        return
                    self.saved_connection = options
                    self.save_preferences()
                    editor.window.destroy()
                    self.use_transport(tunnel)

            self.submit(start, ready, editor=editor)
            editor.error.set('Connecting to the Pi…')

        def cancel(_event=None):
            if self.pending_tunnel:
                self.pending_tunnel.close()
                self.pending_tunnel = None
            editor.window.destroy()

        def use_local():
            if not self.busy:
                cancel()
                self.use_transport()

        ttk.Button(editor.body, text='Find my Pi', command=search).grid(sticky='w', pady=5)
        advanced_row = editor.body.grid_size()[1] + 1
        ttk.Button(editor.body, text='Advanced…', command=lambda: advanced.grid(
            row=advanced_row, columnspan=2, sticky='ew', pady=4)).grid(sticky='w')
        ttk.Button(advanced, text='Use local API instead', command=use_local).grid(sticky='w', pady=5)
        ttk.Button(editor.buttons, text='Cancel', command=cancel).pack(side='right')
        ttk.Button(editor.buttons, text='Connect', command=connect).pack(side='right', padx=6)
        editor.window.protocol('WM_DELETE_WINDOW', cancel)
        editor.window.bind('<Escape>', cancel)
        host.focus_set()
        if auto:
            editor.window.after_idle(connect)

    def submit(self, job, then, *, editor=None, token=None, quiet=False):
        if self.busy:
            return
        self.busy = True
        client = Client(self.port, self.token if token is None else token, self.tunnel)
        if not quiet:
            self.status.set('Working…')
        if editor:
            editor.error.set('Working…')

        def worker():
            try:
                data = job(client)
            except (ValueError, OSError, http.client.HTTPException) as exc:
                self.completed.put((then, editor, None, str(exc) or 'Connection to Sentry failed', quiet))
            else:
                self.completed.put((then, editor, data, None, quiet))

        threading.Thread(target=worker, daemon=True).start()

    def receive(self):
        while not self.progress.empty():
            editor, message = self.progress.get_nowait()
            self.status.set(message)
            if editor.window.winfo_exists():
                editor.error.set(message)
        try:
            then, editor, data, error, quiet = self.completed.get_nowait()
        except queue.Empty:
            pass
        else:
            try:
                self.busy = False
                if error:
                    self.status.set(error)
                    if editor and editor.window.winfo_exists():
                        editor.error.set(error)
                else:
                    if not quiet:
                        self.status.set('Ready')
                    then(data)
            finally:
                self.root.after(50, self.receive)
            return
        self.root.after(50, self.receive)

    def navigate(self, _event):
        items = self.tree.selection()
        if not items or items[0] in PAGES or items[0] == self.page:
            return
        self.page = items[0]
        self.refresh()

    def change_profile(self, _event):
        self.profile = self.profile_ids[self.selector.current()]
        self.refresh()

    def unlock(self):
        if self.busy:
            return
        if self.token:
            self.token = ''
            self.workspace = None
            self.refresh()
            return
        token = simpledialog.askstring('Unlock administration', 'Admin token', show='*', parent=self.root)
        if token:
            def accept(_data):
                self.token = token.strip()
                self.refresh()

            self.submit(lambda client: client.admin('workspace'), accept, token=token.strip())

    def refresh(self, message=None):
        if self.busy:
            return
        page, selected = self.page, self.profile
        if page == 'Portable sessions':
            self.portable_snapshot = None
        self.title.configure(text=page)
        for item in (*self.content.winfo_children(), *self.actions.winfo_children()):
            item.destroy()
        self.layout_tools()
        self.access.configure(text='Lock' if self.token else 'Unlock')
        connection = self.tunnel.host if self.tunnel else f'127.0.0.1:{self.port}'
        self.access_text.set(connection + '  |  ' + ('Unlocked' if self.token else 'Read-only'))
        self.apply.state(['disabled'])
        before = self.portable_before
        self.submit(lambda client: self.fetch(client, page, selected, before),
                    lambda result: self.display(page, selected, result, message))

    @staticmethod
    def fetch(client, page, profile, portable_before=None):
        connections = client.request('/v1/connections')['profiles']
        workspace = client.admin('workspace') if client.token else None
        key = profile if profile in connections else next(iter(connections), '')
        paths = {'Logs': ('paths', 'samples', 'diagnostics', 'baseline-status', 'speed'),
                 'Incidents': ('incidents',), 'Collection gaps': ('gaps',)}
        data = {name: client.request(f'/v1/{name}?' + urlencode({'profile': key}))
                for name in paths.get(page, ())}
        if client.token and page == 'Dashboard data':
            data['dashboard'] = client.admin('dashboard')
        if page == 'Portable sessions' and (workspace or {}).get('operating'):
            data['portable'] = client.admin(_portable_page(portable_before))
        return connections, workspace, key, data

    def display(self, page, selected, result, message):
        if self.page != page or self.profile != selected:
            self.refresh()
            return
        connections, self.workspace, self.profile, data = result
        self.apply.state(['!disabled' if self.restartable_changes() else 'disabled'])
        self.profile_ids = list(connections)
        self.selector.configure(values=[f"{item['connection']['name']} ({key})" for key, item in connections.items()])
        if self.profile in connections:
            self.selector.current(self.profile_ids.index(self.profile))
        profile = next((item for item in (self.workspace or {}).get('profiles', []) if item['id'] == self.profile), None)
        views = {'Collection settings': self.settings, 'Administration': self.administration,
                 'Monitored targets': self.targets, 'Logs': self.diagnostics,
                 'Incidents': self.incidents, 'Collection gaps': self.gaps,
                 'Configuration files': self.files, 'Dashboard data': self.dashboard, 'Portable sessions': self.portable_view}
        if page in ('Monitored targets', 'Administration', 'Configuration files',
                    'Dashboard data', 'Portable sessions') and not self.workspace:
            ttk.Label(self.content, text='Unlock administration to open these settings.').grid(sticky='nw')
        else:
            views[page](connections, profile, data)
        if message:
            self.status.set(message)

    def tool(self, text, command, enabled=True):
        button = ttk.Button(self.actions, text=text, command=command)
        self.actions.after_idle(self.layout_tools)
        if not enabled:
            button.state(['disabled'])

    def layout_tools(self, _event=None):
        buttons = self.actions.winfo_children()
        available = self.actions.winfo_width()
        gap = _pixels(self.root, 5)
        height = max((button.winfo_reqheight() for button in buttons), default=0) + gap
        x = y = 0
        for button in buttons:
            needed = button.winfo_reqwidth() + gap
            if x and x + needed > available:
                x, y = 0, y + height
            button.place(x=x, y=y)
            x += needed
        self.actions.configure(height=y + height if buttons else 0)

    def save_preferences(self):
        preferences = {'zone': self.zone.get(), 'precision': self.precision.get(), 'column_order': self.column_orders,
                       'connection': self.saved_connection}
        try:
            self.prefs_path.parent.mkdir(parents=True, exist_ok=True)
            scratch = self.prefs_path.with_suffix('.tmp')
            scratch.write_text(json.dumps(preferences), encoding='utf-8')
            scratch.replace(self.prefs_path)
        except OSError as error:
            self.status.set(f'Could not save display preferences. {error}')

    def time_controls(self, parent):
        def changed(_event):
            self.save_preferences()
            for refresh in list(self.time_views.values()):
                refresh()

        for label, variable, choices in (('Timezone', self.zone, ('UTC', 'Local')),
                                          ('Timestamps', self.precision, ('Full', 'Short'))):
            ttk.Label(parent, text=label).pack(side='left', padx=(0, 4))
            menu = ttk.Combobox(parent, textvariable=variable, values=choices, state='readonly', width=6)
            menu.pack(side='left', padx=(0, 10))
            menu.bind('<<ComboboxSelected>>', changed)

    def track_time_display(self, widget, refresh):
        self.time_views[widget] = refresh

        def remove(event):
            if event.widget is widget:
                self.time_views.pop(widget, None)

        widget.bind('<Destroy>', remove, add=True)
        refresh()

    def display_cell(self, value):
        return _format_cell(value, self.zone.get(), self.precision.get())

    def timestamp_label(self, parent, render):
        label = ttk.Label(parent)
        self.track_time_display(label, lambda: label.configure(text=render()))
        label.pack(anchor='w', padx=4)

    def table_controls(self, grid, table_id, headers, values, *, hierarchical=False):
        keys = list(headers)
        saved = self.column_orders.get(table_id)
        order = saved if isinstance(saved, list) and all(isinstance(key, str) for key in saved) and (
            len(saved) == len(keys) and set(saved) == set(keys)) else keys
        grid.configure(displaycolumns=order)
        sorting = None

        def sort(key):
            nonlocal sorting
            descending = sorting == (key, False)
            sorting = key, descending
            for column, title in headers.items():
                arrow = (' ▼' if descending else ' ▲') if column == key else ''
                grid.heading(column, text=title + arrow)
            parents = ['', *values] if hierarchical else ['']
            index = keys.index(key)
            for parent in parents:
                children = _ordered_rows(grid.get_children(parent), lambda item: values[item][index], descending)
                for position, item in enumerate(children):
                    grid.move(item, parent, position)

        def press(event):
            if grid.identify_region(event.x, event.y) == 'heading':
                column = grid.identify_column(event.x)
                return column if column and column != '#0' else None
            return None

        dragged = None

        def down(event):
            nonlocal dragged
            dragged = press(event)

        def up(event):
            nonlocal dragged
            source, dragged = dragged, None
            target = press(event)
            if source is None or target is None:
                return
            shown = list(grid.cget('displaycolumns'))
            old, new = int(source[1:]) - 1, int(target[1:]) - 1
            if old == new:
                sort(shown[old])
            else:
                shown.insert(new, shown.pop(old))
                grid.configure(displaycolumns=shown)
                self.column_orders[table_id] = shown
                self.save_preferences()

        grid.bind('<ButtonPress-1>', down, add=True)
        grid.bind('<Double-ButtonPress-1>', down, add=True)
        grid.bind('<ButtonRelease-1>', up, add=True)

    def table(self, columns, rows, *, parent=None, open_row=None, initial=0):
        parent = parent if parent is not None else self.content
        frame = ttk.Frame(parent)
        frame.pack(fill='both', expand=True) if parent is not self.content else frame.grid(sticky='nsew')
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)
        keys = tuple(str(index) for index in range(len(columns)))
        grid = ttk.Treeview(frame, columns=keys, show='headings', selectmode='browse')
        vertical = ttk.Scrollbar(frame, command=grid.yview)
        horizontal = ttk.Scrollbar(frame, orient='horizontal', command=grid.xview)
        grid.configure(yscrollcommand=vertical.set, xscrollcommand=horizontal.set)
        grid.grid(sticky='nsew')
        vertical.grid(column=1, row=0, sticky='ns')
        horizontal.grid(column=0, row=1, sticky='ew')
        metrics = font.nametofont('TkDefaultFont')
        for index, (key, header) in enumerate(zip(keys, columns)):
            grid.heading(key, text=header, anchor='w')
            longest = max((metrics.measure(self.display_cell(line[index])) for line in rows), default=0)
            heading = font.nametofont('TkHeadingFont').measure(header) + _pixels(grid, 24)
            width = max(heading, min(_pixels(grid, 420), longest + _pixels(grid, 20)))
            grid.column(key, width=width, minwidth=heading, stretch=False)
        values = {str(index): line for index, line in enumerate(rows)}
        for item in values:
            grid.insert('', 'end', item)

        def refresh_times():
            required = {}
            for item, line in values.items():
                cells = tuple(self.display_cell(value) for value in line)
                grid.item(item, values=cells)
                for key, raw, text in zip(keys, line, cells):
                    if _timestamp(raw):
                        required[key] = max(required.get(key, 0), metrics.measure(text) + _pixels(grid, 20))
            for key, width in required.items():
                if width > grid.column(key, 'width'):
                    grid.column(key, width=width)

        self.track_time_display(grid, refresh_times)
        self.table_controls(grid, self.page + '/' + '/'.join(columns), dict(zip(keys, columns)), values)
        if rows:
            grid.selection_set(str(initial))
            grid.focus(str(initial))
            grid.see(str(initial))

        def selected():
            items = grid.selection()
            return int(items[0]) if items else None

        if open_row:
            def activate(event):
                row = grid.identify_row(event.y) if event.type == tk.EventType.ButtonPress else grid.focus()
                if row and (event.type != tk.EventType.ButtonPress or grid.identify_region(event.x, event.y) in ('cell', 'tree')):
                    open_row(int(row))

            grid.bind('<Double-1>', activate, add=True)
            grid.bind('<Return>', activate)
        return selected

    def event_table(self, columns, records, cells, *, title, parent=None, payload=None):
        profile = self.profile
        detail = payload or (lambda record: record)
        return self.table(columns, [cells(record) for record in records], parent=parent,
                          open_row=lambda index: self.show_event(title, detail(records[index]), profile))

    def show_event(self, title, record, profile=None, *, export_name=None):
        payload = {'profile': profile, 'data': record} if profile else record
        encoded = json.dumps(payload, indent=2, ensure_ascii=False)
        script_output = (record.get('script') or {}).get('output') if export_name else None
        if script_output is not None:
            payload = {**record, 'script': {**record['script'], 'output': 'See Bash output'}}
        rows = list(_event_rows(payload))
        window = tk.Toplevel(self.root)
        window.title(title)
        window.transient(self.root)
        _size_window(window, (760, 510), (560, 250))
        window.columnconfigure(0, weight=1)
        window.rowconfigure(0, weight=1)
        book = ttk.Notebook(window)
        book.grid(sticky='nsew', padx=8, pady=(8, 0))

        def tab(name):
            frame = ttk.Frame(book)
            frame.columnconfigure(0, weight=1)
            frame.rowconfigure(0, weight=1)
            book.add(frame, text=name)
            return frame

        def scroll(frame, widget):
            vertical = ttk.Scrollbar(frame, command=widget.yview)
            horizontal = ttk.Scrollbar(frame, orient='horizontal', command=widget.xview)
            widget.configure(xscrollcommand=horizontal.set, yscrollcommand=vertical.set)
            widget.grid(sticky='nsew')
            vertical.grid(row=0, column=1, sticky='ns')
            horizontal.grid(row=1, column=0, sticky='ew')

        readable = tab('Readable')
        tree = ttk.Treeview(readable, columns=('field', 'value'), show=('tree', 'headings'), selectmode='browse')
        tree.column('#0', width=_pixels(tree, 72), minwidth=_pixels(tree, 24), stretch=False)
        headings = {'field': 'Field', 'value': 'Value'}
        for key, text in headings.items():
            tree.heading(key, text=text, anchor='w')
            tree.column(key, width=_pixels(tree, 215 if key == 'field' else 410), stretch=False)
        parents = ['']
        values, field_keys = {}, {}
        for depth, label, value, group, key in rows:
            item = tree.insert(parents[depth], 'end', open=group and depth < 2)
            values[item] = label, value
            field_keys[item] = key
            if group:
                parents[depth + 1:] = [item]

        def refresh_times():
            for item, (label, value) in values.items():
                text = _field_text(field_keys[item], value, self.zone.get(), self.precision.get())
                tree.item(item, values=(label, text))

        self.track_time_display(tree, refresh_times)
        self.table_controls(tree, 'Readable record details', headings, values, hierarchical=True)
        scroll(readable, tree)

        raw = tab('JSON')
        view = tk.Text(raw, wrap='none', font='TkFixedFont', padx=8, pady=6)
        view.insert('1.0', encoded)
        view.configure(state='disabled')
        scroll(raw, view)
        if script_output is not None:
            output_tab = tab('Bash output')
            output = tk.Text(output_tab, wrap='none', font='TkFixedFont', padx=8, pady=6)
            output.insert('1.0', script_output)
            output.configure(state='disabled')
            scroll(output_tab, output)
        buttons = ttk.Frame(window, padding=8)
        buttons.grid(row=1, sticky='ew')
        time_controls = ttk.Frame(window, padding=(8, 4))
        time_controls.grid(row=2, sticky='w')
        self.time_controls(time_controls)
        ttk.Button(buttons, text='Close', command=window.destroy).pack(side='right')
        ttk.Button(buttons, text='Copy JSON', command=lambda: self.copy(encoded, 'Event JSON copied')).pack(side='right', padx=6)

        def readable_text():
            lines = []
            for depth, label, value, _group, key in rows:
                text = _field_text(key, value, self.zone.get(), self.precision.get()) if value != '' else ''
                lines.append(f"{'  ' * depth}{label}" + (f' — {text}' if text else ''))
            if script_output is not None:
                lines.extend(('', 'Bash output', script_output))
            return '\n'.join(lines)

        ttk.Button(buttons, text='Copy readable text',
                   command=lambda: self.copy(readable_text(), 'Readable event data copied')).pack(side='right')
        if export_name:
            def save(extension, content):
                path = filedialog.asksaveasfilename(parent=window, defaultextension=extension,
                                                    initialfile=export_name + extension)
                if path:
                    try:
                        Path(path).write_text(content, encoding='utf-8')
                    except OSError as exc:
                        messagebox.showerror('Could not save assessment', str(exc), parent=window)

            ttk.Button(buttons, text='Save JSON…', command=lambda: save('.json', encoded)).pack(side='left')
            ttk.Button(buttons, text='Save text…', command=lambda: save('.txt', readable_text())).pack(side='left', padx=6)
        window.bind('<Escape>', lambda _event: window.destroy())
        tree.focus_set()

    def administration(self, connections, _profile, _data):
        operating = (self.workspace or {}).get('operating')
        if not operating:
            ttk.Label(self.content, text='Mode and interface roles require the supervised Pi.').grid(sticky='nw')
            return
        roles = operating['roles']
        saved = operating.get('saved_roles', roles)
        setup = operating.get('setup') or {}
        active = setup.get('active', False)
        mode = 'Portable' if 'portable' in roles.values() else 'Sentry'
        if active:
            mode = 'Setup Mode active' if setup.get('hotspot_active') else 'Setup Mode requested · Wi-Fi unavailable'
        pane = ttk.Frame(self.content)
        pane.grid(sticky='nsew')
        ttk.Label(pane, text=f'Current mode · {mode}', font='TkHeadingFont').pack(anchor='w', pady=(0, 6))
        if active:
            ssid = setup.get('ssid') or HOTSPOT
            ttk.Label(pane, text=f'Join {ssid} for Admin access. Saved roles apply when you exit.',
                      wraplength=_pixels(pane, 440)).pack(anchor='w', pady=(0, 6))
            self.table(('Interface', 'Current role', 'Role after Setup Mode'),
                       [(key, role.title(), saved[key].title()) for key, role in roles.items()], parent=pane)
            self.tool('Edit roles for after Setup Mode…', lambda: self.edit_roles(saved))
            self.tool('Exit Setup Mode…', lambda: self.confirm_setup_exit(saved))
        else:
            self.table(('Interface', 'Role'), [(key, role.title()) for key, role in roles.items()], parent=pane)
            self.tool('Change mode or interface roles…', lambda: self.edit_roles(roles))
            if setup.get('available'):
                if setup.get('armed'):
                    ssid = setup.get('ssid')
                    message = 'Setup Mode is scheduled for the next Pi boot.'
                    if ssid:
                        message += f' Wi-Fi network · {ssid}'
                    ttk.Label(pane, text=message).pack(anchor='w')
                    self.tool('Cancel scheduled Setup Mode', lambda: self.action('', 'setup-cancel'))
                else:
                    self.tool('Start next boot in Setup Mode', lambda: self.action('', 'setup-arm'))
        if setup.get('available'):
            self.tool('Prepare Setup Mode USB…', lambda: self.prepare_setup_usb(setup.get('usb_enabled')))
        if operating['error']:
            self.status.set(operating['error'])

    def confirm_setup_exit(self, roles):
        message = ('Remove the Setup Mode USB stick if one is plugged into the Pi. '
                   f"Ethernet will switch to {roles['eth0'].title()} and Wi-Fi to {roles['wlan0'].title()}.")
        if roles['wlan0'] != 'admin':
            message += f' The {HOTSPOT} hotspot will close and this connection may drop.'
        if messagebox.askyesno('Exit Setup Mode?', message, parent=self.root, default=messagebox.NO):
            self.action('', 'setup-exit')

    def prepare_setup_usb(self, usb_enabled):
        message = (f'Use a FAT32 USB stick labelled {USB_LABEL}. Choose the top level of that drive to save '
                   f'{USB_MARKER}. Insert the stick into the powered-off Pi before starting it.')
        if not usb_enabled:
            message += ' The Pi boot helper must be installed before it can recognize the stick.'
        if not messagebox.askokcancel('Prepare Setup Mode USB', message, parent=self.root):
            return
        if not (directory := filedialog.askdirectory(title='Select the root of the Setup Mode USB drive', parent=self.root)):
            return
        drive = Path(directory)
        if os.name == 'nt':
            label = ctypes.create_unicode_buffer(261)
            filesystem = ctypes.create_unicode_buffer(32)
            if (drive != Path(drive.anchor) or
                    not ctypes.windll.kernel32.GetVolumeInformationW(
                        drive.anchor, label, len(label), None, None, None, filesystem, len(filesystem))
                    or label.value.upper() != USB_LABEL or filesystem.value not in ('FAT', 'FAT32')):
                messagebox.showerror('Choose the Setup Mode USB', f'Select the root of the FAT32 drive labelled {USB_LABEL}.',
                                     parent=self.root)
                return
        try:
            with (drive / USB_MARKER).open('x', encoding='ascii') as file:
                file.write('SENTRY SETUP MODE\n')
        except FileExistsError:
            if not (drive / USB_MARKER).is_file():
                self.status.set(f'{USB_MARKER} is already in use. Choose a different USB drive.')
                return
        except OSError as error:
            self.status.set(f'Could not prepare the Setup Mode USB. {error}')
            return
        self.status.set('Setup Mode USB is ready. Eject it before removing it from this PC.')

    def edit_roles(self, roles):
        editor = Editor(self, 'Interface roles')
        choices = tuple(role.title() for role in ROLES)
        selectors = []
        for key, label in (('eth0', 'Ethernet'), ('wlan0', 'Wi-Fi')):
            selectors.append(editor.field(editor.body, label, key, roles[key].title(), choices=choices))
        ttk.Label(editor.body, text='Use Ethernet when changing the Wi-Fi role. The Wi-Fi connection may drop.',
                  wraplength=_pixels(editor.window, 400)).grid(column=0, columnspan=2, sticky='w', pady=4)

        def check_roles(_event=None):
            values = {key: value.lower() for key, value in editor.get().items()}
            try:
                validate_roles(values)
            except ValueError as exc:
                editor.error.set(str(exc))
                apply.state(['disabled'])
                return None
            editor.error.set('')
            apply.state(['!disabled'])
            return values

        def save():
            if values := check_roles():
                self.action('', 'roles', editor=editor, roles=values)

        apply = editor.finish('Apply roles', save)
        for selector in selectors:
            selector.bind('<<ComboboxSelected>>', check_roles)
        check_roles()

    def paths(self, data, parent):
        records = [{key: value for key, value in item.items() if key != 'state'} |
                   {'paths': {self.profile: item['paths'][self.profile]}}
                   for item in data['paths'].get('targets', ()) if self.profile in item['paths']]

        def cells(item):
            path = item['paths'][self.profile]
            return (item['label'], destination_text({'destination': item.get('destination'), **path}),
                    _event_label(path['result']), path.get('observed_at'), route_text(path.get('route')))

        self.event_table(('Target', 'Destination', 'Result', 'Last observation', 'Route'), records, cells,
                         title='Target path data', parent=parent)

    def save(self, document, change, editor):
        def saved(result):
            self.pending.update(result['affected_profiles'])
            if editor.window.winfo_exists():
                editor.window.destroy()
            self.refresh('Configuration saved. See Collection settings for restart status.')

        self.submit(lambda client: client.admin('save', {'document': document['id'], 'revision': document['revision'],
                                                          **change}), saved, editor=editor)

    def targets(self, _connections, profile, _data):
        records = profile['targets']
        names = {doc['id']: doc['name'] for doc in self.workspace['documents']}
        edit = lambda index: self.load_target(profile, records[index])
        selected = self.table(('Name', 'Address or URL', 'Hourly HTTP', 'Role', 'Seconds', 'On failure', 'Source'),
                              [(item.get('label', item['name']), display_destination(item.get('ping') or item['url']),
                                display_destination(item['hourly_url']) if 'hourly_url' in item else None,
                                item['role'], item['interval_s'],
                                'Incident' if item.get('incident_on_failure', True) else 'Status only',
                                names.get(item['document'])) for item in records], open_row=edit)
        self.tool('Add device…', lambda: self.submit(lambda client: client.document(profile['id']), self.device_editor),
                  profile['id'] != 'system')
        self.tool('Add advanced target…', lambda: self.load_target(profile, None))
        self.tool('Properties…', lambda: edit(selected()) if selected() is not None else None, bool(records))

    def device_editor(self, document):
        editor = Editor(self, 'Add monitored device')
        editor.field(editor.body, 'Target ID', 'name')
        editor.field(editor.body, 'IPv4 address', 'address')
        editor.field(editor.body, 'Hourly HTTP(S) URL (optional)', 'url')
        editor.field(editor.body, 'Expected HTTP status (default 200)', 'status')

        def save():
            values = {key: value.strip() for key, value in editor.get().items()}
            try:
                address = str(ipaddress.IPv4Address(values['address']))
            except ValueError:
                editor.error.set('Enter a device IPv4 address.')
                return
            target = {'name': values['name'], 'role': 'host', 'ping': address}
            if values['url']:
                target['hourly_url'] = values['url']
            if values['status']:
                if not values['url']:
                    editor.error.set('Enter an HTTP(S) URL to set its expected status.')
                    return
                try:
                    target['hourly_expected_status'] = int(values['status'])
                except ValueError:
                    editor.error.set('Enter a whole-number HTTP status.')
                    return
            self.save(document, {'operation': 'target', 'target': target}, editor)

        editor.finish('Save', save)

    def load_target(self, profile, target):
        sources = {f"{doc['name']} ({doc['id']})": doc['id'] for doc in self.workspace['documents']
                   if profile['id'] in doc['profiles']}
        key = target['document'] if target else profile['id']
        self.submit(lambda client: client.document(key), lambda doc: self.target_editor(doc, target, sources))

    def target_editor(self, doc, target, sources):
        editor = Editor(self, 'Target properties' if target else 'Add monitored target')
        raw = next((item for item in doc['values'].get('endpoints', []) if target and item['name'] == target['name']), {})
        display = next(key for key, value in sources.items() if value == doc['id'])
        source = editor.field(editor.body, 'Configuration file', 'document', display, choices=list(sources))
        if target:
            source.configure(state='disabled')
        editor.field(editor.body, 'Target ID', 'name', raw.get('name'), readonly=bool(target))
        editor.field(editor.body, 'Display label', 'label', raw.get('label'))
        editor.field(editor.body, 'Role', 'role', raw.get('role', 'host'), choices=('host', 'service', 'gateway', 'uplink'))
        editor.field(editor.body, 'Check type', 'kind', 'url' if 'url' in raw else 'ping', choices=('ping', 'url'))
        editor.field(editor.body, 'IP address, name, or URL', 'address', raw.get('ping', raw.get('url')))
        for name, label in (('interval_s', 'Interval (s, blank for profile default)'), ('expected_status', 'Expected HTTP status'),
                            ('expected_body', 'Expected body'), ('hourly_url', 'Hourly application URL'),
                            ('hourly_expected_status', 'Expected hourly HTTP status'), ('hourly_expected_body', 'Expected hourly body')):
            editor.field(editor.body, label, name, raw.get(name))
        editor.field(editor.body, 'Open incident on failure', 'incident_on_failure', raw.get('incident_on_failure', True))

        def save_target():
            values = editor.get()
            new = {'name': values['name'].strip(), 'role': values['role'], values['kind']: values['address'].strip(),
                   'incident_on_failure': values['incident_on_failure']}
            keys = ['label', 'interval_s', 'hourly_url', 'hourly_expected_status', 'hourly_expected_body']
            if values['kind'] == 'url':
                keys.extend(('expected_status', 'expected_body'))
            try:
                for key in keys:
                    if values[key]:
                        new[key] = int(values[key]) if key.endswith(('status', '_s')) else values[key]
            except ValueError:
                editor.error.set('Intervals and HTTP statuses must be whole numbers.')
                return
            change = {'operation': 'target', 'original_name': raw.get('name'), 'target': new}
            owner = sources[values['document']]
            if owner == doc['id']:
                self.save(doc, change, editor)
            else:
                self.submit(lambda client: client.document(owner), lambda other: self.save(other, change, editor), editor=editor)

        if target:
            def remove():
                if messagebox.askyesno('Remove target', f"Remove {raw['name']} from {display}?", parent=editor.window):
                    self.save(doc, {'operation': 'remove-target', 'original_name': raw['name']}, editor)

            ttk.Button(editor.buttons, text='Remove', command=remove).pack(side='left')
        editor.finish('Save', save_target)

    def settings(self, connections, profile, _data):
        connection = connections.get(self.profile)
        if connection is None:
            ttk.Label(self.content, text='No collection interface is available.').grid(sticky='nw')
            return
        identity = connection['connection']
        profile = profile or {}
        service = profile.get('service', {})
        labels = ('Profile', 'Interface', 'Role', 'Link', 'Collector', 'Last reading', 'IPv4', 'Speed provider',
                  'Changes')
        address = profile.get('addresses', identity.get('ipv4') or [])
        link = {'pass': 'Up', 'fail': 'Down'}.get(profile.get('link', {}).get('result'), 'Unknown')
        pending = self.pending_apply_state(profile) if profile else None
        change = {'sentry_mode': 'Applies in Sentry mode', 'external': 'Restart externally',
                  'restart': 'Restart needed', 'start': 'Applies when started'}.get(pending)
        provider = profile.get('speed_provider') or ('Configured' if profile.get('speed_configured') else 'Off')
        values = (identity['name'], self.profile, (profile.get('role') or '').title(), link,
                  _collector_state(connection, profile or None), connection.get('last_sample_at'), ', '.join(address),
                  provider.title() if profile else None, change)
        self.table(labels, [values], open_row=lambda _index: self.show_event(
            'Connection data', {**connection, 'profile': profile}, self.profile))
        if profile:
            self.tool('Properties…', lambda: self.load_settings(profile))
            self.tool('Select tests by target…', lambda: self.select_targets(profile))
            for action in ('Start', 'Stop', 'Restart'):
                self.tool(action, lambda name=action.lower(): self.collector_action(profile, name), service['available'])

    def collector_action(self, profile, action):
        if action != 'stop' or messagebox.askyesno(
                'Stop collector', f"Stop collection for {profile['name']}?", parent=self.root):
            self.action(profile['id'], action)

    def select_targets(self, profile):
        self.submit(lambda client: client.document(profile['id']), lambda doc: self.edit_target_selection(doc, profile))

    def edit_target_selection(self, doc, profile):
        editor = Editor(self, 'Select tests by target')
        excluded = set(doc['values'].get('excluded_targets', ()))
        variables = {}
        frame = ttk.Frame(editor.body)
        frame.grid(columnspan=2, sticky='nsew')
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)
        canvas = tk.Canvas(frame, highlightthickness=0, height=_pixels(frame, 240))
        canvas.grid(row=0, column=0, sticky='nsew')
        bar = ttk.Scrollbar(frame, command=canvas.yview)
        bar.grid(row=0, column=1, sticky='ns')
        canvas.configure(yscrollcommand=bar.set)
        entries = ttk.Frame(canvas)
        canvas.create_window(0, 0, window=entries, anchor='nw')
        entries.bind('<Configure>', lambda _event: canvas.configure(scrollregion=canvas.bbox('all')))
        for item in profile['targets']:
            name = item['name']
            choice = variables[name] = tk.BooleanVar(value=name not in excluded)
            ttk.Checkbutton(entries, text=item.get('label', name), variable=choice).pack(anchor='w')
        if not variables:
            ttk.Label(entries, text='This profile has no targets.').pack(anchor='w')
        editor.finish('Save', lambda: self.save(doc, {'operation': 'settings', 'values': {
            'excluded_targets': [name for name, choice in variables.items() if not choice.get()]}}, editor))

    def load_settings(self, profile):
        self.submit(lambda client: client.document(profile['id']), lambda doc: self.edit_settings(doc, profile))

    def edit_settings(self, doc, profile):
        raw = doc['values']
        speed = raw.get('speed', {})
        editor = Editor(self, 'Collection settings')
        book = ttk.Notebook(editor.body)
        book.grid(columnspan=2, sticky='nsew')

        def tab(title):
            area = ttk.Frame(book, padding=8)
            area.columnconfigure(1, weight=1)
            book.add(area, text=title)
            return area

        general, collection, checks, peer = tab('Connection'), tab('Sampling'), tab('Scheduled checks'), tab('Speed tests')
        editor.field(general, 'Display name', 'connection_name', raw.get('connection_name', profile['name']))
        editor.field(general, 'DNS server (IPv4)', 'dns_server', raw.get('dns_server'))
        editor.field(general, 'Record Wi-Fi network name', 'record_ssid', raw.get('record_ssid', False))
        for label, key, default in COLLECTION:
            editor.field(collection, label, key, raw.get(key, default))
        for label, key in zip(('Regular probes', 'Hourly service checks', 'Daily baseline capture'), CHECK_SWITCHES):
            editor.field(checks, label, key, raw.get(key, True))
        provider_choices = ('Cloudflare', 'Custom') if profile['id'] != 'system' else ('Custom',)
        provider = speed.get('provider', 'custom' if 'url' in speed else provider_choices[0].lower())
        enabled_control = editor.field(peer, 'Enable speed tests', 'speed_enabled', 'speed' in raw)
        editor.field(peer, 'Provider', 'provider', provider.title(), choices=provider_choices)
        download_url = editor.field(peer, 'Download peer URL', 'url', speed.get('url'))
        upload_url = editor.field(peer, 'Upload peer URL (optional)', 'upload_url', speed.get('upload_url'))
        editor.field(peer, 'Upload bytes', 'upload_bytes', speed.get('upload_bytes', 1024**2))
        legacy_custom = 'url' in speed and 'provider' not in speed
        for label, key, default in SPEED:
            value = speed.get(key, 12 if legacy_custom and key == 'max_tests_per_day' else default)
            editor.field(peer, label, 'speed_' + key, value)
        editor.field(peer, 'Run automatically on high latency', 'automatic', speed.get('automatic', legacy_custom))
        editor.field(peer, 'Include in hourly diagnostics', 'hourly_speed', raw.get('hourly_speed', False))
        editor.field(peer, 'Include in daily baseline', 'baseline_speed', raw.get('baseline_speed', False))

        def select_provider(_event=None):
            values = editor.get()
            for field in peer.grid_slaves(column=1):
                if field is enabled_control:
                    continue
                custom = field in (download_url, upload_url)
                active = values['speed_enabled'] and (not custom or values['provider'] == 'Custom')
                field.state(['!disabled' if active else 'disabled'])

        enabled_control.configure(command=select_provider)
        for menu in peer.grid_slaves(column=1):
            if isinstance(menu, ttk.Combobox):
                menu.bind('<<ComboboxSelected>>', select_provider)
        select_provider()

        def save_settings():
            values = editor.get()
            patch = {key: values[key] for key in ('connection_name', 'dns_server', 'record_ssid', 'hourly_speed',
                                                 'baseline_speed', *CHECK_SWITCHES)}
            patch['dns_server'] = patch['dns_server'].strip() or None
            try:
                patch.update({key: type(default)(values[key]) for _label, key, default in COLLECTION})
                choice = values['provider'].lower()
                if not values['speed_enabled']:
                    patch.update(speed=None, hourly_speed=False, baseline_speed=False)
                else:
                    patch['speed'] = {'provider': choice, 'automatic': values['automatic'],
                                      **{key: type(default)(values['speed_' + key]) for _label, key, default in SPEED}}
                    if choice == 'cloudflare':
                        patch['speed']['upload_bytes'] = int(values['upload_bytes'])
                    else:
                        if not values['url'].strip():
                            editor.error.set('Enter the Custom download URL.')
                            return
                        patch['speed']['url'] = values['url'].strip()
                        if values['upload_url'].strip():
                            patch['speed'].update(upload_url=values['upload_url'].strip(),
                                                  upload_bytes=int(values['upload_bytes']))
            except ValueError:
                editor.error.set('Enter numeric values in the sampling and speed fields.')
                return
            self.save(doc, {'operation': 'settings', 'values': patch}, editor)

        editor.finish('Save', save_settings)

    def diagnostics(self, _connections, profile, data):
        book = ttk.Notebook(self.content)
        book.grid(sticky='nsew')
        samples = data['samples']['samples']
        regular = [(sample, name, reading) for sample in samples for name, reading in sample['checks'].items()]
        periodic, baseline, speed = data['diagnostics'], data['baseline-status'], data['speed']

        def tab_for(name):
            tab = ttk.Frame(book)
            book.add(tab, text=name)
            return tab

        def check_cells(record):
            sample, name, reading = record
            return (sample['observed_at'], reading.get('label') or name, destination_text(reading),
                    reading['result'], reading.get('latency_ms'),
                    reading.get('http_status'), (reading.get('reason') or '').replace('_', ' '))

        self.paths(data, tab_for('Target paths'))
        checks_tab = tab_for('Regular checks')
        self.event_table(('Observed', 'Check', 'Destination', 'Result', 'Latency (ms)', 'HTTP status', 'Reason'),
                         regular, check_cells,
                         title='Regular check data', parent=checks_tab,
                         payload=lambda item: {'check': item[1], 'reading': item[2], 'round': item[0]})
        summary = f'{len(samples)} recent collection rounds' if samples else 'No regular rounds recorded for this profile yet.'
        ttk.Label(checks_tab, text=summary).pack(anchor='w', padx=4, pady=4)

        def diagnostic_cells(entry):
            checks = (entry.get('measurements') or {}).get('program_checks', {})
            details = []
            for key, item in checks.items():
                destination = destination_text(item)
                name = item.get('label') or key
                label = f'{name} · {destination}' if destination else name
                details.append(f"{label} · {item['result']}")
            return entry['started_at'], _diagnostic_kind(entry), entry['completed_at'], ' | '.join(details)

        diagnostics_tab = tab_for('Diagnostic runs')
        self.event_table(('Started', 'Kind', 'Completed', 'Applications'), periodic['diagnostics'], diagnostic_cells,
                         title='Diagnostic run data', parent=diagnostics_tab)
        if next_check := speed.get('next_hourly_check'):
            self.timestamp_label(diagnostics_tab, lambda: f'Next hourly service check · {self.display_cell(next_check)}')

        def baseline_cells(entry):
            item = entry.get('measurements') or {}
            if entry['kind'].startswith('baseline_snapshot'):
                state = 'Captured' if entry['completed_at'] else (
                    'Aborted' if entry['kind'].endswith(('_aborted', '_interrupted')) else 'Pending')
                start = item.get('observed_at') or entry['started_at']
                through, rounds = None, None
            else:
                state = _event_label(item.get('state', 'unavailable'))
                if (item.get('snapshot') or {}).get('state') == 'missed':
                    state += ' · snapshot missed'
                start, through = item.get('from'), item.get('through')
                rounds = f"{item.get('rounds', 0)}/{item.get('expected_rounds', 0)}"
            measurement = item.get('speed') or {}
            upload = measurement.get('upload') or {}
            reason = measurement.get('reason') or item.get('speed_skip_reason') or measurement.get('result')
            if reason == 'daily_speed_separate':
                reason = None
            return (_diagnostic_kind(entry), start, through, state, rounds,
                    measurement.get('mbps'), upload.get('mbps'), _speed_reason(reason) if reason else None)

        baseline_tab = tab_for('Baselines')
        snapshots = [entry for entry in periodic['diagnostics'] if entry['kind'].startswith('baseline_snapshot')]
        references = [entry for entry in baseline['recent'] if entry.get('measurements')]
        baseline_records = sorted(snapshots + references, key=lambda entry: entry['started_at'], reverse=True)
        self.event_table(('Kind', 'From / captured', 'Through', 'Status', 'Rounds',
                          'Download (Mbps)', 'Upload (Mbps)', 'Speed result / reason'),
                         baseline_records, baseline_cells,
                         title='Baseline data', parent=baseline_tab)
        if baseline['queued']:
            ttk.Label(baseline_tab, text='A baseline is queued.').pack(anchor='w', padx=4)

        speed_tab = tab_for('Speed tests')
        speed_records = {entry['id']: entry for entry in speed['tests']}
        for entry in periodic['diagnostics']:
            item = entry.get('measurements') or {}
            reason = item.get('speed_skip_reason')
            if (item.get('kind') != 'daily' and reason
                    and reason not in ('hourly_speed_disabled', 'baseline_speed_disabled', 'passive_baseline',
                                       'hourly_speed_separate', 'daily_speed_separate')):
                speed_records.setdefault(entry['id'], entry)

        def speed_cells(entry):
            item = entry.get('measurements') or {}
            download = item.get('speed') or {}
            upload = download.get('upload') or {}
            if download:
                state = _event_label(download['result'])
            elif item.get('speed_skip_reason'):
                state = 'Skipped'
            elif entry['kind'].endswith(('_aborted', '_interrupted')):
                state = 'Aborted'
            else:
                state = 'No result' if entry['completed_at'] else 'Pending'
            reason = download.get('reason') or item.get('speed_skip_reason')
            detail = _speed_reason(reason) if reason else None
            if not detail and (upload_reason := upload.get('reason')):
                detail = f'Upload · {_speed_reason(upload_reason)}'
            if targets := item.get('trigger_endpoints'):
                trigger = 'High latency on ' + ', '.join(targets)
                detail = f'{trigger} · {detail}' if detail else trigger
            elif not detail and entry['kind'] == 'triggered' and entry['completed_at']:
                detail = 'Follow-up speed measurement'
            return (entry['completed_at'] or entry['started_at'], _diagnostic_kind(entry), state,
                    detail, destination_text(download), download.get('mbps'), upload.get('result'), upload.get('mbps'))

        self.event_table(('When', 'Kind', 'Result', 'Reason / trigger', 'Download peer', 'Download (Mbps)',
                          'Upload result', 'Upload (Mbps)'),
                         sorted(speed_records.values(), key=lambda entry: entry['started_at'], reverse=True), speed_cells,
                         title='Speed test data', parent=speed_tab)
        if speed['enabled']:
            ttk.Label(speed_tab, text=f"Attempts in 24 hours: {speed['budget']['used']}/{speed['budget']['limit']}").pack(anchor='w', padx=4)
            for label, key in (('Hourly speed', 'hourly'), ('Daily baseline speed', 'daily_baseline')):
                upcoming = speed.get('next_scheduled', {}).get(key)
                latest = speed.get('last_scheduled', {}).get(key)
                enabled = speed.get('scheduled', {}).get(key, False)

                def schedule_text(label=label, upcoming=upcoming, latest=latest, enabled=enabled):
                    edition = 'On' if enabled else 'Off'
                    if upcoming:
                        edition += f' · Next {self.display_cell(upcoming)}'
                    if latest:
                        outcome = _event_label(latest['result'])
                        reason = latest.get('reason')
                        edition += f" · Last {self.display_cell(latest['at'])} ({outcome}"
                        edition += f' · {_speed_reason(reason)})' if reason else ')'
                    return f'{label} · {edition}'

                self.timestamp_label(speed_tab, schedule_text)
        inactive_role = profile and profile.get('role') in ('admin', 'portable')
        stopped = profile and profile['service']['available'] and profile['service']['state'] != 'active'
        if inactive_role:
            message = 'Assign this interface to Sentry in Administration to request a test.'
        elif stopped:
            message = 'Start this collector in Collection settings to request a test.'
        elif speed.get('queued'):
            message = 'A speed test is queued.'
        elif reason := speed.get('block_reason'):
            message = _speed_reason(reason)
        else:
            message = ''
        if message:
            ttk.Label(speed_tab, text=message).pack(anchor='w', padx=4)
        if profile:
            self.tool('Request baseline…', lambda: self.baseline(profile), not (inactive_role or stopped))
            if profile['speed_configured']:
                blocked = inactive_role or stopped or speed.get('block_reason') not in (None, 'speed_cooldown')
                self.tool('Request speed test', lambda: self.action(profile['id'], 'speed'),
                          not blocked and not speed.get('queued'))
            else:
                self.tool('Configure speed tests…', lambda: self.load_settings(profile))

    def baseline(self, profile):
        editor = Editor(self, 'Request baseline')
        editor.field(editor.body, 'Window (minutes)', 'minutes', 30)
        editor.field(editor.body, 'Start a new window now', 'fresh', False)
        speed = editor.field(editor.body, 'Include speed test', 'speed', False)
        if not profile['speed_configured']:
            speed.state(['disabled'])

        def request():
            values = editor.get()
            try:
                values['minutes'] = int(values['minutes'])
            except ValueError:
                editor.error.set('Enter a whole number of minutes.')
                return
            self.action(profile['id'], 'baseline', editor=editor, **values)

        editor.finish('Request', request)

    def action(self, key, action, editor=None, **options):
        previous_roles = ((self.workspace or {}).get('operating') or {}).get('roles', {})

        def done(result):
            if action in ('start', 'restart'):
                self.pending.discard(key)
            operating = (self.workspace or {}).get('operating') or {}
            setup = operating.get('setup') or {}
            if action == 'setup-exit' or (action == 'roles' and not setup.get('active')):
                applied = options.get('roles', operating.get('saved_roles', {}))
                self.pending.difference_update(
                    interface for interface, role in applied.items()
                    if role == 'sentry' and previous_roles.get(interface) in ('admin', 'portable'))
            affected = result.get('affected_profiles', ())
            self.pending.update(affected)
            if editor and editor.window.winfo_exists():
                editor.window.destroy()
            message = ('Monitoring settings reset. See Collection settings for restart status.'
                       if action == 'reset-configuration' and affected else result['message'])
            self.refresh(message)

        self.submit(lambda client: client.admin('action', {'profile': key, 'action': action, **options}), done, editor=editor)

    def poll_portable(self):
        self.root.after(2000, self.poll_portable)
        if self.page != 'Portable sessions' or not self.token or self.portable_snapshot is None:
            return
        before = self.portable_before

        def show(data):
            if (self.page != 'Portable sessions' or not self.token or self.portable_before != before
                    or self.portable_snapshot is None or data == self.portable_snapshot):
                return
            selected = self.portable_selected()
            records = self.portable_snapshot['sessions']
            identifier = records[selected]['id'] if selected is not None else None
            for widget in (*self.actions.winfo_children(), *self.content.winfo_children()):
                widget.destroy()
            self.portable_view(None, None, {'portable': data}, selected_id=identifier)

        self.submit(lambda client: client.admin(_portable_page(before)), show, quiet=True)

    def portable_view(self, _connections, _profile, data, *, selected_id=None):
        self.portable_snapshot = session_data = data.get('portable')
        if session_data is None:
            ttk.Label(self.content, text='Portable sessions require the supervised Pi deployment.').grid(sticky='nw')
            return
        records = session_data['sessions']
        pane = ttk.Frame(self.content)
        pane.grid(sticky='nsew')
        interface = session_data['interface']
        connected, running = session_data['connected'], session_data['running']
        current_id = session_data['current_id']
        current = next((record for record in records if record['id'] == current_id), None)
        if current_id is not None:
            state = (current['stage'] if running else current['state']) if current else (
                'assessing' if running else 'connected')
            label = f'#{current_id} · {interface} · {_event_label(state)}'
        elif running:
            label = 'Finishing interrupted assessment'
        elif interface:
            label = f'{interface} · Waiting for test link'
        else:
            label = 'Assign an interface to Portable under Configuration → Administration.'
        controls = ttk.LabelFrame(pane, text='Current assessment', padding=(7, 4))
        controls.pack(fill='x', pady=(0, 6))
        ttk.Label(controls, text=label, wraplength=_pixels(controls, 335)).grid(row=0, columnspan=2, sticky='w')
        if session_data['error']:
            ttk.Label(controls, text=session_data['error'], wraplength=_pixels(controls, 335)).grid(row=1, columnspan=2, sticky='w')
        stop = ttk.Button(controls, text='Stop', command=lambda: self.action('', 'portable-stop'))
        stop.grid(row=2, column=0, sticky='w', padx=(0, 6), pady=(4, 0))
        stop.state(['!disabled' if running and current_id is not None else 'disabled'])
        bash = ttk.Button(controls, text='Run Bash file',
                          command=lambda: self.action('', 'portable-script', id=current_id))
        bash.grid(row=2, column=1, sticky='w', pady=(4, 0))
        can_run_script = current_id is not None and connected and not running and session_data['can_run_script']
        bash.state(['!disabled' if can_run_script else 'disabled'])
        ttk.Label(pane, text='Session history', font='TkHeadingFont').pack(anchor='w', pady=(0, 3))

        def open_session(index):
            identifier = records[index]['id']
            self.submit(lambda client: client.admin('portable/report?' + urlencode({'id': identifier})),
                        lambda report: self.show_event(f'Portable assessment {identifier}', report,
                                                       export_name=f'portable-{identifier}'))

        def cells(record):
            link = (record.get('facts') or {}).get('link', {})
            state = record['stage'] if record['state'] == 'running' else record['state']
            reason = record.get('reason')
            abort_labels = {'carrier_down': 'Test link lost', 'test_link_down': 'Test link lost',
                            'carrier_unavailable': 'Test link unavailable', 'operator_stopped': 'Stopped by operator',
                            'mode_changed': 'Interface role changed', 'service_stopped': 'Sentry service stopped',
                            'service_restart': 'Sentry service restarted'}
            if record['state'] == 'aborted' and reason:
                reason = abort_labels.get(reason, _event_label(reason))
            elif record['state'] != 'failed':
                reason = None
            return (f"#{record['id']}", _event_label(state), reason, record['started_at'], record['interface'],
                    ', '.join(link.get('addresses', [])), link.get('gateway_ipv4'), record['check_count'])

        initial = next((index for index, record in enumerate(records) if record['id'] == selected_id), 0)
        self.portable_selected = self.table(('Session', 'Progress', 'Reason', 'Started', 'Interface',
                                             'IPv4 / subnet', 'Gateway', 'Checks'),
                                            [cells(record) for record in records], parent=pane, open_row=open_session,
                                            initial=initial)

        def page(before):
            if self.busy:
                return
            self.portable_before = before
            self.refresh()

        self.tool('Run again', lambda: self.action('', 'portable-run'), connected and not running)
        self.tool('Run with targets', lambda: self.action('', 'portable-run', include_targets=True), connected and not running)
        if self.portable_before is not None:
            self.tool('Latest', lambda: page(None))
        if session_data['before'] is not None:
            self.tool('Older', lambda: page(session_data['before']))

    def incidents(self, _connections, _profile, data):
        records = data['incidents']['incidents']

        def cells(item):
            opening = item['opening'] or {}
            reading = (opening.get('first') or {}).get('reading') or {}
            path = item.get('opening_path') or evidence_path(opening) or {}
            label = reading.get('label') or item['target']
            cause = _speed_reason(reading['reason']) if reading.get('reason') else _event_label(reading.get('result', 'fail'))
            recovery = 'Confirmed' if item.get('recovery') else (
                _event_label(item['closure_reason']) if item.get('closure_reason') else 'Pending')
            summary = f'{label} · {cause}'
            return (item['id'], summary, _incident_check_type(item, reading, path), item['status'],
                    item['started_at'], item['ended_at'], item.get('observed_window_s'), recovery, item.get('coverage'),
                    destination_text(path), route_text(path.get('route')))

        selected = self.event_table(('ID', 'Summary', 'Check type', 'State', 'Start', 'End', 'Observed duration (s)',
                                     'Recovery', 'Coverage', 'Destination', 'Opening path'),
                                    records, cells, title='Incident data')
        self.tool('Save report…', lambda: self.export_incident(records[selected()]) if selected() is not None else None,
                  bool(records))

    def export_incident(self, record):
        if record['status'] != 'closed':
            self.status.set('A report is available when the incident closes.')
            return
        path = filedialog.asksaveasfilename(parent=self.root, defaultextension='.md',
                                            initialfile=f"incident-{record['id']}.md", filetypes=[('Markdown', '*.md')])
        if path:
            url = f"/v1/incidents/{record['id']}/report?" + urlencode({'profile': self.profile})

            def write(client):
                return Path(path).write_text(client.request(url, text=True), encoding='utf-8')

            self.submit(write, lambda _result: self.status.set(f'Saved {Path(path).name}'))

    def gaps(self, _connections, _profile, data):
        self.event_table(('Last observation', 'Next observation', 'Seconds', 'Reason'), data['gaps']['gaps'],
                         lambda gap: (gap['last_sample_at'], gap['next_sample_at'], gap['between_samples_s'], gap.get('reason')),
                         title='Collection gap data')

    def pending_apply_state(self, profile):
        if profile['id'] not in self.pending:
            return None
        if profile.get('role') in ('admin', 'portable'):
            return 'sentry_mode'
        service = profile['service']
        if not service['available']:
            return 'external'
        return 'restart' if service['state'] == 'active' else 'start'

    def restartable_changes(self):
        if not self.token:
            return []
        return [profile['id'] for profile in (self.workspace or {}).get('profiles', [])
                if self.pending_apply_state(profile) == 'restart']

    def restart_changed(self):
        profiles = self.restartable_changes()
        if self.busy or not profiles:
            return

        def restart(client):
            completed = []
            for key in profiles:
                try:
                    client.admin('action', {'profile': key, 'action': 'restart'})
                except (ValueError, OSError, http.client.HTTPException) as exc:
                    return completed, str(exc)
                completed.append(key)
            return completed, None

        def done(result):
            completed, error = result
            self.pending.difference_update(completed)
            self.refresh(error or 'Collector restart requested.')

        self.apply.state(['disabled'])
        self.submit(restart, done)

    def files(self, _connections, _profile, _data):
        records = self.workspace['documents']
        edit = lambda index: self.submit(lambda client: client.document(records[index]['id']), self.edit_file)
        selected = self.table(('File', 'Type', 'Profiles'), [(item['name'], item['kind'], ', '.join(item['profiles']))
                                                             for item in records], open_row=edit)
        self.tool('Edit TOML…', lambda: edit(selected()) if selected() is not None else None, bool(records))
        self.tool('Reset monitoring settings…', self.reset_configuration)

    def reset_configuration(self):
        confirmed = messagebox.askyesno(
            'Reset monitoring settings',
            'Reset monitoring settings for all profiles? This clears configured targets and speed peers, '
            'and disconnects shared target inventories from the profiles.\n\n'
            'Saved history, retention, inventory files, credentials, interface roles, dashboard feed, and management access are kept.',
            parent=self.root, default=messagebox.NO)
        if confirmed:
            self.action('', 'reset-configuration', confirm=True)

    def edit_file(self, document):
        editor = Editor(self, f"Edit configuration — {document['id']}")
        _size_window(editor.window, (730, 500), (480, 280))
        editor.body.rowconfigure(0, weight=1)
        editor.body.columnconfigure(0, weight=1)
        text = tk.Text(editor.body, wrap='none', font='TkFixedFont', undo=True)
        text.insert('1.0', document['text'])
        text.grid(sticky='nsew')
        bar = ttk.Scrollbar(editor.body, command=text.yview)
        bar.grid(row=0, column=1, sticky='ns')
        editor.body.columnconfigure(1, weight=0)
        text.configure(yscrollcommand=bar.set)
        editor.focus = text
        editor.finish('Validate and save', lambda: self.save(document, {'operation': 'text', 'text': text.get('1.0', 'end-1c')}, editor))

    def dashboard(self, connections, _profile, data):
        feed = data['dashboard']
        api_url = feed['url']
        port = feed.get('grafana_port') or 3000
        profiles = {item['id']: item for item in (self.workspace or {}).get('profiles', [])}
        links = {}
        rows = [('Sentry feed', 'Running' if feed['listening'] else 'Stopped'),
                ('Sentry API URL', api_url), ('Feed status', feed['error'])]
        for interface, label in (('wlan0', 'Wi-Fi'), ('eth0', 'Ethernet')):
            profile = profiles.get(interface) or {}
            identity = (connections or {}).get(interface, {}).get('connection', {})
            addresses = profile.get('addresses', identity.get('ipv4', []))
            addresses = sorted(addresses, key=lambda address: ipaddress.ip_interface(address).ip.is_link_local)
            url = f'http://{ipaddress.ip_interface(addresses[0]).ip}:{port}' if addresses else None
            links[label] = url
            rows.append((f'Grafana via {label}', url or 'Interface has no IPv4 address'))
        self.table(('Property', 'Value'), rows, open_row=lambda _index: self.edit_dashboard(feed))
        self.tool('Set up Grafana on this Pi…', lambda: self.setup_grafana(feed), self.tunnel is not None)
        for label, url in links.items():
            dashboard = url + GRAFANA_DASHBOARD_PATH if url else None
            self.tool(f'Open via {label}', lambda value=dashboard: webbrowser.open(value), bool(dashboard))
            self.tool(f'Copy {label} URL', lambda value=dashboard: self.copy(value, 'Grafana URL copied'), bool(dashboard))
        self.tool('Test dashboard connection', lambda: self.test_grafana(links), any(links.values()))
        self.tool('Feed settings…', lambda: self.edit_dashboard(feed))
        self.tool('Copy Sentry API URL', lambda: self.copy(api_url, 'Sentry API URL copied'), bool(api_url))
        self.tool('Copy data token', lambda: self.copy(feed['token'], 'Dashboard token copied'), bool(feed['token']))
        self.tool('Manual Grafana setup…', lambda: self.show_setup(GRAFANA_SETUP_HEADING))
        self.tool('Copy import file path', lambda: self.copy(str(GRAFANA_DASHBOARD), 'Dashboard file path copied'),
                  GRAFANA_DASHBOARD.is_file())

    def test_grafana(self, links):
        def probe(_client):
            results = []
            for label, url in links.items():
                if not url:
                    results.append(f'{label}: no Pi address')
                    continue
                endpoint = urlsplit(url)
                try:
                    client = http.client.HTTPConnection(endpoint.hostname, endpoint.port, timeout=3)
                    with closing(client):
                        client.request('GET', '/api/health')
                        response = client.getresponse()
                        healthy = response.status == 200 and json.loads(response.read(16384)).get('database') == 'ok'
                except (OSError, ValueError, AttributeError, http.client.HTTPException):
                    healthy = False
                results.append(f"{label}: {'Grafana is ready' if healthy else 'No healthy Grafana response'}")
            return '\n'.join(results)

        self.submit(probe, lambda report: messagebox.showinfo('Dashboard connection', report, parent=self.root))

    def setup_grafana(self, feed):
        editor = Editor(self, 'Set up Grafana on this Pi')
        editor.field(editor.body, 'Grafana port', 'port', feed.get('grafana_port') or 3000)
        ttk.Label(editor.body, text='Grafana will require sign-in and serve both Pi addresses over HTTP. '
                  'Use its links on your trusted local networks.',
                  wraplength=_pixels(editor.window, 400)).grid(columnspan=2, sticky='w', pady=8)
        tunnel = self.tunnel

        def setup():
            try:
                port = int(editor.get()['port'])
                if not 1024 <= port <= 65535:
                    raise ValueError
            except ValueError:
                editor.error.set('Enter a port from 1024 to 65535.')
                return

            def install(client):
                if not feed['enabled']:
                    client.admin('dashboard', {'enabled': True, 'address': '127.0.0.1', 'port': feed['port'],
                                               'origin': feed['origin'], 'revision': feed['revision']})
                return tunnel.grafana_setup(port, lambda message: self.progress.put((editor, message)))

            def installed(result):
                if editor.window.winfo_exists():
                    editor.window.destroy()
                if password := result.get('password'):
                    first = Editor(self, 'Grafana first sign-in')
                    first.field(first.body, 'Username', 'login', 'admin', readonly=True)
                    first.field(first.body, 'Temporary password', 'password', password, readonly=True)
                    host = f'[{tunnel.host}]' if ':' in tunnel.host else tunnel.host
                    browser_url = f'http://{host}:{port}{GRAFANA_DASHBOARD_PATH}'
                    ttk.Button(first.body, text='Open dashboard', command=lambda: webbrowser.open(browser_url)).grid(sticky='w')
                    ttk.Label(first.body, text='Sign in using either Pi address, then replace this password in Grafana.',
                              wraplength=_pixels(first.window, 400)).grid(columnspan=2, sticky='w', pady=6)

                    def acknowledge():
                        def done(_result):
                            if first.window.winfo_exists():
                                first.window.destroy()
                            self.refresh('Grafana first sign-in confirmed.')

                        self.submit(lambda _client: tunnel.grafana_setup(
                            port, lambda message: self.progress.put((first, message)), acknowledge=True),
                                    done, editor=first)

                    first.finish('I signed in', acknowledge)
                self.refresh('Grafana is ready. Open it via Wi-Fi or Ethernet.')

            self.submit(install, installed, editor=editor)

        editor.finish('Set up Grafana', setup)

    def copy(self, text, message):
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.status.set(message)

    def edit_dashboard(self, feed):
        editor = Editor(self, 'Dashboard data properties')
        editor.field(editor.body, 'Enable dashboard listener', 'enabled', feed['enabled'])
        editor.field(editor.body, 'Listen on IPv4 address', 'address', feed['address'], choices=feed['addresses'])
        editor.field(editor.body, 'TCP port', 'port', feed['port'])
        editor.field(editor.body, 'Allowed browser origin (optional)', 'origin', feed['origin'])
        editor.field(editor.body, 'Replace dashboard access token', 'rotate_token', False)
        ttk.Label(editor.body, text='Pick loopback for a tunnel or reverse proxy.', wraplength=_pixels(editor.window, 380)).grid(
            columnspan=2, sticky='w', pady=(8, 0))

        def configure():
            values = editor.get()
            try:
                values['port'] = int(values['port'])
            except ValueError:
                editor.error.set('Enter a port number.')
                return
            values['origin'] = values['origin'].strip()
            values['revision'] = feed['revision']

            def saved(_result):
                if editor.window.winfo_exists():
                    editor.window.destroy()
                self.refresh('Dashboard listener settings applied.')

            self.submit(lambda client: client.admin('dashboard', values), saved, editor=editor)

        editor.finish('Apply', configure)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, help='advanced option for an existing local API connection')
    options = parser.parse_args()
    if options.port is not None and not 1 <= options.port <= 65535:
        parser.error('Port must be between 1 and 65535')
    if sys.platform == 'win32':
        # Let Tk render at the laptop display DPI before creating its first window.
        ctypes.windll.user32.SetProcessDPIAware()
    root = tk.Tk()
    try:
        Desktop(root, options.port or 8766, managed_start=options.port is None)
    except (ValueError, OSError, tk.TclError) as error:
        messagebox.showerror('Sentry Admin could not start', str(error), parent=root)
        root.destroy()
        return
    root.mainloop()


if __name__ == '__main__':
    main()
