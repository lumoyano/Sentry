"""Native administration for Sentry over a local SSH tunnel."""

import argparse
import ctypes
import http.client
import ipaddress
import json
import queue
import re
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, font, messagebox, simpledialog, ttk
from urllib.parse import urlencode, urlsplit

from admin_client import Client
from admin_connection import Tunnel, discover
from interface_roles import ROLES, validate_roles
from target_details import destination_text, display_destination, evidence_path, route_text


SETUP_GUIDE = Path(__file__).resolve().parent / 'docs' / 'ADMIN.md'
GRAFANA_DASHBOARD = Path(__file__).resolve().parent / 'dashboards' / 'sentry-network-health.json'
GRAFANA_SETUP_HEADING = 'Import the network health dashboard'

PAGES = {
    'Monitoring': ('Connections', 'Target paths', 'Monitored targets', 'Sampling and thresholds'),
    'Operations': ('Diagnostics and baselines', 'Incidents', 'Collection gaps', 'Portable sessions', 'Collector services'),
    'Configuration': ('Configuration files', 'Dashboard data'),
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
    ('Maximum attempts per day', 'max_tests_per_day', 12), ('Low-speed confirmations', 'confirmations', 2),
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
        if profile['role'] in ('admin', 'portable'):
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
    labels = {'baseline_snapshot': 'Daily snapshot', 'hourly': 'Hourly', 'manual': 'On demand', 'triggered': 'Automatic'}
    return labels.get(kind, _event_label(kind))


def _speed_reason(reason):
    labels = {'speed_cooldown': 'Speed-test cooldown', 'speed_budget_exhausted': '24-hour speed-test budget used',
              'no_speed_peer': 'No speed peer configured', 'outside_configured_subnet': 'Outside the configured subnet',
              'carrier_not_ready': 'Link unavailable', 'baseline_snapshot_missed': 'Daily snapshot missed'}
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
        if re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z', value):
            return value[:-1].replace('T', ' ') + ' UTC'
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
            yield depth, label, '' if value else ('No items' if isinstance(value, list) else 'No fields'), bool(value)
            yield from _event_rows(value, depth + 1)
        else:
            yield depth, label, _event_value(key, value), False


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
    def __init__(self, root, port):
        self.root, self.port = root, port
        self.local_port, self.tunnel, self.pending_tunnel = port, None, None
        self.token = ''
        self.profile = ''
        self.workspace = None
        self.pending = set()
        self.page = 'Connections'
        self.busy = False
        self.completed = queue.Queue()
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

    def connect_dialog(self):
        if self.busy:
            return
        editor = Editor(self, 'Connect to Sentry')
        host = editor.field(editor.body, 'Pi address or hostname', 'host')
        editor.field(editor.body, 'SSH username', 'user')
        editor.field(editor.body, 'SSH port', 'ssh_port', 22)
        editor.field(editor.body, 'Pi management API port', 'api_port', 8766)
        editor.field(editor.body, 'SSH key file (optional)', 'identity')
        editor.field(editor.body, 'Desktop IPv4 for discovery (optional)', 'source')
        results = editor.field(editor.body, 'Discovered devices', 'device', '', choices=('No devices found',))
        results.configure(state='disabled')
        choices = {}
        ttk.Label(editor.body, text='On Windows, OpenSSH opens a window for host verification and passwords.',
                  wraplength=_pixels(editor.window, 390)).grid(columnspan=2, sticky='w', pady=(8, 0))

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

            def found(devices):
                if not editor.window.winfo_exists():
                    return
                choices.clear()
                for item in devices:
                    choices[f"{item['name']} ({item['address']}:{item['ssh_port']})"] = item
                results.configure(values=tuple(choices), state='readonly' if choices else 'disabled')
                editor.values['device'].set('')
                editor.error.set('Select a device to copy its details.' if choices else 'No reply on this LAN. You can enter an address above.')

            self.submit(lambda _client: discover(source), found, editor=editor)

        def connect():
            if self.busy:
                return
            values = editor.get()
            try:
                tunnel = Tunnel(values['host'].strip(), values['user'].strip(), int(values['ssh_port']),
                                int(values['api_port']), values['identity'].strip())
            except (ValueError, OSError) as exc:
                editor.error.set(str(exc))
                return
            self.pending_tunnel = tunnel

            def ready(_value):
                self.pending_tunnel = None
                if editor.window.winfo_exists():
                    editor.window.destroy()
                    self.use_transport(tunnel)
                else:
                    tunnel.close()

            self.submit(lambda _client: tunnel.wait(), ready, editor=editor)
            editor.error.set('Waiting for SSH sign-in and the Pi management API…')

        def cancel(_event=None):
            if self.pending_tunnel:
                self.pending_tunnel.close()
                self.pending_tunnel = None
            editor.window.destroy()

        def use_local():
            if not self.busy:
                cancel()
                self.use_transport()

        ttk.Button(editor.body, text='Discover on LAN', command=search).grid(sticky='w', pady=5)
        ttk.Button(editor.buttons, text='Use existing tunnel', command=use_local).pack(side='left')
        ttk.Button(editor.buttons, text='Cancel', command=cancel).pack(side='right')
        ttk.Button(editor.buttons, text='Connect', command=connect).pack(side='right', padx=6)
        editor.window.protocol('WM_DELETE_WINDOW', cancel)
        editor.window.bind('<Escape>', cancel)
        host.focus_set()

    def submit(self, job, then, *, editor=None, token=None, quiet=False):
        if self.busy:
            return
        self.busy = True
        client = Client(self.port, self.token if token is None else token)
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
        connection = f'{self.tunnel.host} via SSH' if self.tunnel else f'127.0.0.1:{self.port}'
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
        paths = {'Target paths': ('paths',), 'Diagnostics and baselines': ('samples', 'diagnostics', 'baseline-status', 'speed'),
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
        views = {'Connections': self.connections, 'Target paths': self.paths, 'Monitored targets': self.targets,
                 'Sampling and thresholds': self.settings, 'Diagnostics and baselines': self.diagnostics,
                 'Incidents': self.incidents, 'Collection gaps': self.gaps, 'Collector services': self.services,
                 'Configuration files': self.files, 'Dashboard data': self.dashboard, 'Portable sessions': self.portable_view}
        if page in ('Monitored targets', 'Sampling and thresholds', 'Collector services', 'Configuration files',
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
            longest = max((metrics.measure(_shown(line[index])) for line in rows), default=0)
            heading = font.nametofont('TkHeadingFont').measure(header) + _pixels(grid, 24)
            width = max(heading, min(_pixels(grid, 420), longest + _pixels(grid, 20)))
            grid.column(key, width=width, minwidth=heading, stretch=False)
        for index, line in enumerate(rows):
            grid.insert('', 'end', str(index), values=tuple(_shown(item) for item in line))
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
                if row:
                    open_row(int(row))

            grid.bind('<Double-1>', activate)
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
        tree = ttk.Treeview(readable, columns=('value',), show=('tree', 'headings'), selectmode='browse')
        tree.heading('#0', text='Field', anchor='w')
        tree.heading('value', text='Value', anchor='w')
        tree.column('#0', width=_pixels(tree, 250), minwidth=_pixels(tree, 145), stretch=False)
        metrics = font.nametofont('TkDefaultFont')
        width = max((metrics.measure(value) for _depth, _label, value, _group in rows), default=0)
        tree.column('value', width=max(_pixels(tree, 410), width + _pixels(tree, 20)),
                    minwidth=_pixels(tree, 140), stretch=True)
        parents = ['']
        for depth, label, value, group in rows:
            item = tree.insert(parents[depth], 'end', text=label, values=(value,), open=group and depth < 2)
            if group:
                parents[depth + 1:] = [item]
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
        ttk.Button(buttons, text='Close', command=window.destroy).pack(side='right')
        ttk.Button(buttons, text='Copy JSON', command=lambda: self.copy(encoded, 'Event JSON copied')).pack(side='right', padx=6)

        def readable_text():
            lines = [f"{'  ' * depth}{label}" + (f' — {value}' if value else '') for depth, label, value, _group in rows]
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

    def connections(self, connections, _profile, _data):
        records = list(connections.items())
        operating = (self.workspace or {}).get('operating')
        if operating:
            profiles = {entry['id']: entry for entry in self.workspace['profiles']}

            def open_connection(index):
                key, item = records[index]
                profile = profiles[key]
                details = {**item, 'role': profile['role'], 'current_ipv4': profile['addresses'],
                           'current_link': profile['link'], 'collector_service': profile['service']}
                self.show_event('Connection data', details, key)

            link_labels = {'pass': 'Up', 'fail': 'Down', 'unavailable': 'Unknown'}
            self.table(('Profile', 'Interface', 'Role', 'Link', 'Collector', 'Last reading (UTC)', 'Current IPv4'),
                       [(item['connection']['name'], key, (profiles[key]['role'] or '').title(),
                         link_labels.get(profiles[key]['link']['result'], 'Unknown'), _collector_state(item, profiles[key]),
                         item['last_sample_at'],
                         ', '.join(profiles[key]['addresses'])) for key, item in records],
                       open_row=open_connection)
            self.tool('Interface roles…', lambda: self.edit_roles(operating['roles']))
            if operating['error']:
                self.status.set(operating['error'])
        else:
            self.table(('Profile', 'Interface', 'Collector', 'Last reading (UTC)', 'Last recorded IPv4'),
                       [(item['connection']['name'], key, _collector_state(item), item['last_sample_at'],
                         ', '.join(item['connection'].get('ipv4') or [])) for key, item in records],
                       open_row=lambda index: self.show_event('Connection data', records[index][1], records[index][0]))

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

    def paths(self, _connections, _profile, data):
        records = data['paths']['targets']

        def cells(item):
            destinations = []
            paths = []
            for key, path in item['paths'].items():
                if target := destination_text({'destination': item.get('destination'), **path}):
                    destinations.append(target)
                route = route_text(path['route']) if path.get('route') else key
                paths.append(f"{route} · {path['result']}")
            return item['label'], ' | '.join(dict.fromkeys(destinations)), item['state'], ' | '.join(paths)

        self.table(('Target', 'Destination', 'Status', 'Paths'), [cells(item) for item in records],
                   open_row=lambda index: self.show_event('Target path data', records[index]))

    def save(self, document, change, editor):
        def saved(result):
            self.pending.update(result['affected_profiles'])
            if editor.window.winfo_exists():
                editor.window.destroy()
            self.refresh('Configuration saved. See Collector services for restart status.')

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

    def settings(self, _connections, profile, _data):
        self.table(('Connection', 'Interface', 'Speed peer'),
                   [(profile['name'], profile['id'], 'Configured' if profile['speed_configured'] else 'Disabled')],
                   open_row=lambda _index: self.load_settings(profile))
        self.tool('Properties…', lambda: self.load_settings(profile))

    def load_settings(self, profile):
        self.submit(lambda client: client.document(profile['id']), lambda doc: self.edit_settings(doc, profile))

    def edit_settings(self, doc, profile):
        raw = doc['values']
        speed = raw.get('speed', {})
        editor = Editor(self, 'Sampling and thresholds')
        book = ttk.Notebook(editor.body)
        book.grid(columnspan=2, sticky='nsew')

        def tab(title):
            area = ttk.Frame(book, padding=8)
            area.columnconfigure(1, weight=1)
            book.add(area, text=title)
            return area

        general, collection, peer = tab('Connection'), tab('Sampling'), tab('Speed tests')
        editor.field(general, 'Display name', 'connection_name', raw.get('connection_name', profile['name']))
        editor.field(general, 'DNS server (IPv4)', 'dns_server', raw.get('dns_server'))
        editor.field(general, 'Record Wi-Fi network name', 'record_ssid', raw.get('record_ssid', False))
        for label, key, default in COLLECTION:
            editor.field(collection, label, key, raw.get(key, default))
        editor.field(peer, 'Download peer URL', 'url', speed.get('url'))
        editor.field(peer, 'Upload peer URL (optional)', 'upload_url', speed.get('upload_url'))
        editor.field(peer, 'Upload bytes', 'upload_bytes', speed.get('upload_bytes', 1024**2))
        for label, key, default in SPEED:
            editor.field(peer, label, 'speed_' + key, speed.get(key, default))
        editor.field(peer, 'Run automatically on high latency', 'automatic', speed.get('automatic', True))
        editor.field(peer, 'Include in hourly diagnostics', 'hourly_speed', raw.get('hourly_speed', False))
        editor.field(peer, 'Include in daily baseline', 'baseline_speed', raw.get('baseline_speed', False))

        def save_settings():
            values = editor.get()
            patch = {key: values[key] for key in ('connection_name', 'dns_server', 'record_ssid', 'hourly_speed', 'baseline_speed')}
            patch['dns_server'] = patch['dns_server'].strip() or None
            try:
                patch.update({key: type(default)(values[key]) for _label, key, default in COLLECTION})
                if values['url'].strip():
                    patch['speed'] = {'url': values['url'].strip(), 'automatic': values['automatic'],
                                      **{key: type(default)(values['speed_' + key]) for _label, key, default in SPEED}}
                    if values['upload_url'].strip():
                        patch['speed'].update(upload_url=values['upload_url'].strip(),
                                              upload_bytes=int(values['upload_bytes']))
                elif values['upload_url'].strip():
                    editor.error.set('Enter a download peer URL to use an upload peer.')
                    return
                else:
                    patch.update(speed=None, hourly_speed=False, baseline_speed=False)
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

        checks_tab = tab_for('Regular checks')
        self.event_table(('Observed (UTC)', 'Check', 'Destination', 'Result', 'Latency (ms)', 'HTTP status', 'Reason'),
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

        self.event_table(('Started (UTC)', 'Kind', 'Completed (UTC)', 'Applications'), periodic['diagnostics'], diagnostic_cells,
                         title='Diagnostic run data', parent=tab_for('Diagnostic runs'))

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
                if 'snapshot' in item:
                    # Current daily transfers belong to the snapshot, while older references may have their own.
                    item = {}
            measurement = item.get('speed') or {}
            upload = measurement.get('upload') or {}
            reason = measurement.get('reason') or item.get('speed_skip_reason') or measurement.get('result')
            return (_diagnostic_kind(entry), start, through, state, rounds,
                    measurement.get('mbps'), upload.get('mbps'), _speed_reason(reason) if reason else None)

        baseline_tab = tab_for('Baselines')
        snapshots = [entry for entry in periodic['diagnostics'] if entry['kind'].startswith('baseline_snapshot')]
        references = [entry for entry in baseline['recent'] if entry.get('measurements')]
        baseline_records = sorted(snapshots + references, key=lambda entry: entry['started_at'], reverse=True)
        self.event_table(('Kind', 'From / captured (UTC)', 'Through (UTC)', 'Status', 'Rounds',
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
                    and reason not in ('hourly_speed_disabled', 'baseline_speed_disabled', 'passive_baseline')):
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

        self.event_table(('When (UTC)', 'Kind', 'Result', 'Reason / trigger', 'Download peer', 'Download (Mbps)',
                          'Upload result', 'Upload (Mbps)'),
                         sorted(speed_records.values(), key=lambda entry: entry['started_at'], reverse=True), speed_cells,
                         title='Speed test data', parent=speed_tab)
        if speed['enabled']:
            ttk.Label(speed_tab, text=f"Attempts in 24 hours: {speed['budget']['used']}/{speed['budget']['limit']}").pack(anchor='w', padx=4)
            if schedules := speed.get('scheduled'):
                hourly = 'on' if schedules['hourly'] else 'off'
                daily = 'on' if schedules['daily_baseline'] else 'off'
                ttk.Label(speed_tab, text=f'Hourly speed {hourly} · Daily baseline speed {daily}').pack(anchor='w', padx=4)
        if profile:
            self.tool('Request baseline…', lambda: self.baseline(profile))
            self.tool('Request speed test', lambda: self.action(profile['id'], 'speed'), profile['speed_configured'])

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
            if action == 'roles':
                self.pending.difference_update(
                    interface for interface, role in options['roles'].items()
                    if role == 'sentry' and previous_roles.get(interface) in ('admin', 'portable'))
            affected = result.get('affected_profiles', ())
            self.pending.update(affected)
            if editor and editor.window.winfo_exists():
                editor.window.destroy()
            message = ('Monitoring settings reset. See Collector services for restart status.'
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
            label = 'Assign an interface to Portable under Monitoring → Connections.'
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
        self.portable_selected = self.table(('Session', 'Progress', 'Reason', 'Started (UTC)', 'Interface',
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
            return (item['id'], reading.get('label') or item['target'], _incident_check_type(item, reading, path),
                    destination_text(path),
                    route_text(path.get('route')), item['status'], item['started_at'], item['ended_at'], item.get('coverage'))

        selected = self.event_table(('ID', 'Target', 'Check type', 'Destination', 'Opening path', 'State', 'Start (UTC)',
                                     'End (UTC)', 'Coverage'), records, cells, title='Incident data')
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
        self.event_table(('Last observation (UTC)', 'Next observation (UTC)', 'Seconds', 'Reason'), data['gaps']['gaps'],
                         lambda gap: (gap['last_sample_at'], gap['next_sample_at'], gap['between_samples_s'], gap.get('reason')),
                         title='Collection gap data')

    def services(self, _connections, _profile, _data):
        profiles = self.workspace['profiles']
        labels = {'sentry_mode': 'Saved · applies in Sentry mode', 'external': 'Saved · restart externally',
                  'restart': 'Saved · restart needed', 'start': 'Saved · applies when started'}
        selected = self.table(('Profile', 'Unit', 'State', 'Saved changes'),
                              [(profile['name'], profile['service'].get('unit'),
                                profile['service']['state'], labels.get(self.pending_apply_state(profile))) for profile in profiles])

        def invoke(action):
            index = selected()
            if index is None:
                return
            profile = profiles[index]
            if not profile['service']['available']:
                self.status.set('This collector is managed externally.')
                return
            if action != 'stop' or messagebox.askyesno('Stop collector', f"Stop collection for {profile['name']}?", parent=self.root):
                self.action(profile['id'], action)

        for name in ('Start', 'Stop', 'Restart'):
            self.tool(name, lambda action=name.lower(): invoke(action))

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

    def dashboard(self, _connections, _profile, data):
        feed = data['dashboard']
        api_url = feed['url']
        grafana_url = urlsplit(api_url)._replace(path='', query='', fragment='').geturl() if api_url else None
        self.table(('Property', 'Value'), [('Listener', 'Running' if feed['listening'] else 'Stopped'),
                                            ('Grafana base URL', grafana_url), ('Sentry API URL', api_url),
                                            ('Bind address', feed['address']),
                                            ('Port', feed['port']), ('Allowed browser origin', feed['origin']),
                                            ('Status detail', feed['error'])],
                   open_row=lambda _index: self.edit_dashboard(feed))
        self.tool('Properties…', lambda: self.edit_dashboard(feed))
        self.tool('Copy Grafana base URL', lambda: self.copy(grafana_url, 'Grafana base URL copied'), bool(grafana_url))
        self.tool('Copy Sentry API URL', lambda: self.copy(api_url, 'Sentry API URL copied'), bool(api_url))
        self.tool('Copy data token', lambda: self.copy(feed['token'], 'Dashboard token copied'), bool(feed['token']))
        self.tool('Grafana setup…', lambda: self.show_setup(GRAFANA_SETUP_HEADING))
        self.tool('Copy import file path', lambda: self.copy(str(GRAFANA_DASHBOARD), 'Grafana import file path copied'),
                  GRAFANA_DASHBOARD.is_file())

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
    parser.add_argument('--port', type=int, default=8766, help='local SSH forwarding port')
    options = parser.parse_args()
    if not 1 <= options.port <= 65535:
        parser.error('Port must be between 1 and 65535')
    if sys.platform == 'win32':
        # Let Tk render at the laptop display DPI before creating its first window.
        ctypes.windll.user32.SetProcessDPIAware()
    root = tk.Tk()
    Desktop(root, options.port)
    root.mainloop()


if __name__ == '__main__':
    main()
