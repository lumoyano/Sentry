'use strict';

const byId = (id) => document.getElementById(id);
const pageNames = {
  overview: ['Overview', 'Connection status and monitored paths.'],
  targets: ['Monitored targets', 'Set the address, check cadence, and incident policy for each target.'],
  settings: ['Sampling & thresholds', 'Set the collection schedule, daily baseline, and speed budget.'],
  diagnostics: ['Diagnostics & baselines', 'Queue a measurement and inspect recent diagnostic results.'],
  incidents: ['Incidents & gaps', 'Review failures, recovery evidence, and interruptions in collection.'],
  services: ['Collector services', 'Start, stop, or restart the collectors on the Pi.'],
  files: ['Configuration files', 'Edit the TOML for a profile or its shared target inventory.'],
};
const model = { page: 'overview', token: '', workspace: null, selected: '', connections: {}, dirty: new Set(), render: 0 };

function el(tag, text, className) {
  const item = document.createElement(tag);
  if (text !== undefined && text !== null) item.textContent = text;
  if (className) item.className = className;
  return item;
}

function button(text, click, style = '') {
  const item = el('button', text, `button ${style}`.trim());
  item.type = 'button';
  if (click) item.addEventListener('click', () => run(click));
  return item;
}

function submit(text) {
  const item = button(text, null, 'primary');
  item.type = 'submit';
  return item;
}

function report(text, error = false) {
  const item = byId('notice');
  item.textContent = text;
  item.hidden = !text;
  item.classList.toggle('error', error);
}

async function run(action) {
  try { await action(); }
  catch (error) { report(error.message, true); }
}

async function request(path, body) {
  const options = { headers: {} };
  if (model.token && path.startsWith('/admin/')) options.headers.Authorization = `Bearer ${model.token}`;
  if (body) {
    options.method = 'POST';
    options.headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(body);
  }
  const response = await fetch(path, options);
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || `Request failed (${response.status})`);
  return data;
}

const admin = (path, body) => request('/admin/api/' + path, body);
const read = (path) => request('/v1/' + path + (path.includes('?') ? '&' : '?') + new URLSearchParams({profile: model.selected}));
const docFor = (id) => admin('document?' + new URLSearchParams({id}));
const current = () => model.workspace?.profiles.find((profile) => profile.id === model.selected);
const human = (value) => value ? value.replaceAll('_', ' ') : '—';
const date = (value) => value ? new Date(value).toLocaleString() : '—';
const metric = (value, suffix) => value === null || value === undefined ? '—' : `${value} ${suffix}`;

function tag(value) {
  const good = ['normal', 'active', 'pass', 'usable', 'reachable_all_paths', 'closed'];
  const bad = ['flag', 'fail', 'open', 'unreachable_all_paths', 'degraded', 'failed'];
  return el('span', human(value), `tag${good.includes(value) ? ' good' : bad.includes(value) ? ' bad' : ''}`);
}

function panel(title, body) {
  const item = el('section', null, 'pane');
  item.append(el('h2', title));
  if (body) item.append(body);
  return item;
}

function table(headers, rows, empty = 'No records yet.') {
  if (!rows.length) return el('p', empty, 'empty');
  const wrap = el('div', null, 'table-wrap');
  const list = el('table');
  const head = list.createTHead().insertRow();
  for (const label of headers) {
    const column = el('th', label);
    column.scope = 'col';
    head.append(column);
  }
  const body = list.createTBody();
  for (const row of rows) {
    const line = body.insertRow();
    for (const value of row) {
      const cell = line.insertCell();
      if (value instanceof Node) cell.append(value);
      else cell.textContent = value ?? '—';
    }
  }
  wrap.append(list);
  return wrap;
}

function field(label, name, value, options = {}) {
  const wrap = el('label', null, options.type === 'checkbox' ? 'check' : `field${options.wide ? ' wide' : ''}`);
  const labelText = el('span', label);
  const input = el(options.choices ? 'select' : 'input');
  input.name = name;
  if (options.choices) {
    for (const [key, title] of options.choices) input.append(new Option(title, key));
  } else {
    input.type = options.type || 'text';
    for (const key of ['min', 'max', 'step', 'placeholder']) {
      if (options[key] !== undefined) input[key] = options[key];
    }
  }
  if (options.type === 'checkbox') {
    input.checked = Boolean(value);
    wrap.append(input, labelText);
  } else {
    input.value = value ?? '';
    input.required = Boolean(options.required);
    wrap.append(labelText, input);
  }
  return wrap;
}

function fields(items) {
  const wrapper = el('div', null, 'fields');
  wrapper.append(...items);
  return wrapper;
}

function actions(...items) {
  const wrapper = el('div', null, 'button-row');
  wrapper.append(...items);
  return wrapper;
}

function formAction(form, callback) {
  form.addEventListener('submit', (event) => {
    event.preventDefault();
    run(async () => {
      const controls = [...form.querySelectorAll('button[type=submit]')];
      controls.forEach((control) => { control.disabled = true; });
      try { await callback(form.elements); }
      finally { controls.forEach((control) => { control.disabled = false; }); }
    });
  });
}

function link(text, href, download = false) {
  const item = el('a', text);
  item.href = href;
  if (download) item.download = '';
  return item;
}

function syncProfiles() {
  const selector = byId('profile');
  const sources = model.workspace?.profiles.map((profile) => [profile.id, profile.name])
    || Object.entries(model.connections).map(([id, view]) => [id, view.connection.name]);
  selector.replaceChildren(...sources.map(([id, name]) => new Option(name, id)));
  if (!sources.some(([id]) => id === model.selected)) model.selected = sources[0]?.[0] || 'system';
  selector.value = model.selected;
  selector.disabled = !sources.length;
}

async function reloadWorkspace() {
  const overview = await request('/v1/connections');
  model.connections = overview.profiles;
  model.workspace = model.token ? await admin('workspace') : null;
  syncProfiles();
}

function syncAccess() {
  const unlocked = Boolean(model.token);
  byId('unlock').hidden = unlocked;
  byId('lock').hidden = !unlocked;
  byId('access-state').textContent = unlocked ? 'Controls unlocked for this tab' : 'Read-only';
}

async function save(doc, payload) {
  const result = await admin('save', {document: doc.id, revision: doc.revision, ...payload});
  result.affected_profiles.forEach((id) => model.dirty.add(id));
  await reloadWorkspace();
  await renderPage();
  report(result.message);
}

async function serviceAction(profile, action, confirmStop = true, refresh = true) {
  if (action === 'stop' && confirmStop && !window.confirm(`Stop collection for ${profile.name}?`)) return;
  const result = await admin('action', {profile: profile.id, action});
  if (action === 'restart' || action === 'start') model.dirty.delete(profile.id);
  if (refresh) {
    await reloadWorkspace();
    await renderPage();
    report(result.message);
  }
}

function buildActions() {
  const area = byId('page-actions');
  area.replaceChildren();
  if (!model.workspace) return;
  const profile = current();
  if (model.page === 'targets' && profile) area.append(button('Add target', () => editTarget(null, profile), 'primary'));
  if (model.page === 'diagnostics' && profile) {
    const speed = button('Request speed test', async () => {
      const result = await admin('action', {profile: profile.id, action: 'speed'});
      await renderPage();
      report(result.message);
    });
    speed.disabled = !profile.speed_configured;
    area.append(speed);
  }
  const changed = model.workspace.profiles.filter((profile) => model.dirty.has(profile.id) && profile.service.available);
  if (changed.length) {
    area.append(button(`Restart changed collectors (${changed.length})`, async () => {
      for (const profile of changed) await serviceAction(profile, 'restart', false, false);
      await reloadWorkspace();
      await renderPage();
      report('Collector restart requests sent. Check Collector services for current state.');
    }));
  }
}

async function renderPage() {
  const ticket = ++model.render;
  const [title, summary] = pageNames[model.page];
  byId('breadcrumb').textContent = `Sentry / ${title}`;
  byId('page-title').textContent = title;
  byId('page-summary').textContent = summary;
  document.querySelectorAll('nav [data-page]').forEach((item) => {
    if (item.dataset.page === model.page) item.setAttribute('aria-current', 'page');
    else item.removeAttribute('aria-current');
  });
  byId('view').replaceChildren(el('p', 'Loading…', 'empty'));
  buildActions();
  const layout = await views[model.page]();
  if (ticket === model.render) byId('view').replaceChildren(...layout);
}

const locked = () => panel('Controls locked', el('p', 'Enter the local admin token in the Actions pane to change settings.', 'muted'));

async function overview() {
  const overview = await request('/v1/connections');
  model.connections = overview.profiles;
  syncProfiles();
  const paths = (await request('/v1/paths')).targets;
  const connectionRows = Object.entries(model.connections).map(([key, item]) => [
    item.connection.name, key, tag(item.status), item.connection.ipv4?.join(', ') || '—', date(item.last_sample_at),
  ]);
  const pathRows = paths.map((target) => [target.label, tag(target.state), Object.entries(target.paths).map(([id, path]) =>
    `${id}: ${human(path.result)}${path.route?.next_hop ? ` via ${path.route.next_hop}` : ''}`).join(' · ')]);
  return [panel('Connections', table(['Profile', 'Interface', 'Status', 'IPv4', 'Last observation'], connectionRows)),
          panel('Target paths', table(['Target', 'Reachability', 'Observed paths'], pathRows))];
}

async function targets() {
  const profile = current();
  if (!profile) return [locked()];
  const rows = profile.targets.map((target) => {
    const edit = button(target.label || target.name, () => editTarget(target, profile), 'link');
    edit.className = 'link';
    return [edit, target.ping || target.url, human(target.role), `${target.interval_s}s`,
            target.incident_on_failure === false ? 'Status only' : 'Open incident',
            model.workspace.documents.find((doc) => doc.id === target.document)?.name];
  });
  return [panel(profile.name, table(['Target', 'Address or URL', 'Role', 'Every', 'On failure', 'Source'], rows))];
}

async function editTarget(target, profile) {
  const documentChoices = model.workspace.documents.filter((doc) => doc.profiles.includes(profile.id));
  const doc = await docFor(target?.document || profile.id);
  const raw = target && doc.values.endpoints.find((item) => item.name === target.name);
  const form = el('form');
  form.append(fields([
    field('Save in', 'document', doc.id, {choices: documentChoices.map((item) => [item.id, `${item.name}${item.kind === 'inventory' ? ' · shared' : ''}`])}),
    field('Target ID', 'target_name', raw?.name, {required: true, placeholder: 'mail_server'}),
    field('Display label', 'label', raw?.label),
    field('Role', 'role', raw?.role || 'host', {choices: [['host','Host'], ['service','Service'], ['gateway','Gateway'], ['uplink','Uplink']]}),
    field('Check type', 'type', raw?.url ? 'url' : 'ping', {choices: [['ping','Ping'], ['url','HTTP/HTTPS']]}),
    field('IP, DNS name, or URL', 'address', raw?.ping || raw?.url, {required: true}),
    field('Interval in seconds', 'interval_s', raw?.interval_s, {type: 'number', min: 1, placeholder: 'Profile default'}),
    field('Expected HTTP status', 'expected_status', raw?.expected_status, {type:'number', min:200, max:599, placeholder: '200'}),
    field('Expected body', 'expected_body', raw?.expected_body),
    field('Hourly application URL', 'hourly_url', raw?.hourly_url),
    field('Expected hourly body', 'hourly_expected_body', raw?.hourly_expected_body),
    field('Open incident on failure', 'incident', raw?.incident_on_failure !== false, {type: 'checkbox'}),
  ]));
  if (target) {
    form.elements.document.disabled = true;
    form.elements.target_name.readOnly = true;
  }
  const choices = [submit('Save target'), button('Cancel', renderPage)];
  if (target) choices.push(button('Remove target', async () => {
    if (window.confirm(`Remove ${target.label || target.name} from ${doc.id}?`)) {
      await save(doc, {operation: 'remove-target', original_name: target.name});
    }
  }, 'danger'));
  form.append(actions(...choices));
  formAction(form, async (controls) => {
    const proposed = {name: controls.target_name.value.trim(), role: controls.role.value,
                      incident_on_failure: controls.incident.checked, [controls.type.value]: controls.address.value.trim()};
    for (const name of ['label','hourly_url','hourly_expected_body']) if (controls[name].value) proposed[name] = controls[name].value;
    if (controls.interval_s.value) proposed.interval_s = Number(controls.interval_s.value);
    if (controls.type.value === 'url') {
      if (controls.expected_status.value) proposed.expected_status = Number(controls.expected_status.value);
      if (controls.expected_body.value) proposed.expected_body = controls.expected_body.value;
    }
    const owner = controls.document.value === doc.id ? doc : await docFor(controls.document.value);
    await save(owner, {operation: 'target', original_name: target?.name ?? null, target: proposed});
  });
  const content = byId('view');
  content.querySelector('.editor')?.remove();
  const editor = panel(target ? 'Edit target' : 'Add monitored target', form);
  editor.classList.add('editor');
  content.append(editor);
  form.elements.target_name.focus();
}

function fieldset(legend, inputs) {
  const group = el('fieldset', null, 'settings-group');
  group.append(el('legend', legend), fields(inputs));
  return group;
}

async function settings() {
  const profile = current();
  if (!profile) return [locked()];
  const doc = await docFor(profile.id);
  const raw = doc.values;
  const form = el('form');
  const measures = [
    ['Collector interval (s)', 'interval_s', 5, 1, 60], ['Probe timeout (s)', 'probe_timeout_s', 1, .05, 5, 'any'],
    ['Latency trigger (ms)', 'latency_threshold_ms', 250, 1, 60000, 'any'], ['Retention (days)', 'raw_retention_days', 7, 1, 30],
    ['Failed checks to open', 'failure_confirmations', 2, 1, 10], ['Passed checks to recover', 'recovery_confirmations', 2, 1, 10],
    ['Hourly diagnostic period (s)', 'hourly_interval_s', 3600, 60, 86400], ['Daily baseline start hour', 'baseline_hour', 3, 0, 23],
    ['Baseline window (minutes)', 'baseline_window_min', 30, 10, 60], ['Baseline minimum coverage', 'baseline_min_coverage', .8, .5, 1, 'any'],
  ];
  const speed = raw.speed || {};
  const speedMeasures = [
    ['Payload bytes', 'bytes', 2097152, 65536, 4194304], ['Deadline (s)', 'timeout_s', 8, 1, 30, 'any'],
    ['Low-speed threshold (Mbps)', 'min_mbps', 10, .01, 10000, 'any'], ['Cooldown (s)', 'cooldown_s', 300, 30, 3600],
    ['Attempts per 24 hours', 'max_tests_per_day', 12, 1, 24], ['Low-speed confirmations', 'confirmations', 2, 2, 10],
  ];
  const numeric = ([label, key, fallback, min, max, step = 1], values, prefix = '') =>
    field(label, prefix + key, values[key] ?? fallback, {type: 'number', min, max, step, required: true});
  form.append(
    fieldset('Connection', [field('Display name', 'connection_name', raw.connection_name || profile.name, {required:true}),
                            field('DNS server IPv4', 'dns_server', raw.dns_server),
                            field('Record Wi-Fi network name', 'record_ssid', raw.record_ssid, {type:'checkbox'})]),
    fieldset('Collection and baseline', measures.map((item) => numeric(item, raw))),
    fieldset('Optional speed peer', [field('Peer URL', 'peer_url', speed.url, {wide:true, placeholder:'Leave blank to disable'}),
                                     ...speedMeasures.map((item) => numeric(item, speed, 'speed_')),
                                     field('Automatic latency-triggered tests', 'speed_automatic', speed.automatic !== false, {type:'checkbox'}),
                                     field('Hourly speed test', 'hourly_speed', raw.hourly_speed, {type:'checkbox'}),
                                     field('Daily baseline speed test', 'baseline_speed', raw.baseline_speed, {type:'checkbox'})]),
    actions(submit('Save profile settings')),
  );
  formAction(form, async (controls) => {
    const values = {connection_name: controls.connection_name.value.trim(), dns_server: controls.dns_server.value.trim() || null,
                    record_ssid: controls.record_ssid.checked};
    for (const [, name] of measures) values[name] = Number(controls[name].value);
    const url = controls.peer_url.value.trim();
    values.speed = url ? {url, automatic: controls.speed_automatic.checked} : null;
    for (const [, name] of speedMeasures) if (url) values.speed[name] = Number(controls[`speed_${name}`].value);
    values.hourly_speed = Boolean(url && controls.hourly_speed.checked);
    values.baseline_speed = Boolean(url && controls.baseline_speed.checked);
    await save(doc, {operation: 'settings', values});
  });
  return [panel(profile.name, form)];
}

async function diagnostics() {
  const [periodic, history, speed] = await Promise.all([read('diagnostics?limit=12'), read('baseline-status'), read('speed?limit=8')]);
  const latest = periodic.diagnostics.map((item) => [date(item.started_at), human(item.kind),
    item.completed_at ? tag(item.measurements?.state || 'complete') : tag('pending'),
    Object.entries(item.measurements?.program_checks || {}).map(([name, check]) => `${name}: ${human(check.result)}`).join(' · ') || '—']);
  const base = history.recent.map((item) => [human(item.measurements?.kind || item.kind),
    date(item.measurements?.from), date(item.measurements?.through), tag(item.measurements?.state || 'pending'),
    item.measurements?.expected_rounds ? `${item.measurements.rounds}/${item.measurements.expected_rounds}` : '—']);
  const checks = speed.tests.map((item) => [date(item.completed_at || item.started_at), human(item.kind),
    tag(item.measurements?.speed?.result || 'pending'), metric(item.measurements?.speed?.mbps, 'Mbps')]);
  const baselinePanel = panel('Baseline windows', table(['Type', 'From', 'Through', 'Status', 'Rounds'], base));
  if (history.queued) baselinePanel.insertBefore(el('p', `Queued until ${date(new Date(history.queued.end * 1000))}`, 'muted'), baselinePanel.children[1]);
  if (current()) {
    const form = el('form');
    form.append(fields([field('Window (minutes)', 'minutes', 30, {type:'number', min:10, max:60, required:true}),
                        field('Start a new window now', 'fresh', false, {type:'checkbox'}),
                        field('Include one speed test', 'speed', false, {type:'checkbox'})]), actions(submit('Request baseline')));
    form.elements.speed.disabled = !current().speed_configured;
    formAction(form, async (controls) => {
      const result = await admin('action', {profile: model.selected, action: 'baseline', minutes: Number(controls.minutes.value),
                                            fresh: controls.fresh.checked, speed: controls.speed.checked});
      await renderPage();
      report(result.message);
    });
    baselinePanel.insertBefore(form, baselinePanel.children[1]);
  }
  const speedPanel = panel('Speed tests', table(['When', 'Type', 'Result', 'Measured download'], checks));
  const speedText = speed.enabled
    ? `${speed.peer} · ${speed.budget.used}/${speed.budget.limit} attempts in 24h${speed.block_reason ? ` · ${human(speed.block_reason)}` : ''}`
    : 'No speed peer configured for this profile.';
  speedPanel.insertBefore(el('p', speedText, 'muted'), speedPanel.children[1]);
  return [baselinePanel, speedPanel, panel('Recent diagnostics', table(['When', 'Type', 'Status', 'Application checks'], latest))];
}

async function incidents() {
  const [data, gaps] = await Promise.all([read('incidents?limit=50'), read('gaps?limit=20')]);
  const rows = data.incidents.map((incident) => [incident.id, incident.target, tag(incident.status), date(incident.started_at),
    date(incident.ended_at), human(incident.coverage), incident.status === 'closed'
      ? link('Report', `/v1/incidents/${incident.id}/report?${new URLSearchParams({profile:model.selected})}`, true) : '—']);
  return [panel('Incident history', table(['ID', 'Target', 'Status', 'Started', 'Ended', 'Coverage', 'Evidence'], rows)),
          panel('Collection gaps', table(['Last observation', 'Next observation', 'Between samples', 'Reason'],
            gaps.gaps.map((gap) => [date(gap.last_sample_at), date(gap.next_sample_at), metric(gap.between_samples_s, 's'), human(gap.reason)])))];
}

async function services() {
  if (!model.workspace) return [locked()];
  const rows = model.workspace.profiles.map((profile) => [profile.name, profile.service.unit || 'External collector', tag(profile.service.state),
    profile.service.available ? actions(button('Start', () => serviceAction(profile,'start')), button('Stop', () => serviceAction(profile,'stop')),
                                        button('Restart', () => serviceAction(profile,'restart'))) : 'Managed externally']);
  return [panel('Collectors', table(['Connection', 'Service', 'Current state', 'Control'], rows))];
}

async function files() {
  if (!model.workspace) return [locked()];
  const choices = model.workspace.documents.map((item) => [item.id, item.name]);
  const container = panel('Configuration editor');
  const picker = field('Document', 'document', model.selected, {choices});
  const selector = picker.querySelector('select');
  const form = el('form');
  container.append(picker, form);
  async function load() {
    const doc = await docFor(selector.value);
    const label = el('label','TOML settings','field');
    const area = el('textarea');
    area.name = 'text';
    area.value = doc.text;
    area.spellcheck = false;
    label.append(area);
    form.replaceChildren(label, actions(submit('Validate and save')));
    form.onsubmit = (event) => {
      event.preventDefault();
      run(() => save(doc, {operation:'text',text:area.value}));
    };
  }
  selector.addEventListener('change', () => run(load));
  await load();
  return [container];
}

const views = {overview, targets, settings, diagnostics, incidents, services, files};
document.querySelectorAll('nav [data-page]').forEach((item) => item.addEventListener('click', () => run(async () => {
  model.page = item.dataset.page;
  report('');
  await renderPage();
})));
byId('profile').addEventListener('change', () => run(async () => {
  model.selected = byId('profile').value;
  report('');
  await renderPage();
}));
byId('refresh').addEventListener('click', () => run(async () => { await reloadWorkspace(); await renderPage(); }));
formAction(byId('unlock'), async () => {
  model.token = byId('token').value.trim();
  try { await reloadWorkspace(); }
  catch (error) { model.token = ''; throw error; }
  finally { byId('token').value = ''; syncAccess(); }
  await renderPage();
  report('Admin controls unlocked.');
});
byId('lock').addEventListener('click', () => run(async () => {
  model.token = '';
  model.workspace = null;
  syncAccess();
  await renderPage();
  report('Admin controls locked.');
}));
run(async () => { await reloadWorkspace(); await renderPage(); });
