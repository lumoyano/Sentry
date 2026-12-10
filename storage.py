"""SQLite observations, confirmation state, and retained incident reports."""

import json
import sqlite3
import time
from contextlib import closing
from datetime import datetime, timezone
from target_details import destination_text, evidence_path, route_text


SCHEMA = '''
CREATE TABLE IF NOT EXISTS samples (
    id INTEGER PRIMARY KEY, observed_at REAL NOT NULL, payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS samples_time ON samples(observed_at);
CREATE TABLE IF NOT EXISTS collection_gaps (
    started_at REAL NOT NULL, ended_at REAL NOT NULL, reason TEXT NOT NULL,
    PRIMARY KEY (started_at,ended_at)
);
CREATE INDEX IF NOT EXISTS collection_gaps_end ON collection_gaps(ended_at);
CREATE TABLE IF NOT EXISTS latest_checks (
    name TEXT PRIMARY KEY, observed_at REAL NOT NULL, reading TEXT NOT NULL, configuration_id TEXT
);
CREATE TABLE IF NOT EXISTS diagnostics (
    id INTEGER PRIMARY KEY, kind TEXT NOT NULL, slot TEXT NOT NULL,
    started_at REAL NOT NULL, run_speed INTEGER NOT NULL, completed_at REAL, payload TEXT,
    UNIQUE (kind, slot)
);
CREATE INDEX IF NOT EXISTS diagnostics_time ON diagnostics(started_at);
CREATE INDEX IF NOT EXISTS speed_attempts_time ON diagnostics(started_at) WHERE run_speed=1;
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY, kind TEXT NOT NULL, target TEXT NOT NULL,
    started_at REAL NOT NULL, ended_at REAL, opening TEXT NOT NULL, recovery TEXT,
    coverage TEXT NOT NULL, report TEXT
);
CREATE TABLE IF NOT EXISTS tracking (
    kind TEXT NOT NULL, target TEXT NOT NULL, direction TEXT NOT NULL,
    count INTEGER NOT NULL, first_at REAL NOT NULL, first_evidence TEXT NOT NULL,
    PRIMARY KEY (kind, target)
);
CREATE UNIQUE INDEX IF NOT EXISTS one_open_incident ON incidents(kind, target)
    WHERE ended_at IS NULL;
CREATE INDEX IF NOT EXISTS incidents_started ON incidents(started_at);
CREATE INDEX IF NOT EXISTS incidents_ended ON incidents(ended_at);
'''


def utc(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat(timespec='milliseconds').replace('+00:00', 'Z')


def connect(path, read_only=False):
    database = path.resolve().as_uri() + '?mode=ro' if read_only else path
    db = sqlite3.connect(database, timeout=1, uri=read_only)
    db.row_factory = sqlite3.Row
    return db


def initialize(path, exempt_targets=(), interval=5, active_targets=None, *,
               hourly_targets=None, disabled_targets=(), speed_enabled=True):
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(connect(path)) as db, db:
        db.executescript(SCHEMA)
        if db.execute('PRAGMA user_version').fetchone()[0] < 1:
            db.execute('INSERT OR IGNORE INTO collection_gaps SELECT previous,observed_at,? FROM '
                       '(SELECT observed_at,lag(observed_at) OVER (ORDER BY id) AS previous FROM samples) '
                       'WHERE observed_at-previous>?', ('historical_sample_gap', interval * 1.5))
            db.execute('PRAGMA user_version=1')
        db.execute('DELETE FROM tracking')
        db.execute('DELETE FROM latest_checks')
        db.execute("UPDATE diagnostics SET kind=kind || '_interrupted', slot=slot || ':' || id "
                   "WHERE kind IN ('baseline','baseline_snapshot') AND completed_at IS NULL")
        _interrupt_scheduled_diagnostics(db)
        db.execute("UPDATE incidents SET coverage = 'incomplete' WHERE ended_at IS NULL")
        if not speed_enabled:
            db.execute("UPDATE incidents SET ended_at=max(started_at,?),recovery=? WHERE kind='slow_speed' "
                       "AND ended_at IS NULL", (time.time(), json.dumps({'closure_reason': 'check_disabled'})))
        if exempt_targets or active_targets is not None or hourly_targets is not None:
            active = db.execute("SELECT * FROM incidents WHERE kind IN ('unreachable','hourly_http') "
                                "AND ended_at IS NULL").fetchall()
            for row in active:
                configured = hourly_targets if row['kind'] == 'hourly_http' else active_targets
                if row['target'] in exempt_targets:
                    reason = 'incident_policy_disabled'
                elif configured is not None and row['target'] not in configured:
                    reason = 'check_disabled' if row['target'] in disabled_targets else 'target_removed'
                else:
                    continue
                _close(db, row['id'], max(row['started_at'], time.time()), json.dumps({'closure_reason': reason}))


def _incident(row, db=None):
    end = row['ended_at']
    opening = json.loads(row['opening'])
    recovery = json.loads(row['recovery']) if row['recovery'] else None
    closure_reason = recovery.get('closure_reason') if recovery else None
    if closure_reason:
        recovery = None
    bounds = None
    if end is not None and recovery and row['coverage'] == 'sampled':
        last_pass = opening['first'].get('previous_at')
        last_fail = recovery['first'].get('previous_at')
        if last_pass is not None and last_fail is not None and last_pass <= row['started_at'] <= last_fail <= end:
            bounds = {'min_s': round(last_fail - row['started_at'], 3), 'max_s': round(end - last_pass, 3)}
    incident = {
        'id': row['id'], 'kind': row['kind'], 'target': row['target'],
        'status': 'open' if end is None else 'closed', 'started_at': utc(row['started_at']),
        'ended_at': None if end is None else utc(end), 'coverage': row['coverage'],
        'observed_window_s': None if end is None or closure_reason else round(max(0, end - row['started_at']), 3),
        'opening_path': evidence_path(opening), 'recovery_path': evidence_path(recovery),
        'duration_bounds': bounds, 'opening': opening, 'recovery': recovery, 'closure_reason': closure_reason,
    }
    if db is not None:
        incident['collection_gaps'] = [
            _gap(gap) for gap in db.execute('SELECT * FROM collection_gaps WHERE ended_at>? AND started_at<? '
                                          'ORDER BY started_at LIMIT 30', (row['started_at'], end if end is not None else time.time()))
        ]
        if incident['collection_gaps']:
            incident['duration_bounds'] = None
    return incident


def _report(incident):
    lines = [
        f"# Incident {incident['id']} · {incident['target']}", '',
        f"- Type: {incident['kind']}", f"- Start: {incident['started_at']}",
        f"- {'Policy changed at' if incident['closure_reason'] else 'End'}: {incident['ended_at']}",
        f"- Coverage: {incident['coverage']}",
    ]
    opening_path = incident.get('opening_path') or evidence_path(incident.get('opening'))
    recovery_path = incident.get('recovery_path') or evidence_path(incident.get('recovery'))
    if destination := destination_text(opening_path or {}):
        lines.append(f'- Opening destination: {destination}')
    for label, path in (('Opening', opening_path), ('Recovery', recovery_path)):
        if path and path['route']:
            lines.append(f"- {label} path ({path['observation']} observation at {path['observed_at']}): {route_text(path['route'])}")
    if incident['closure_reason']:
        reason = {'target_removed': 'this target was removed from the configuration',
                  'check_disabled': 'this check was disabled'}.get(incident['closure_reason'],
                                                                  'incident tracking was disabled for this target')
        lines.append(f'- Closed because {reason}. Recovery time is unknown.')
    elif incident['coverage'] == 'incomplete' or incident.get('collection_gaps'):
        lines.append('- Evidence span includes an observation gap. Outage duration is unknown.')
    else:
        lines.append(f"- Sampled window: {incident['observed_window_s']} s")
    if (bounds := incident['duration_bounds']) and not incident.get('collection_gaps'):
        lines.append(f"- Outage duration between adjacent checks: {bounds['min_s']}–{bounds['max_s']} s")
    else:
        lines.append('- Outage duration range: unavailable from the recorded observations')
    if not incident['closure_reason']:
        lines.extend(['', 'Start and end are the first failed and first recovered observations that were confirmed.',
                      'The actual changes can fall between polls. A sampled window can span observation gaps.'])
    if gaps := incident.get('collection_gaps'):
        lines.extend(['', '## Collection gaps', '', 'Sentry has no observations between these samples.'])
        for gap in gaps:
            lines.append(f"- {gap['last_sample_at']} to {gap['next_sample_at']} · {gap['reason']}")
    lines.extend(['', '## Evidence', ''])
    for label, evidence in [('Opening', incident['opening']), ('Recovery', incident['recovery'])]:
        if evidence is None:
            continue
        for stage in ('first', 'confirmed'):
            reading = evidence[stage]['reading']
            detail = reading.get('reason') or reading['result']
            if 'mbps' in reading:
                detail += f" ({reading['mbps']} Mbps)"
            lines.append(f"- {label}, {stage}, {evidence[stage]['at']} · {detail}")
    confirms = [incident['opening']['confirmed'], (incident['recovery'] or {}).get('confirmed', {})]
    opening, recovery = (evidence.get('checks', {}) for evidence in confirms)
    if opening or recovery:
        times = [evidence.get('checks_at', evidence.get('at', 'unavailable')) for evidence in confirms]
        lines.extend(['', '## Checks alongside the confirming observations', '',
                      f'Opening checks at {times[0]}. Recovery checks at {times[1]}.', '',
                      '| Target | At opening | At recovery |', '| --- | --- | --- |'])
        for name in dict.fromkeys([*opening, *recovery]):
            readings = []
            for checks in (opening, recovery):
                check = checks.get(name)
                detail = check['result'] if check else 'No sample'
                if check and check.get('reason'):
                    detail += f" ({check['reason']})"
                if check and check.get('last_seen_at'):
                    detail += f" · last seen {check['last_seen_at']}"
                readings.append(detail)
            lines.append(f'| {name} | {readings[0]} | {readings[1]} |')
    return '\n'.join(lines) + '\n'


def _close(db, incident_id, at, recovery):
    db.execute('UPDATE incidents SET ended_at=?, recovery=? WHERE id=?', (at, recovery, incident_id))
    row = db.execute('SELECT * FROM incidents WHERE id=?', (incident_id,)).fetchone()
    db.execute('UPDATE incidents SET report=? WHERE id=?', (_report(_incident(row, db)), incident_id))


def track(db, kind, target, at, reading, count_to_open, count_to_close, context=None, previous=None):
    opened = db.execute(
        'SELECT * FROM incidents WHERE kind=? AND target=? AND ended_at IS NULL', (kind, target),
    ).fetchone()
    direction = 'pass' if opened else 'fail'
    if reading['result'] != direction:
        interrupted = db.execute('DELETE FROM tracking WHERE kind=? AND target=?', (kind, target)).rowcount
        if opened and reading['result'] in ('unavailable', 'skipped'):
            db.execute("UPDATE incidents SET coverage='incomplete' WHERE id=?", (opened['id'],))
        elif opened and interrupted and opened['coverage'] == 'sampled':
            db.execute("UPDATE incidents SET coverage='intermittent' WHERE id=?", (opened['id'],))
        return

    candidate = db.execute('SELECT * FROM tracking WHERE kind=? AND target=?', (kind, target)).fetchone()
    evidence = {'at': utc(at), 'reading': reading}
    if context is not None:
        evidence['checks'] = context['checks']
        evidence['checks_at'] = context['observed_at']
    opposite = 'fail' if direction == 'pass' else 'pass'
    if previous and previous[1]['result'] == opposite:
        evidence['previous_at'] = previous[0]
    count = candidate['count'] + 1 if candidate else 1
    first_at = candidate['first_at'] if candidate else at
    first_evidence = json.loads(candidate['first_evidence']) if candidate else evidence
    if count < (count_to_close if opened else count_to_open):
        db.execute('INSERT OR REPLACE INTO tracking VALUES (?, ?, ?, ?, ?, ?)',
                   (kind, target, direction, count, first_at, json.dumps(first_evidence)))
        return
    confirmed = json.dumps({'first': first_evidence, 'confirmed': evidence})
    db.execute('DELETE FROM tracking WHERE kind=? AND target=?', (kind, target))
    if opened:
        _close(db, opened['id'], max(opened['started_at'], first_at), confirmed)
    else:
        db.execute('INSERT INTO incidents(kind,target,started_at,opening,coverage) VALUES (?,?,?,?,?)',
                   (kind, target, first_at, confirmed, 'sampled' if kind == 'unreachable' else 'periodic'))


def note_gap(db):
    db.execute("DELETE FROM tracking WHERE kind='unreachable'")
    db.execute("UPDATE incidents SET coverage='incomplete' WHERE kind='unreachable' AND ended_at IS NULL")


def _latest_checks(db, configuration_id):
    return {row['name']: (row['observed_at'], json.loads(row['reading'])) for row in db.execute(
        'SELECT name,observed_at,reading FROM latest_checks WHERE configuration_id IS ?', (configuration_id,),
    )}


def attention(reading):
    return reading.get('incident_on_failure', True) and reading['result'] in ('fail', 'unavailable')


def add_sample(db, at, payload, confirmations, recoveries, intervals=None, *, cadence=5, starting=False):
    intervals = intervals or {}
    last = db.execute('SELECT observed_at FROM samples ORDER BY id DESC LIMIT 1').fetchone()
    gap = last and at - last['observed_at'] > cadence * 1.5
    if gap:
        db.execute('INSERT OR IGNORE INTO collection_gaps VALUES (?,?,?)',
                   (last['observed_at'], at, 'collector_restart' if starting else 'missed_samples'))
    if payload['missed_rounds'] or gap:
        note_gap(db)
    configuration_id = payload.get('configuration_id')
    prior = _latest_checks(db, configuration_id)
    context = {'checks': {**{name: {**reading, 'last_seen_at': utc(when)} for name, (when, reading) in prior.items()},
                          **payload['checks']}, 'observed_at': utc(at)}
    for name, reading in payload['checks'].items():
        if not reading.get('incident_on_failure', True):
            continue
        previous = prior.get(name)
        if previous and (payload['missed_rounds'] or gap or not 0 < at - previous[0] <= 1.5 * intervals.get(name, 5)):
            previous = None
        track(db, 'unreachable', name, at, reading, confirmations, recoveries, context, previous)
    db.executemany('INSERT OR REPLACE INTO latest_checks VALUES (?,?,?,?)',
                   [(name, at, json.dumps(reading), configuration_id) for name, reading in payload['checks'].items()])
    sample = {**payload, 'flag': any(attention(reading) for reading in payload['checks'].values())}
    db.execute('INSERT INTO samples(observed_at,payload) VALUES (?,?)', (at, json.dumps(sample)))


def monitoring_speed(db):
    return db.execute("SELECT 1 FROM tracking WHERE kind='slow_speed' UNION ALL "
                      "SELECT 1 FROM incidents WHERE kind='slow_speed' AND ended_at IS NULL LIMIT 1").fetchone() is not None


def begin_diagnostic(db, kind, slot, at, run_speed):
    cursor = db.execute('INSERT OR IGNORE INTO diagnostics(kind,slot,started_at,run_speed) VALUES (?,?,?,?)',
                        (kind, slot, at, run_speed))
    return cursor.lastrowid if cursor.rowcount else None


def has_diagnostic(db, kind, slot):
    return db.execute('SELECT 1 FROM diagnostics WHERE kind=? AND slot=?', (kind, slot)).fetchone() is not None


def _interrupt_scheduled_diagnostics(db, *, include_hourly=True):
    # Keep slot IDs so resuming Sentry cannot repeat an interrupted scheduled transfer.
    payload = json.dumps({'speed': None, 'speed_skip_reason': 'collector_interrupted'})
    db.execute("UPDATE diagnostics SET completed_at=?,payload=? WHERE completed_at IS NULL "
               "AND (kind IN ('hourly_speed','daily_speed') OR (? AND kind='hourly'))",
               (time.time(), payload, include_hourly))


def abort_diagnostics(db):
    _interrupt_scheduled_diagnostics(db, include_hourly=False)
    db.execute("UPDATE diagnostics SET kind=kind || '_aborted', slot=slot || ':' || id "
               "WHERE completed_at IS NULL AND kind NOT GLOB '*_aborted' AND kind NOT GLOB '*_interrupted'")


def last_speed(db):
    return db.execute('SELECT MAX(started_at) FROM diagnostics WHERE run_speed=1').fetchone()[0]


def speed_attempts_since(db, since):
    return db.execute('SELECT count(*) FROM diagnostics WHERE run_speed=1 AND started_at>?', (since,)).fetchone()[0]


def finish_diagnostic(db, diagnostic_id, at, payload, speed_confirmations, *, hourly_policy=None):
    db.execute('UPDATE diagnostics SET completed_at=?, payload=? WHERE id=?',
               (at, json.dumps(payload), diagnostic_id))
    if payload['speed'] is not None and payload.get('kind') != 'daily':
        track(db, 'slow_speed', 'speed_peer', at, payload['speed'], speed_confirmations, speed_confirmations,
              payload.get('speed_context'))
    if hourly_policy and (checks := payload.get('program_checks')):
        current = db.execute('SELECT kind,slot,started_at FROM diagnostics WHERE id=?', (diagnostic_id,)).fetchone()
        if current['kind'] != 'hourly':
            return
        previous = db.execute("SELECT slot FROM diagnostics WHERE kind='hourly' AND completed_at IS NOT NULL "
                              "AND id<? ORDER BY id DESC LIMIT 1", (diagnostic_id,)).fetchone()
        if previous is None or int(current['slot']) != int(previous['slot']) + 1:
            db.execute("DELETE FROM tracking WHERE kind='hourly_http'")
            db.execute("UPDATE incidents SET coverage='incomplete' WHERE kind='hourly_http' AND ended_at IS NULL")
        for name, reading in checks.items():
            if reading.get('incident_on_failure', True):
                observed = current['started_at']
                track(db, 'hourly_http', name, observed, reading, *hourly_policy,
                      context={'checks': checks, 'observed_at': utc(observed)})


def prune(db, cutoff):
    db.execute('DELETE FROM samples WHERE id IN '
               '(SELECT id FROM samples WHERE observed_at<? ORDER BY observed_at LIMIT 500)', (cutoff,))
    db.execute("DELETE FROM diagnostics WHERE id IN (SELECT id FROM diagnostics WHERE kind NOT IN ('baseline','baseline_snapshot') "
               'AND started_at<? ORDER BY started_at LIMIT 500)', (cutoff,))


def _sample(row):
    return {'id': row['id'], 'observed_at': utc(row['observed_at']), **json.loads(row['payload'])}


def samples(db, limit):
    return [_sample(row) for row in db.execute('SELECT * FROM samples ORDER BY id DESC LIMIT ?', (limit,))]


def incidents(db, limit):
    return [_incident(row, db) for row in db.execute('SELECT * FROM incidents ORDER BY id DESC LIMIT ?', (limit,))]


def _gap(row):
    return {'last_sample_at': utc(row['started_at']), 'next_sample_at': utc(row['ended_at']),
            'between_samples_s': round(row['ended_at'] - row['started_at'], 3), 'reason': row['reason']}


def gaps(db, limit):
    return [_gap(row) for row in db.execute('SELECT * FROM collection_gaps ORDER BY ended_at DESC LIMIT ?', (limit,))]


def latest_sample_time(db):
    row = db.execute('SELECT observed_at FROM samples ORDER BY id DESC LIMIT 1').fetchone()
    return row['observed_at'] if row else None


def incident_report(db, identifier):
    row = db.execute('SELECT * FROM incidents WHERE id=?', (identifier,)).fetchone()
    return _incident(row, db) if row else None


def status(db, now, stale_seconds, endpoints, configuration_id=None):
    latest = db.execute('SELECT * FROM samples ORDER BY id DESC LIMIT 1').fetchone()
    sample = _sample(latest) if latest else None
    stale = latest is None or not 0 <= now - latest['observed_at'] < stale_seconds
    open_count = db.execute('SELECT count(*) FROM incidents WHERE ended_at IS NULL').fetchone()[0]
    speed_row = db.execute('SELECT completed_at,payload FROM diagnostics WHERE run_speed=1 '
                           "AND completed_at IS NOT NULL AND json_type(payload,'$.speed')='object' ORDER BY id DESC LIMIT 1").fetchone()
    speed = ({'observed_at': utc(speed_row['completed_at']), **json.loads(speed_row['payload'])['speed']}
             if speed_row else None)
    checks = sample['checks'] if sample else {}
    dated = _latest_checks(db, configuration_id)
    blank = {'result': 'unavailable', 'reason': 'not_configured', 'latency_ms': None}
    groups = {'gateway': {}, 'uplink': {}, 'service': {}, 'host': {}}
    for endpoint in endpoints:
        name = endpoint['name']
        when, reading = dated.get(name, (latest['observed_at'], checks[name]) if latest and name in checks else (None, None))
        interval = endpoint.get('interval_s', stale_seconds / 3)
        groups[endpoint['role']][name] = {
            **(reading if reading is not None else {**blank, 'reason': 'no_observations'}),
            'label': endpoint.get('label', name), 'incident_on_failure': endpoint.get('incident_on_failure', True),
            'observed_at': utc(when) if when is not None else None,
            'stale': when is None or not 0 <= now - when < interval * 3,
            'interval_s': interval,
        }
    flagged = any(not reading['stale'] and attention(reading)
                  for group in groups.values() for reading in group.values())
    return {
        'status': 'stale' if stale else 'flag' if sample['flag'] or flagged or open_count or (speed and speed['result'] == 'fail') else 'normal',
        'stale': stale, 'latest': sample, 'open_incidents': open_count,
        'gateway': groups['gateway'] or blank, 'uplink': groups['uplink'] or blank,
        'monitored_services': groups['service'], 'monitored_hosts': groups['host'], 'latest_speed': speed,
    }


def diagnostics(db, limit, baseline_only=False, speed_only=False):
    query = 'SELECT * FROM diagnostics'
    if baseline_only:
        query += " WHERE kind='baseline'"
    elif speed_only:
        query += ' WHERE run_speed=1'
    rows = db.execute(query + ' ORDER BY id DESC LIMIT ?', (limit,))
    return [{'id': row['id'], 'kind': row['kind'], 'slot': row['slot'],
             'started_at': utc(row['started_at']),
             'completed_at': utc(row['completed_at']) if row['completed_at'] is not None else None,
             'measurements': json.loads(row['payload']) if row['payload'] else None} for row in rows]
