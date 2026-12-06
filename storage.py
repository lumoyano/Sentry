"""SQLite observations, confirmation state, and retained incident reports."""

import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone


SCHEMA = '''
CREATE TABLE IF NOT EXISTS samples (
    id INTEGER PRIMARY KEY, observed_at REAL NOT NULL, payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS samples_time ON samples(observed_at);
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
'''


def utc(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat(timespec='milliseconds').replace('+00:00', 'Z')


def connect(path, read_only=False):
    database = path.resolve().as_uri() + '?mode=ro' if read_only else path
    db = sqlite3.connect(database, timeout=1, uri=read_only)
    db.row_factory = sqlite3.Row
    return db


def initialize(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(connect(path)) as db, db:
        db.executescript(SCHEMA)
        db.execute('DELETE FROM tracking')
        db.execute("UPDATE incidents SET coverage = 'incomplete' WHERE ended_at IS NULL")


def _incident(row):
    end = row['ended_at']
    return {
        'id': row['id'], 'kind': row['kind'], 'target': row['target'],
        'status': 'open' if end is None else 'closed', 'started_at': utc(row['started_at']),
        'ended_at': None if end is None else utc(end), 'coverage': row['coverage'],
        'observed_window_s': None if end is None else round(max(0, end - row['started_at']), 3),
        'opening': json.loads(row['opening']),
        'recovery': json.loads(row['recovery']) if row['recovery'] else None,
    }


def _report(incident):
    lines = [
        f"# Incident {incident['id']} · {incident['target']}", '',
        f"- Type: {incident['kind']}", f"- Start: {incident['started_at']}",
        f"- End: {incident['ended_at']}", f"- Observed window: {incident['observed_window_s']} s",
        f"- Coverage: {incident['coverage']}", '',
        'The window spans sampled transition times. It can include periods without observations.', '',
        '## Evidence', '',
    ]
    for label, evidence in [('Opening', incident['opening']), ('Recovery', incident['recovery'])]:
        for stage in ('first', 'confirmed'):
            reading = evidence[stage]['reading']
            detail = reading.get('reason') or reading['result']
            if 'mbps' in reading:
                detail += f" ({reading['mbps']} Mbps)"
            lines.append(f"- {label}, {stage}, {evidence[stage]['at']} · {detail}")
    confirms = [incident['opening']['confirmed'], incident['recovery']['confirmed']]
    opening, recovery = (evidence.get('checks', {}) for evidence in confirms)
    if opening or recovery:
        times = [evidence.get('checks_at', evidence['at']) for evidence in confirms]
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
                readings.append(detail)
            lines.append(f'| {name} | {readings[0]} | {readings[1]} |')
    return '\n'.join(lines) + '\n'


def track(db, kind, target, at, reading, count_to_open, count_to_close, context=None):
    opened = db.execute(
        'SELECT * FROM incidents WHERE kind=? AND target=? AND ended_at IS NULL', (kind, target),
    ).fetchone()
    direction = 'pass' if opened else 'fail'
    if reading['result'] != direction:
        db.execute('DELETE FROM tracking WHERE kind=? AND target=?', (kind, target))
        if opened and reading['result'] in ('unavailable', 'skipped'):
            db.execute("UPDATE incidents SET coverage='incomplete' WHERE id=?", (opened['id'],))
        return

    candidate = db.execute('SELECT * FROM tracking WHERE kind=? AND target=?', (kind, target)).fetchone()
    evidence = {'at': utc(at), 'reading': reading}
    if context is not None:
        evidence['checks'] = context['checks']
        evidence['checks_at'] = context['observed_at']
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
        db.execute('UPDATE incidents SET ended_at=?, recovery=? WHERE id=?',
                   (max(opened['started_at'], first_at), confirmed, opened['id']))
        row = db.execute('SELECT * FROM incidents WHERE id=?', (opened['id'],)).fetchone()
        db.execute('UPDATE incidents SET report=? WHERE id=?', (_report(_incident(row)), opened['id']))
    else:
        db.execute('INSERT INTO incidents(kind,target,started_at,opening,coverage) VALUES (?,?,?,?,?)',
                   (kind, target, first_at, confirmed, 'periodic' if kind == 'slow_speed' else 'sampled'))


def note_gap(db):
    db.execute("DELETE FROM tracking WHERE kind='unreachable'")
    db.execute("UPDATE incidents SET coverage='incomplete' WHERE kind='unreachable' AND ended_at IS NULL")


def add_sample(db, at, payload, confirmations, recoveries):
    if payload['missed_rounds']:
        note_gap(db)
    context = {'checks': payload['checks'], 'observed_at': utc(at)}
    for name, reading in payload['checks'].items():
        track(db, 'unreachable', name, at, reading, confirmations, recoveries, context)
    db.execute('INSERT INTO samples(observed_at,payload) VALUES (?,?)', (at, json.dumps(payload)))


def monitoring_speed(db):
    return db.execute("SELECT 1 FROM tracking WHERE kind='slow_speed' UNION ALL "
                      "SELECT 1 FROM incidents WHERE kind='slow_speed' AND ended_at IS NULL LIMIT 1").fetchone() is not None


def begin_diagnostic(db, kind, slot, at, run_speed):
    cursor = db.execute('INSERT OR IGNORE INTO diagnostics(kind,slot,started_at,run_speed) VALUES (?,?,?,?)',
                        (kind, slot, at, run_speed))
    return cursor.lastrowid if cursor.rowcount else None


def has_diagnostic(db, kind, slot):
    return db.execute('SELECT 1 FROM diagnostics WHERE kind=? AND slot=?', (kind, slot)).fetchone() is not None


def last_speed(db):
    return db.execute('SELECT MAX(started_at) FROM diagnostics WHERE run_speed=1').fetchone()[0]


def speed_attempts_since(db, since):
    return db.execute('SELECT count(*) FROM diagnostics WHERE run_speed=1 AND started_at>?', (since,)).fetchone()[0]


def finish_diagnostic(db, diagnostic_id, at, payload, speed_confirmations):
    db.execute('UPDATE diagnostics SET completed_at=?, payload=? WHERE id=?',
               (at, json.dumps(payload), diagnostic_id))
    if payload['speed'] is not None:
        track(db, 'slow_speed', 'speed_peer', at, payload['speed'], speed_confirmations, speed_confirmations,
              payload.get('speed_context'))


def prune(db, cutoff):
    db.execute('DELETE FROM samples WHERE id IN '
               '(SELECT id FROM samples WHERE observed_at<? ORDER BY observed_at LIMIT 500)', (cutoff,))
    db.execute("DELETE FROM diagnostics WHERE id IN (SELECT id FROM diagnostics WHERE kind!='baseline' "
               'AND started_at<? ORDER BY started_at LIMIT 500)', (cutoff,))


def _sample(row):
    return {'id': row['id'], 'observed_at': utc(row['observed_at']), **json.loads(row['payload'])}


def samples(db, limit):
    return [_sample(row) for row in db.execute('SELECT * FROM samples ORDER BY id DESC LIMIT ?', (limit,))]


def incidents(db, limit):
    return [_incident(row) for row in db.execute('SELECT * FROM incidents ORDER BY id DESC LIMIT ?', (limit,))]


def status(db, now, stale_seconds, endpoints):
    latest = db.execute('SELECT * FROM samples ORDER BY id DESC LIMIT 1').fetchone()
    sample = _sample(latest) if latest else None
    stale = latest is None or not 0 <= now - latest['observed_at'] < stale_seconds
    open_count = db.execute('SELECT count(*) FROM incidents WHERE ended_at IS NULL').fetchone()[0]
    speed_row = db.execute('SELECT completed_at,payload FROM diagnostics WHERE run_speed=1 '
                           'AND completed_at IS NOT NULL ORDER BY id DESC LIMIT 1').fetchone()
    speed = ({'observed_at': utc(speed_row['completed_at']), **json.loads(speed_row['payload'])['speed']}
             if speed_row else None)
    checks = sample['checks'] if sample else {}
    blank = {'result': 'unavailable', 'reason': 'not_configured', 'latency_ms': None}
    groups = {'gateway': {}, 'uplink': {}, 'service': {}}
    for endpoint in endpoints:
        name = endpoint['name']
        groups[endpoint['role']][name] = checks.get(name, {**blank, 'reason': 'no_observations'})
    return {
        'status': 'stale' if stale else 'flag' if sample['flag'] or open_count or (speed and speed['result'] == 'fail') else 'normal',
        'stale': stale, 'latest': sample, 'open_incidents': open_count,
        'gateway': groups['gateway'] or blank, 'uplink': groups['uplink'] or blank,
        'monitored_services': groups['service'], 'latest_speed': speed,
    }


def diagnostics(db, limit, baseline_only=False):
    query = 'SELECT * FROM diagnostics'
    if baseline_only:
        query += " WHERE kind='baseline'"
    rows = db.execute(query + ' ORDER BY id DESC LIMIT ?', (limit,))
    return [{'id': row['id'], 'kind': row['kind'], 'slot': row['slot'],
             'started_at': utc(row['started_at']),
             'completed_at': utc(row['completed_at']) if row['completed_at'] is not None else None,
             'measurements': json.loads(row['payload']) if row['payload'] else None} for row in rows]
