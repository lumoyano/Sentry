"""Bounded, read-only dashboard queries over the existing collector records."""

import json
import math
import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from functools import partial

import storage
from target_details import display_destination


DAY = 86400
MAX_RANGE = 366 * DAY
MAX_SAMPLES = 20_000
MAX_POINTS = 4_800


@dataclass(frozen=True)
class HistoryQuery:
    start: float
    end: float
    target: str
    limit: int
    before: tuple[float, str, int]

    @classmethod
    def parse(cls, parameters, now):
        if set(parameters) - {'profile', 'from', 'to', 'target', 'limit', 'before'} or any(
                len(values) != 1 for values in parameters.values()):
            raise ValueError('Invalid dashboard query parameters')
        end = int(parameters.get('to', [int(now * 1000)])[0]) / 1000
        start = int(parameters.get('from', [int((end - DAY) * 1000)])[0]) / 1000
        if not 0 <= start < end <= 253402300799 or end - start > MAX_RANGE:
            raise ValueError('Choose a time range of up to 366 days in Unix milliseconds')
        target = parameters.get('target', ['*'])[0]
        limit = int(parameters.get('limit', ['100'])[0])
        if not 1 <= limit <= 200 or not re.fullmatch(r'\*|[0-9A-Za-z_-]{1,40}', target):
            raise ValueError('Invalid dashboard target or row limit')
        before = end, '', 0
        if 'before' in parameters:
            timestamp, source, identifier = parameters['before'][0].split(',')
            before = float(timestamp), source, int(identifier)
            if (not 0 <= before[0] < end or source not in ('diagnostic', 'gap', 'incident')
                    or not 1 <= before[2] < 2**63):
                raise ValueError('Invalid dashboard history cursor')
        return cls(start, end, target, limit, before)


def profiles(overview, configured, roles):
    rows = []
    for key, status in overview.items():
        role = roles.get(key)
        rows.append({'id': key, 'label': status['connection']['name'], 'role': role or 'sentry',
                     'state': 'idle' if role in ('admin', 'portable') else 'stale' if status['stale'] else status['status'],
                     'last_seen': status['last_sample_at'], 'interval_s': configured[key]['interval_s']})
    return {'rows': sorted(rows, key=lambda row: (row['role'] != 'sentry', row['id']))}


def targets(settings, status):
    rows = []
    for endpoint in settings['endpoints']:
        name = endpoint['name']
        readings = {'host': 'monitored_hosts', 'service': 'monitored_services'}
        role = endpoint['role']
        reading = status.get(readings.get(role, role), {}).get(name, {})
        hourly = endpoint.get('hourly_url')
        rows.append({'id': name, 'label': endpoint.get('label', name), 'role': role,
                     'destination': display_destination(endpoint.get('ping') or endpoint['url']),
                     'state': 'stale' if reading.get('stale', True) else reading['result'],
                     'last_seen': reading.get('observed_at'), 'reason': reading.get('reason'),
                     'latency_ms': reading.get('latency_ms'), 'interval_s': endpoint.get('interval_s', settings['interval_s']),
                     'hourly': display_destination(hourly) if hourly else None,
                     'incidents': 'On' if endpoint.get('incident_on_failure', True) else 'Off'})
    return {'rows': rows}


def metrics(db, query, settings):
    source = db.execute('SELECT observed_at,payload FROM samples WHERE observed_at>=? AND observed_at<? '
                        'ORDER BY observed_at DESC,id DESC LIMIT ?', (query.start, query.end, MAX_SAMPLES + 1)).fetchall()
    truncated = len(source) > MAX_SAMPLES
    source = source[:MAX_SAMPLES]
    if not source:
        return {'rows': [], 'truncated': False}
    names = {endpoint['name'] for endpoint in settings['endpoints']}
    if query.target != '*':
        names = {query.target}
    if not names:
        return {'rows': [], 'truncated': truncated}
    point_budget = min(480, MAX_POINTS // len(names))
    width = max(settings['interval_s'], math.ceil((query.end - query.start) / point_budget))
    oldest = source[-1]['observed_at'] if truncated else query.start
    first, last = int(oldest // width), math.ceil(query.end / width) - 1
    values = defaultdict(lambda: [0, 0, 0, 0, 0, 0.0])
    observed = set()
    for row in source:
        bucket = int(row['observed_at'] // width)
        for name, reading in json.loads(row['payload'])['checks'].items():
            if name not in names:
                continue
            observed.add(name)
            aggregate = values[bucket, name]
            result = reading['result']
            aggregate[0] += result == 'pass'
            aggregate[1] += result == 'fail'
            aggregate[2] += result == 'skipped'
            aggregate[3] += result == 'unavailable'
            if result == 'pass' and (latency := reading.get('latency_ms')) is not None:
                aggregate[4] += 1
                aggregate[5] += latency
    rows = []
    for bucket in range(first, last + 1):
        timestamp = storage.utc(max(query.start, bucket * width))
        for name in sorted(observed):
            counts = values.get((bucket, name))
            row = {'time': timestamp, 'target': name, 'latency_ms': None, 'passed': None, 'failed': None,
                   'skipped': None, 'unavailable': None}
            if counts:
                row.update(passed=counts[0], failed=counts[1], skipped=counts[2], unavailable=counts[3],
                           latency_ms=round(counts[5] / counts[4], 3) if counts[4] else None)
            rows.append(row)
    return {'rows': rows, 'truncated': truncated, 'bucket_s': width,
            'loaded_from': storage.utc(oldest)}


def baselines(db, query):
    rows = []
    references = db.execute(
        "SELECT started_at,payload FROM diagnostics WHERE kind='baseline' AND started_at>=? AND started_at<? "
        "AND json_extract(payload,'$.kind')='daily' ORDER BY started_at DESC,id DESC LIMIT 367",
        (query.start, query.end + DAY))
    for run in references:
        payload = json.loads(run['payload'])
        timestamp = (payload.get('snapshot') or {}).get('observed_at') or payload['from']
        if not query.start <= datetime.fromisoformat(timestamp).timestamp() < query.end:
            continue
        for name, summary in payload.get('summary', {}).items():
            if query.target != '*' and name != query.target:
                continue
            # Keep the same path a separate series across observations, including route changes.
            for path in summary.get('paths', []):
                route = path['route']
                if not route.get('destination_ipv4'):
                    continue
                label = f"{name} · {route['destination_ipv4']}"
                if route.get('next_hop'):
                    label += f" via {route['next_hop']}"
                stats = path['stats_ms'] if path['state'] == 'usable' else {}
                rows.append({'time': timestamp, 'path': label, 'median_ms': stats.get('median'),
                             'p95_ms': stats.get('p95'), 'coverage': path['state']})
        if len(rows) >= MAX_POINTS:
            break
    return {'rows': sorted(rows[:MAX_POINTS], key=lambda row: (row['time'], row['path'])),
            'truncated': len(rows) > MAX_POINTS}


def throughput(db, query, *, daily=False):
    rows = db.execute(
        "SELECT started_at,kind,payload FROM diagnostics WHERE run_speed=1 AND started_at>=? AND started_at<? "
        "AND completed_at IS NOT NULL AND (?=0 OR kind IN ('baseline_snapshot','daily_speed') OR "
        "(kind='baseline' AND json_extract(payload,'$.kind')='daily')) "
        "ORDER BY started_at DESC,id DESC LIMIT ?", (query.start, query.end, daily, query.limit + 1)).fetchall()
    measurements = []
    for row in rows[:query.limit]:
        reading = json.loads(row['payload']).get('speed') or {}
        download, upload = reading, reading.get('upload') or {}
        measurements.append({'time': storage.utc(row['started_at']), 'kind': row['kind'],
                             'download_mbps': download.get('mbps') if download.get('complete') else None,
                             'upload_mbps': upload.get('mbps') if upload.get('complete') else None,
                             'state': reading.get('result')})
    return {'rows': list(reversed(measurements)), 'truncated': len(rows) > query.limit}


def _paged(rows, query, render):
    last = rows[query.limit - 1] if len(rows) > query.limit else None
    return {'rows': [render(row) for row in rows[:query.limit]],
            'next_before': f"{last['event_at']},{last['source']},{last['id']}" if last else None}


def _check_details(checks):
    return {name: {key: check[key] for key in ('result', 'reason', 'http_status', 'latency_ms') if key in check}
            for name, check in checks.items()}


def events(db, query):
    rows = db.execute(
        "WITH events AS (SELECT started_at AS event_at, 'diagnostic' AS source, id, kind, completed_at AS ended_at, "
        "payload FROM diagnostics WHERE started_at>=? AND started_at<? UNION ALL "
        "SELECT started_at, 'gap', rowid, reason, ended_at, NULL FROM collection_gaps WHERE started_at>=? AND started_at<?) "
        "SELECT * FROM events WHERE (event_at,source,id)<(?,?,?) ORDER BY event_at DESC,source DESC,id DESC LIMIT ?",
        (query.start, query.end, query.start, query.end, *query.before, query.limit + 1)).fetchall()

    def render(row):
        payload = json.loads(row['payload']) if row['payload'] else {}
        detail = {key: payload[key] for key in ('state', 'speed', 'speed_skip_reason', 'trigger_endpoints') if key in payload}
        for key in ('checks', 'program_checks'):
            if payload.get(key):
                detail[key] = _check_details(payload[key])
        if context := (payload.get('speed_context') or {}).get('wan_latency'):
            detail['wan_latency'] = context
        if row['source'] == 'gap':
            detail = {'through': storage.utc(row['ended_at']), 'duration_s': round(row['ended_at'] - row['event_at'], 2)}
        state = ('gap' if row['source'] == 'gap' else payload.get('state') or
                 (payload.get('speed') or {}).get('result') or
                 ('recorded' if row['ended_at'] is not None else
                  'interrupted' if row['kind'].endswith(('_aborted', '_interrupted')) else 'pending'))
        return {'time': storage.utc(row['event_at']), 'kind': row['kind'], 'state': state,
                'details': json.dumps(detail, ensure_ascii=False)}

    return _paged(rows, query, render)


def incidents(db, query):
    rows = db.execute(
        "SELECT *, started_at AS event_at, 'incident' AS source FROM incidents WHERE "
        "started_at<? AND (ended_at IS NULL OR ended_at>=?) AND (started_at,'incident',id)<(?,?,?) "
        "AND (?='*' OR target=?) ORDER BY started_at DESC,id DESC LIMIT ?",
        (query.end, query.start, *query.before, query.target, query.target, query.limit + 1)).fetchall()

    def render(row):
        incident = storage._incident(row)
        for side in ('opening', 'recovery'):
            for evidence in (incident.get(side) or {}).values():
                if isinstance(evidence, dict) and evidence.get('checks'):
                    evidence['checks'] = _check_details(evidence['checks'])
        return {'id': incident['id'], 'started': incident['started_at'], 'ended': incident['ended_at'],
                'target': incident['target'], 'kind': incident['kind'], 'state': incident['status'],
                'coverage': incident['coverage'], 'details': json.dumps(incident, ensure_ascii=False)}

    return _paged(rows, query, render)


def incident_trend(db, query):
    width = max(60, math.ceil((query.end - query.start) / 120))
    buckets = defaultdict(lambda: [0, 0])
    rows = db.execute(
        "SELECT started_at AS at, 0 AS kind FROM incidents WHERE started_at>=? AND started_at<? "
        "AND (?='*' OR target=?) UNION ALL SELECT ended_at,1 FROM incidents WHERE ended_at>=? AND ended_at<? "
        "AND (?='*' OR target=?) AND json_extract(recovery,'$.closure_reason') IS NULL",
        (query.start, query.end, query.target, query.target, query.start, query.end, query.target, query.target))
    for row in rows:
        buckets[int(row['at'] // width)][row['kind']] += 1
    rows = []
    for bucket in range(int(query.start // width), math.ceil(query.end / width)):
        opened, recovered = buckets[bucket]
        rows.append({'time': storage.utc(max(query.start, bucket * width)), 'opened': opened, 'recovered': recovered})
    return {'rows': rows, 'bucket_s': width}


HISTORY = {'metrics': metrics, 'baselines': baselines, 'throughput': throughput,
           'baseline-throughput': partial(throughput, daily=True), 'events': events, 'incidents': incidents,
           'incident-trend': incident_trend}
