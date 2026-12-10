"""Read-only views derived from observations already saved in SQLite."""

import json
from collections import defaultdict
from math import ceil
from statistics import median

from storage import utc
from baselines import route_key
import telemetry


WINDOW_S = 300
SPEED_WINDOW_S = 86400
SAME_CONFIGURATION = "coalesce(json_extract(payload, '$.configuration_id'), ?)=?"


def _icmp_quality(samples, cadence):
    paths = defaultdict(list)
    changes = defaultdict(list)
    previous = None
    for timestamp, reading in samples:
        path = route_key(reading)
        paths[path].append(reading)
        latency = reading['latency_ms'] if reading['result'] == 'pass' else None
        if latency is not None and previous:
            then, prior_path, prior_latency = previous
            if path == prior_path and 0 < timestamp - then <= 1.5 * cadence:
                changes[path].append(abs(latency - prior_latency))
        previous = (timestamp, path, latency) if latency is not None else None
    quality = []
    for path, readings in paths.items():
        attempted = sum(item['result'] in ('pass', 'fail') for item in readings)
        failed = sum(item['result'] == 'fail' for item in readings)
        differences = changes[path]
        quality.append({'destination_ipv4': path[0], 'next_hop': path[1], 'attempted': attempted,
                        'without_echo': failed, 'no_echo_pct': round(100 * failed / attempted, 2) if attempted else None,
                        'skipped': sum(item['result'] == 'skipped' for item in readings),
                        'unavailable': sum(item['result'] == 'unavailable' for item in readings),
                        'variation_pairs': len(differences),
                        'median_absolute_rtt_change_ms': round(median(differences), 2) if differences else None})
    return quality


def recent_neighbors(db, now, settings):
    configuration_id = settings['configuration_id']
    row = db.execute(
        'SELECT observed_at,payload FROM samples WHERE observed_at>? AND observed_at<=? '
        "AND json_type(payload, '$.connection.neighbors')='array' AND " + SAME_CONFIGURATION +
        ' ORDER BY observed_at DESC,id DESC LIMIT 1', (now - 180, now, configuration_id, configuration_id),
    ).fetchone()
    return {'connection': telemetry.identity(settings), 'observed_at': utc(row['observed_at']) if row else None,
            'neighbors': json.loads(row['payload'])['connection']['neighbors'] if row else [], 'source': 'kernel_neighbor_cache'}


def recent_summary(db, now, settings):
    start = now - WINDOW_S
    configuration_id = settings['configuration_id']
    rows = db.execute(
        'SELECT observed_at,payload FROM samples WHERE observed_at>? AND observed_at<=? AND ' + SAME_CONFIGURATION +
        ' ORDER BY observed_at DESC,id DESC LIMIT 360', (start, now, configuration_id, configuration_id),
    ).fetchall()
    names = [endpoint['name'] for endpoint in settings['endpoints']]
    if settings['interface']:
        names.insert(0, telemetry.link_key(settings))
    checks = {name: [] for name in names}
    icmp = {endpoint['name']: [] for endpoint in settings['endpoints'] if 'ping' in endpoint}
    missed = 0
    signals = {}
    traffic = []
    for row in rows:
        sample = json.loads(row['payload'])
        missed += sample['missed_rounds']
        for name in checks.keys() & sample['checks'].keys():
            reading = sample['checks'][name]
            checks[name].append(reading)
            if name in icmp:
                icmp[name].append((row['observed_at'], reading))
        connection = sample.get('connection') or {}
        if signal := (connection.get('wifi') or {}).get('signal_dbm'):
            signals[connection['metadata_observed_at']] = signal
        if connection.get('traffic'):
            traffic.append(connection['traffic'])

    targets = {}
    latest_routes = {}
    for name, readings in checks.items():
        passed = sum(reading['result'] == 'pass' for reading in readings)
        failed = sum(reading['result'] == 'fail' for reading in readings)
        latencies = sorted(reading['latency_ms'] for reading in readings
                           if reading['result'] == 'pass' and reading['latency_ms'] is not None)
        targets[name] = {
            'attempted': passed + failed, 'passed': passed, 'failed': failed,
            'skipped': sum(reading['result'] == 'skipped' for reading in readings),
            'unavailable': sum(reading['result'] == 'unavailable' for reading in readings),
            'latency_count': len(latencies),
            'median_latency_ms': round(median(latencies), 2) if latencies else None,
            'p95_latency_ms': latencies[ceil(len(latencies) * 0.95) - 1] if latencies else None,
        }
        current_path = route_key(readings[0]) if readings else (None, None)
        same_path = [reading['latency_ms'] for reading in readings if reading['result'] == 'pass'
                     and reading['latency_ms'] is not None and route_key(reading) == current_path]
        latest_routes[name] = {'destination_ipv4': current_path[0], 'next_hop': current_path[1],
                               'median_latency_ms': round(median(same_path), 2) if same_path else None}
    connection = {**telemetry.identity(settings),
                  'signal_samples': len(signals), 'min_signal_dbm': min(signals.values()) if signals else None,
                  'median_signal_dbm': median(signals.values()) if signals else None,
                  'traffic_intervals': len(traffic),
                  'peak_rx_mbps': max((item['rx_mbps'] for item in traffic), default=None),
                  'peak_tx_mbps': max((item['tx_mbps'] for item in traffic), default=None),
                  **{key: sum(item[key] for item in traffic) if traffic else None for key in telemetry.COUNTERS[2:]}}
    icmp_quality = {endpoint['name']: _icmp_quality(reversed(icmp[endpoint['name']]),
                                                    endpoint.get('interval_s', settings['interval_s']))
                    for endpoint in settings['endpoints'] if endpoint['name'] in icmp}
    return {'window_s': WINDOW_S, 'from': utc(start), 'through': utc(now), 'rounds': len(rows),
            'latest_at': utc(rows[0]['observed_at']) if rows else None,
            'stale': not rows or now - rows[0]['observed_at'] >= settings['interval_s'] * 3,
            'missed_rounds': missed, 'targets': targets, 'latest_routes': latest_routes, 'connection': connection,
            'icmp_quality': icmp_quality}


def _recent_speed(db, now, speed, configuration_id):
    if speed is None:
        return None
    row = db.execute(
        "SELECT completed_at,payload FROM diagnostics WHERE run_speed=1 AND kind NOT IN ('baseline','baseline_snapshot','daily_speed') "
        'AND started_at>? AND completed_at>? AND completed_at<=? '
        "AND json_extract(payload, '$.speed.complete')=1 AND json_extract(payload, '$.speed.bytes')=? AND " +
        SAME_CONFIGURATION + ' ORDER BY completed_at DESC,id DESC LIMIT 1',
        (now - SPEED_WINDOW_S - speed['timeout_s'], now - SPEED_WINDOW_S, now, speed['bytes'], configuration_id, configuration_id),
    ).fetchone()
    if row:
        return {'observed_at': utc(row['completed_at']), **json.loads(row['payload'])['speed']}
    return None


def baseline_comparison(db, now, settings):
    recent = recent_summary(db, now, settings)
    configuration_id = settings['configuration_id']
    rows = db.execute(
        "SELECT id,completed_at,payload FROM diagnostics WHERE kind='baseline' AND completed_at<=? "
        "AND json_extract(payload, '$.valid_baseline')=1 AND " + SAME_CONFIGURATION +
        ' ORDER BY completed_at DESC,id DESC LIMIT 32', (now, configuration_id, configuration_id),
    ).fetchall()
    references = [(row, json.loads(row['payload'])) for row in rows]
    speed = settings['speed']
    recent_speed = _recent_speed(db, now, speed, configuration_id)
    targets = {}
    for name, reading in recent['latest_routes'].items():
        current = reading['median_latency_ms']
        key = reading['destination_ipv4'], reading['next_hop']
        reference = None
        for row, baseline in references:
            entry = baseline.get('summary', {}).get(name, {})
            if 'paths' in entry:
                path = next((item for item in entry['paths'] if item['state'] == 'usable' and
                             (item['route']['destination_ipv4'], item['route']['next_hop']) == key), None)
                if path is not None:
                    reference = (row['id'], path['median_latency_ms'], path['stats_ms']['p95'], path['stats_ms'].get('count', 0))
                    break
            elif key == (None, None) and entry:
                reference = (row['id'], entry.get('median_latency_ms'), None, 0)
                break
        identifier, previous, p95, count = reference or (None, None, None, 0)
        suggested = None
        if key[0] and count >= 20 and p95 is not None and previous is not None:
            suggested = round(p95 + max(0, p95 - previous), 2)
        targets[name] = {'recent_median_ms': current, 'baseline_id': identifier, 'baseline_median_ms': previous,
                         'baseline_p95_ms': p95, 'delta_ms': _difference(current, previous),
                         'suggested_latency_review_ms': suggested, 'baseline_latency_count': count,
                         'recent_median_above_baseline_p95': current > p95 if current is not None and p95 is not None else None}
    baseline_mbps = None
    if speed:
        for _, baseline in references:
            baseline_speed = baseline.get('speed') or {}
            if baseline_speed.get('complete') and baseline_speed['bytes'] == speed['bytes'] and (
                    recent_speed is None or route_key(baseline_speed) == route_key(recent_speed)):
                baseline_mbps = baseline_speed['mbps']
                break
    latest = rows[0] if rows else None
    return {
        'baseline': {'id': latest['id'], 'completed_at': utc(latest['completed_at'])} if latest else None,
        'recent': {'window_s': WINDOW_S, 'latest_at': recent['latest_at'], 'stale': recent['stale']},
        'targets': targets,
        'speed': {'window_s': SPEED_WINDOW_S, 'recent': recent_speed, 'baseline_mbps': baseline_mbps,
                  'delta_mbps': _difference(recent_speed['mbps'] if recent_speed else None, baseline_mbps)},
    }


def _difference(current, baseline):
    return round(current - baseline, 2) if current is not None and baseline is not None else None
