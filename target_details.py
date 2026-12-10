"""Names and routes as recorded by Sentry, with safe destination display."""

from urllib.parse import urlsplit


def display_destination(target):
    if target.startswith(('http://', 'https://')):
        url = urlsplit(target)
        return url._replace(netloc=url.netloc.rsplit('@', 1)[-1], query='', fragment='').geturl()
    return target


def destination_ipv4(reading):
    return (reading.get('destination_ipv4') or (reading.get('route') or {}).get('destination_ipv4')
            or reading.get('resolved_ipv4'))


def destination_text(reading):
    ip = destination_ipv4(reading)
    target = reading.get('destination')
    if target and target != '@gateway':
        target = display_destination(target)
        return f'{target} ({ip})' if ip and ip != target else target
    if ip:
        return ip
    return 'Default gateway' if target == '@gateway' else None


def evidence_path(evidence):
    fallback = None
    for stage in ('first', 'confirmed'):
        entry = (evidence or {}).get(stage) or {}
        reading = entry.get('reading') or {}
        recorded = {key: value for key, value in (('destination', reading.get('destination')),
                    ('destination_ipv4', destination_ipv4(reading))) if value is not None}
        route = reading.get('route')
        if route or recorded:
            path = {**recorded, 'observation': stage, 'observed_at': entry.get('at'), 'route': route}
            if route:
                return path
            if fallback is None:
                fallback = path
    return fallback


def route_text(route):
    if not route:
        return 'Route unavailable'
    interface = route.get('interface')
    source = route.get('source_ipv4') or 'source unknown'
    target = route.get('destination_ipv4') or 'destination unknown'
    next_hop = route.get('next_hop')
    path = f'{source} → {next_hop} → {target}' if next_hop else f'{source} → {target} (on-link)'
    return f'{interface} · {path}' if interface else path
