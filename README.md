# Sentry

A Raspberry Pi 5 monitor with a read-only test API. The collector records endpoint reachability, latency, and bounded download measurements in local SQLite. It writes a report automatically when a confirmed incident recovers.

## What runs

| When | What Sentry does |
| --- | --- |
| Every 5 seconds | Check Ethernet carrier, when configured, then reach the configured gateway, uplink, and services. Record result, latency, and any failed or skipped checks. A successful check above the configured latency threshold can trigger a speed measurement. |
| Once per hour | Take three additional rounds and record the pass count and median latency per endpoint. An hourly speed measurement is opt-in. The first hourly round may run at startup in the current hourly slot. |
| Once a day | During the configured hour in the Pi’s local time, take three rounds and measure download speed if a peer is configured. A baseline is usable when all three rounds pass and the configured speed measurement passes. Failed attempts remain visible. The default window is 03:00–03:59 local time. |

The default latency trigger is 250 ms. A speed measurement downloads up to 2 MiB by default from an explicitly configured HTTP peer, with an eight-second deadline and at least 60 seconds between tests by default. It reports download goodput to that peer. A low reading flags the status immediately. A pending or open speed incident gets follow-up measurements even if endpoint latency returns to normal. Deep diagnostics run alongside the five-second checks, and only one diagnostic runs at a time. Raw rounds and non-baseline diagnostics are retained for about seven days by default. Baselines and incident reports are retained.

The default is two consecutive failed checks to open an incident and two passes to close it. Low speed requires two separate below-threshold measurements. Failed, skipped, and unavailable checks have distinct states. Reports use the first observation in each confirmed transition and record the confirming evidence. The reported window can include gaps. Coverage is marked incomplete when an open incident crosses a collector restart or missed observations. Speed incidents are based on periodic measurements.

## Set up on the Pi

1. Copy `config.example.toml` to `config.toml`. Replace the example IPv4 addresses and configure only the targets you have set up. Set `interface` to the verified Ethernet interface. Confirm gateway ping stays reliable when the bench is healthy. Leave `uplink` unconfigured until there is a verified target on the other side of the router's WAN.
2. On the spare PC, put `ok` in a disposable `health.txt` file. From its directory run `python -m http.server 8081 --bind <spare-pc-ethernet-ip>` with the actual address. For a second service or speed peer, use a separate process on `8082`. If testing speed, put a `speed.bin` file at least as large as your configured byte count in the second process's directory and enable `[speed]` in the config. Keep the speed peer running during an outage of the first service.
3. Use Python 3.11 or newer. From the Sentry directory start each process in its own terminal.

```sh
python3 monitor.py collect
python3 monitor.py serve
```

The collector is the only writer. Keep `config.toml` and `.state/` private and use a local disk. On the daily PC, forward the Pi’s loopback API over regular Wi-Fi with `ssh -N -L 8765:127.0.0.1:8765 <pi-user>@<pi-wifi-ip>` using the actual username and address.

## Test with the API

| Path | Shows |
| --- | --- |
| `/v1/status` | `normal`, `flag`, or `stale`, the latest round and speed measurement, and gateway, uplink, and service results. At the default cadence, data becomes stale after 15 seconds. |
| `/v1/samples` | Recent timestamped rounds with per-target state, latency, reason, slow endpoints, and missed-round count. |
| `/v1/diagnostics` | Triggered, hourly, and baseline test results. A record without a completion timestamp was started but has not produced a result. |
| `/v1/baselines` | Daily baseline attempts and whether they are usable. |
| `/v1/incidents` | Open and closed incidents with IDs, start and end, evidence, and coverage. |
| `/v1/incidents/1/report` | Markdown report for closed incident `1`. Use the actual ID from `/v1/incidents`. |

```sh
curl http://127.0.0.1:8765/v1/status
curl 'http://127.0.0.1:8765/v1/samples?limit=5'
curl http://127.0.0.1:8765/v1/incidents
```

List endpoints accept `limit` from 1 to 120. Verify an Ethernet cut with the Pi powered and Wi-Fi connected, then repeat by stopping only the first HTTP service. Check that the Wi-Fi SSH session stays available and that each fault opens and closes its corresponding incident. The collector and API test suite runs with `python -m unittest -v` and uses disposable local loopback services.
