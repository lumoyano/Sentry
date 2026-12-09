# Sentry

A Raspberry Pi 5 monitor with a read-only test API. The collector records endpoint reachability, latency, and bounded download measurements in local SQLite. It writes a report automatically when a confirmed incident recovers.

For the Windows spare PC, use the [wired-host simulator](docs/WIRED_HOST.md) to test service failure, latency, slow downloads, and an application that fails while its readiness endpoint stays healthy.

For independent host and application schedules, passive Wi-Fi telemetry, manual speed tests, or running both connections through one API, see [connection profiles](docs/CONNECTIONS.md).

For the native desktop administrator, including target and schedule editors, collector controls, and dashboard data publication, see [Sentry Administration](docs/ADMIN.md).

For a ready-to-import Grafana dashboard with network health charts and incident details, see [Dashboard setup](docs/ADMIN.md#import-the-network-health-dashboard).

For the supported Pi setup and manual checks before release, see [Release acceptance](docs/RELEASE.md).

For on-demand checks of a jack, route, or application from a chosen interface, see [Network Check](docs/NETWORK_CHECK.md). It also includes an opt-in path trace. See the [feature review backlog](docs/FEATURE_BACKLOG.md) for deferred ideas.

## What runs

| When | What Sentry does |
| --- | --- |
| Every 30 seconds by default | Check the interface and configured gateway, uplink, hosts, and services. Record latency, results, and any failures or skips. |
| Once per hour | Summarize three consecutive regular rounds and run configured `hourly_url` checks. Each hourly HTTP check can open and recover its own incident. Hourly speed testing is opt-in. |
| Once a day | Around 03:00 local time, run a separate snapshot of configured checks, including hourly URLs and a speed test if enabled. Summarize the routine 03:00–03:30 observations by target and route for the baseline reference. |

Sentry only contacts configured targets. A speed test can trigger after three consecutive uplink ping replies exceed the greater of twice the overnight p95 latency or p95 plus 50 ms on the same path. Until a usable reference exists, request a speed test manually or use the scheduled tests. Speed tests use the configured HTTP peer and share a five-minute default cooldown and 12-attempt rolling daily budget, including interrupted attempts. A pending or open speed incident can get follow-up measurements through that budget. Raw readings and diagnostics are kept by default. Set `raw_retention_days` to opt into pruning, or set it to `0` to disable an existing limit. Baselines and incident reports are retained.

The default is two consecutive failed checks to open an incident and two passes to close it. Low speed requires two separate below-threshold measurements. Failed, skipped, and unavailable checks have distinct states. Reports use the first observation in each confirmed transition and capture the other targets alongside the confirming evidence, even after raw history expires. The reported window can include gaps. Coverage is marked incomplete when an open incident crosses a collector restart or missed observations. Speed incidents use periodic measurements and display the time of the accompanying endpoint checks. Earlier stored reports remain available in their original format.

## Run the collector on a bench

1. Copy `config.example.toml` to `config.toml`. Replace the example IPv4 addresses and configure only the targets you have set up. Set `interface` to the verified Ethernet interface. Confirm gateway ping stays reliable when the bench is healthy. Leave `uplink` unconfigured until there is a verified target on the other side of the router's WAN.
2. On the spare PC, put `ok` in a disposable `health.txt` file. From its directory run `python -m http.server 8081 --bind <spare-pc-ethernet-ip>` with the actual address. For a second service or speed peer, use a separate process on `8082`. If testing speed, put a `speed.bin` file of exactly the configured byte count in the second process's directory and enable `[speed]` in the config. Keep the speed peer running during an outage of the first service.
3. Use Python 3.11 or newer. From the Sentry directory start each process in its own terminal.

```sh
python3 monitor.py collect
python3 monitor.py serve
```

The collector is the only writer. Keep `config.toml` and `.state/` private and use a local disk. With the Pi’s Ethernet connected to the travel router, keep its Wi-Fi on the regular LAN for SSH. Use distinct IPv4 subnets for the two networks. On the daily PC, forward the Pi’s loopback API over Wi-Fi with `ssh -N -L 8765:127.0.0.1:8765 <pi-user>@<pi-wifi-ip>` using the actual username and address.

## Test with the API

| Path | Shows |
| --- | --- |
| `/v1/status` | `normal`, `flag`, `standby`, or `stale`, the latest round and speed measurement, and gateway, uplink, and service results. Data becomes stale after three configured intervals, or 90 seconds at the default cadence. |
| `/v1/connections` | Connection identity and freshness for all served profiles. Use `?profile=<interface>` on other routes to select a profile. |
| `/v1/paths` | Each configured target’s status and route on every profile that monitors it. |
| `/v1/neighbors` | Passive IPv4 neighbors already recorded by the kernel. |
| `/v1/speed` | Request queue, budget, and history for the configured download peer. |
| `/v1/samples` | Recent timestamped rounds with per-target state, latency, reason, slow endpoints, and missed-round count. |
| `/v1/summary` | The last five minutes per target, including passes, attempts, failures, skips, unavailable results, median and 95th-percentile latency, and recorded missed rounds. Latency statistics use successful measurements. |
| `/v1/diagnostics` | Triggered, hourly, and baseline test results. Hourly records include `program_checks` for endpoints with functional checks. A record without a completion timestamp was started but has not produced a result. |
| `/v1/baselines` | Daily snapshots and reference windows, manual baselines, coverage, and latency percentiles. |
| `/v1/baseline-comparison` | Recent five-minute median latency against the latest usable baseline per target and path, including its measured 95th percentile. |
| `/v1/gaps` | Observed intervals between saved samples where collection was interrupted. |
| `/v1/incidents` | Open and closed incidents with IDs, start and end, evidence, and coverage. |
| `/v1/incidents/1/report` | Markdown report for closed incident `1`. Use the actual ID from `/v1/incidents`. |

```sh
curl http://127.0.0.1:8765/v1/status
curl http://127.0.0.1:8765/v1/summary
curl http://127.0.0.1:8765/v1/baseline-comparison
curl http://127.0.0.1:8765/v1/incidents
```

List endpoints accept `limit` from 1 to 120. Historical comparison records from this version are matched to the configured interface, endpoints, and speed payload. Existing observations without configuration metadata are assumed to belong to the same bench. If you repurpose an older database for different targets, start a fresh database for comparisons. Verify an Ethernet cut with the Pi powered and Wi-Fi connected, then repeat by stopping only the first HTTP service. Check that the Wi-Fi SSH session stays available and that each fault opens and closes its corresponding incident. The collector and API test suite runs with `python -m unittest -v` and uses disposable local loopback services.
