# Sentry design draft

This is the earlier review draft. See [the current implementation](../README.md) for the handwritten plan's API-first scope and diagnostics schedules.

Approval pending. The first release monitors the Pi 5’s Ethernet bench LAN, records the evidence behind sustained failures, and shows what happened in a browser. The two required demo faults are a cable pull and a disposable HTTP service stop. Sentry supports the Pi’s current Debian 12 image and Python 3.11 using the standard library and local SQLite. The existing graphical desktop and Wi-Fi SSH are the troubleshooting paths.

## Bench and operating modes

- Pi `eth0` and the spare PC sit on the travel-router LAN with WAN disconnected. Use a different subnet from the regular Wi-Fi network. Reserve addresses on the travel router if available, or record the lease addresses before rehearsal. The spare PC serves only a disposable `health.txt` file containing `ok` on port `8081`.
- Pi `wlan0` and the daily PC stay on the regular Wi-Fi. The daily PC uses SSH for deployment and forwards the Pi’s loopback API to its browser. After deployment, a proposed preview command is `ssh -N -L 8765:127.0.0.1:8765 <pi-user>@<pi-wifi-ip>` using the existing SSH account and current Wi-Fi address.
- Use two foreground processes under the existing Pi user. The collector is the sole SQLite writer. The API opens SQLite read-only, so it can continue to report stale data during collector downtime. Startup and deployment commands are to be documented with the implementation.
- Fixture mode generates labeled synthetic states on the workstation or Pi using its own database. Live mode requires a separate configured database and real Pi observations. The source is recorded when the database is created and checked on every open. Seeded rows cannot be accidentally presented as live.

## Files and formats

| File or artifact | Proposed format and contents |
| --- | --- |
| `config.example.toml` | Tracked TOML template, `schema_version = 1`, using documentation addresses. No credentials. Validate types, probe addresses, time bounds, and required fields on startup. |
| Private `config.toml` | Copy customized on the Pi with the actual interface, bench targets, and local paths. Keep outside the tracked checkout. |
| `live.sqlite3` and `fixture.sqlite3` | Separate local SQLite files. Version the schema with `PRAGMA user_version`. Keep runtime state and database sidecars together on the Pi’s filesystem. |
| `fixtures/*.json` | Tracked synthetic API responses matching `/v1`. Cover fresh baseline, open failure, recovery, stale data, empty data, and an incident crossing a gap. |
| `collector.log` and `api.log` | Foreground output during development. If file logging is enabled for the demo, use one JSON object per line with `time`, `level`, `event`, and relevant run, round, or incident ID. Log lifecycle, gaps, and errors. Rotate each file at 1 MiB with up to three backups. |
| `incident-<id>.md` and `incident-<id>.json` | On-demand exports of the same stored incident snapshot. Keep private runtime exports outside Git. An optional checked-in example uses synthetic data. |

Example configuration values for review. The `.1` and `.20` addresses are placeholders to replace with bench leases.

```toml
schema_version = 1
database = "live.sqlite3"

[collector]
interface = "eth0"
interval_s = 5
probe_timeout_s = 1
raw_retention_days = 7

[gateway]
ipv4 = "192.0.2.1"

[http]
url = "http://192.0.2.20:8081/health.txt"
expected_status = 200
expected_body = "ok"

[api]
bind = "127.0.0.1"
port = 8765
```

Resolve relative paths from the config file directory. Validate the HTTP status and the short body after trimming the trailing newline, with a fixed receive cap. Use a literal IPv4 address, no redirect handling, and no ambient proxy. An optional `[dns]` block will carry the resolver IPv4 address, query name, record type, and expected value once the bench has a known-answer resolver. Never store credentials, request bodies, raw DNS replies, SSIDs, or packet captures in sample records. Record reason codes and small, sanitized diagnostics.

## Schedule on the Pi

| Work | Timing or trigger | Limits and behavior |
| --- | --- | --- |
| Collector round | Every **5 seconds** on monotonic deadlines | One outstanding round. Read carrier first. Record a missed slot when the collector overruns or resumes after a gap. Resume at the next deadline without catch-up traffic. |
| Ethernet carrier | Once per round | Read `eth0` carrier from the operating system. With carrier down, mark dependent checks skipped. Missing interface or inaccessible carrier is unavailable. |
| Gateway, HTTP, and optional DNS | At most once per enabled probe per round | One-second end-to-end deadline per probe. Only a configured, eligible Ethernet route is used. On the bench, prove that binding actually sends traffic through `eth0`; report unavailable when routing or binding cannot be established. Use a gateway reachability signal confirmed stable on this router. |
| Incident evaluation | Once per stored round, in the same transaction | Two consecutive qualifying rounds to open or recover. Store the transition at the first qualifying observation after the second confirms it. Reset pending transitions when observations are missing or unsuitable. |
| API and dashboard | API available during the demo; browser polls every **5 seconds** while active | Mark data stale at **15 seconds** or when no sample exists. The UI shows the latest status, one latency series, and recent incidents. Bounded reads and no assets fetched from the internet. |
| Raw history pruning | Collector checks after its first recorded round, then no more than once daily after a successful round | Remove raw rounds older than **7 days** in small batches between sample deadlines. Store the last completed sweep. Preserve incident summaries and their copied evidence. A failed prune cannot block collection. |
| Incident export | On demand, during rehearsals and at handoff | Generate Markdown and JSON from one snapshot. Record export time for open incidents. No separate timer. |
| Startup and stop | Manual start before bench sessions and clean stop afterward | No cron, persistent timer, or reboot change required for the first demo. Automatic startup is a separate backlog item. |

The 5-second cadence is about 720 rounds/hour, 1,440 per two-hour soak, and 120,960 per seven days. Measure actual disk growth, journal size, and missed deadlines before extending retention. With stable timing, two qualifying rounds and a dashboard poll can make a transition visible in roughly 15 seconds. Measure both stored and browser-visible transitions on the bench.

## Data model and public contract

| Record | Required fields and rules |
| --- | --- |
| Collector run | `run_id`, start UTC, optional clean-stop UTC, source, and timing settings. Runtime IDs give restart and log correlation. |
| Round | `round_id`, `run_id`, ordered sequence, `observed_at` UTC, elapsed milliseconds, and missed-deadline count. Use a monotonic clock for cadence and elapsed time; store UTC wall time for display. |
| Check | Round ID, probe (`carrier`, `gateway`, `http`, optional `dns`), result (`pass`, `fail`, `unavailable`, `skipped`), nullable `latency_ms`, and optional `reason`. An attempted negative result can be `fail`; setup and upstream dependencies have separate states. Carrier has no latency. |
| Observation gap | Start and end bounds when known, reason (`collector_restart`, `missed_deadline`, `clock_change`), and neighboring round IDs. Preserve known gaps after raw pruning when they overlap an incident. Flag clock discontinuities and avoid durations spanning them. |
| Incident | Stable ID, `domain`, `status`, `started_at`, nullable `ended_at`, `observed_duration_s`, `coverage` (`continuous` or `incomplete`), confirmation round IDs, and evidence snapshots. Store open incidents and recovery state durably. |
| Evidence snapshot | Round time, probe results, latencies, and reasons for the opening and recovery confirmations, plus any missing observation windows. Copy evidence into the incident record or linked retained rows so pruning samples cannot erase it. |

Use one short transaction for a round, its checks, and any incident update. Index history by observation time and stable ID. Use separate read connections and a bounded busy timeout. Start with the default rollback journal and measure read responsiveness during the soak. Read-only results are newest first with deterministic ordering for tied timestamps.

| Route | Response fields |
| --- | --- |
| `GET /v1/status` | `source`, `latest` round or `null`, `stale`, and `last_gap` or `null`. While stopped, use sample age to show a stale state even before the next run records a completed gap. |
| `GET /v1/samples?limit=60` | `source` and `samples`. Each round exposes `id`, `observed_at`, and `checks` keyed by probe name. Expose gap markers or round discontinuities for the chart. |
| `GET /v1/incidents?limit=60` | `source` and `incidents`, with status, likely domain, observed duration, coverage, and evidence. |

The list routes default to 60 rows and accept integers from 1 to 120. Invalid limits return HTTP 400 with a short structured error. Use ISO 8601 UTC with `Z` and numeric seconds or milliseconds in machine formats. The dashboard displays local time with the time zone labeled. Preserve the contract through workstation fixtures and live Pi checks before building the dashboard.

Example `/v1/status` fixture. Reasons distinguish a dependency skip from a failed attempt.

```json
{
  "source": "fixture",
  "latest": {
    "id": 42,
    "observed_at": "2026-12-05T23:00:15Z",
    "checks": {
      "carrier": {"result": "fail", "latency_ms": null, "reason": "carrier_down"},
      "gateway": {"result": "skipped", "latency_ms": null, "reason": "carrier_down"},
      "http": {"result": "skipped", "latency_ms": null, "reason": "carrier_down"}
    }
  },
  "stale": false,
  "last_gap": null
}
```

Use stable reasons such as `carrier_down`, `interface_missing`, `route_unavailable`, `bind_failed`, `timeout`, `connection_refused`, `unexpected_status`, and `unexpected_body`. In a fixture, `stale` describes the example snapshot. In a running API it is calculated from the current time and last observation.

## Incident rules and duration

| Evidence in qualifying rounds | Likely domain |
| --- | --- |
| Ethernet carrier down | `ethernet_link` |
| Carrier and gateway pass, HTTP fails in isolation | `service_or_host_path` |
| Optional configured DNS repeatedly fails while independent reachability passes | `dns` |
| Attempted checks show conflicting evidence, or only the gateway signal fails | `undetermined` |
| Only unavailable or skipped checks establish the apparent failure | Insufficient evidence to open or close an incident |

Use one open incident per sustained outage. Preserve the opening classification and retain later evidence if the symptoms change; the first demo does not require overlapping incident records. Recovery needs two rounds that demonstrate recovery for the affected checks. After a restart, retain the same open incident ID, reset unconfirmed transitions, and mark overlapping gaps as incomplete coverage. A skip, missed round, or clock change interrupts consecutive evidence.

Define **sampled downtime** as the sum of intervals between adjacent qualifying failure observations that belong to a confirmed incident. For a continuously observed recovery, include the adjacent interval ending at the first of the two confirmed recovery samples. Break the sum across gaps, unqualified samples, or clock discontinuities. For an open incident, report sampled downtime through the latest qualifying failure, without projecting it forward. Report the elapsed start-to-end window separately when coverage is incomplete. Round display values to whole seconds while retaining precision in machine data. Use a stopwatch for the two live faults and target sampled-duration agreement within two polling intervals under continuous coverage.

## Incident report format

Markdown uses a short heading, summary properties, and an evidence timeline. JSON uses the same field names and values as the incident API, plus `schema_version`, `source`, `exported_at`, and any included gap bounds. For an open incident use `ended_at: null` and show “Ongoing” in Markdown.

Example using synthetic evidence:

> **Incident 004 · Service or host path · Closed**
>
> - **Source** Fixture
> - **Observed window** 2026-12-05 23:00:10–23:00:25 UTC
> - **Sampled downtime** 15 s · Continuous coverage
> - **Summary** Ethernet carrier and gateway stayed healthy while the HTTP health check failed. HTTP recovered on two consecutive samples.

| Time (UTC) | Carrier | Gateway | HTTP | Evidence |
| --- | --- | --- | --- | --- |
| 23:00:10 | Pass | Pass | Fail | First failure, connection refused |
| 23:00:15 | Pass | Pass | Fail | Failure confirmed |
| 23:00:25 | Pass | Pass | Pass | First recovery observation |
| 23:00:30 | Pass | Pass | Pass | Recovery confirmed |

If coverage is incomplete, add a gap row and show both the sampled downtime and wall-clock window. An operator may add a separate note about what was changed physically, which remains separate from machine observations. Redact addresses before producing classroom evidence.

## Deploy, verify, and recover

Build and test in `D:\Sentry`. Deploy an approved Git SHA over SSH into a versioned directory under the existing Pi account. Keep private config, SQLite history, and logs in a separate state directory so replacing code cannot reset evidence. Record the deployed SHA, Wi-Fi management path, and migration version. Start both processes manually, verify loopback status, then validate the SSH tunnel from the daily PC. Before a schema migration, preserve a consistent SQLite backup and rehearse opening it. Roll back by stopping both processes and selecting the prior deployment, restoring the compatible backup when needed.

Local checks cover the state machine, fixture/API contract, pruning, restart and gaps, and sanitized exports. Bench checks cover Ethernet isolation, both live faults twice, offline dashboard access, and a two-hour soak. Record observed transition time, stopwatch duration, distinct incident IDs, database and journal growth, count of rounds and misses, clock state, and UI freshness. The initial Pi inventory verified Python and SQLite, user-space socket binding, and Wi-Fi SSH. Live reachability through `eth0`, a stable gateway signal, and the browser tunnel remain bench checks.
