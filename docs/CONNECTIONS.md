# Monitor Wi-Fi, Ethernet, or both

Choose the interface explicitly in each TOML file and give it a recognizable `connection_name`. Run one collector per profile with different SQLite databases. Each probe uses the selected interface, so a working Wi-Fi path cannot mask an Ethernet fault.

| Mode | Collect | Reach the API |
| --- | --- | --- |
| Wi-Fi for viewing only | `eth0` profile | Keep the Pi’s regular Wi-Fi for SSH and use the loopback API through the tunnel. |
| Wi-Fi monitoring | `wlan0` profile | The same Wi-Fi can also carry the SSH tunnel. A Wi-Fi failure will interrupt that tunnel, while local observations keep recording. |
| Both | Separate `eth0` and `wlan0` collectors | One read-only API can display both histories through SSH. Use `/v1/connections` and select a history with `?profile=wlan0` or `?profile=eth0`. |

## Example Wi-Fi config

Replace the addresses and names with your own. Without `dns_server`, target addresses must be literal IPv4. If you use DNS names, set the resolver on that connection. Each hostname is resolved to IPv4 through that resolver, with a short TTL-based cache. A resolver failure is shown as unavailable with a DNS reason.

```toml
database = ".state/wifi.sqlite3"
connection_name = "Home Wi-Fi"
interface = "wlan0"
dns_server = "192.0.2.1"
interval_s = 5
# Enable only if you want the actual Wi-Fi network name saved in local history.
# record_ssid = true

[[endpoints]]
name = "wifi_gateway"
role = "gateway"
ping = "192.0.2.1"
interval_s = 15

[[endpoints]]
name = "vm_host"
label = "Virtual machine host"
role = "host"
ping = "vm1.example"
interval_s = 30
incident_on_failure = false

[[endpoints]]
name = "vm_application"
role = "service"
url = "https://vm1.example/health"
expected_status = 200
expected_body = "ok"
interval_s = 60

[speed]
url = "http://192.0.2.20:8082/speed.bin"
automatic = false
max_tests_per_day = 4
```

Use a target interval that is a multiple of the collector interval. An omitted interval uses the collector cadence. Each host or application has separate freshness and incident confirmation. The HTTP check uses GET, can validate a short body, follows no redirects, and verifies HTTPS certificates. Use `hourly_url` if a fast readiness entry also needs a same-host functional check. For independent cadence, give the application its own entry.

`incident_on_failure` defaults to `true`. Set it to `false` for devices that can sleep or disconnect normally. Sentry still records their failures in status and history. Changing an open target to status-only closes the existing incident as a policy change and leaves its recovery time unknown.

For a movable Ethernet connection, set `required_ipv4_subnet` at the top of its profile, for example `required_ipv4_subnet = "192.0.2.0/24"`. The collector stays in `standby` with no outbound probes until that interface holds an address in the subnet. Switching networks keeps the database and resumes probing when the configured subnet returns.

`/v1/status` shows the profile and interface, current IPv4 and gateway, and Wi-Fi signal, frequency, and negotiated link rates when the OS provides them. Each sample includes interface traffic counters and rates derived from the previous interval. Those rates describe traffic the Pi saw. Negotiated Wi-Fi rates describe the radio association. The speed test measures a specific transfer to the configured peer.

## Request a speed measurement

Start the simulator on the intended Wi-Fi or Ethernet peer with its local IP and the Pi’s matching IP. Its `/speed.bin` payload must be at least as large as `speed.bytes`.

```sh
python3 monitor.py --config wifi.toml request-speed
```

This queues one test for the running collector. Requests wait for the shared cooldown and rolling daily budget, and expire after 15 minutes. `automatic = false` leaves transfers manual while host and application checks keep running. `/v1/speed?profile=wlan0` shows pending work, the current block reason, budget, and history with bytes, elapsed time, and download Mbps. A local peer measures the route to that peer. Configure an upstream peer separately to measure an internet path.

## Inspect both from one API

```sh
python3 monitor.py --config wifi.toml collect
python3 monitor.py --config ethernet.toml collect
python3 monitor.py --config wifi.toml serve --include ethernet.toml --port 8766
```

Run the lines in separate shells. From the daily PC, forward `8766` to the Pi’s loopback over its Wi-Fi SSH address. Use `/v1/connections` for the overview, `/v1/summary?profile=wlan0` for home Wi-Fi, and `/v1/incidents?profile=eth0` for the bench. A report ID belongs to its own profile.

Incident reports show the sampled window. If adjacent observations bracket the failure and recovery, they also show the range of possible duration. A collector gap, intermittent recovery, or a sparse speed test can leave that range unavailable. The incident clock describes what Sentry observed while it was running.
