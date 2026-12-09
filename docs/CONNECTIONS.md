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
interval_s = 30
# Enable only if you want the actual Wi-Fi network name saved in local history.
# record_ssid = true

[[endpoints]]
name = "wifi_gateway"
role = "gateway"
ping = "192.0.2.1"
interval_s = 30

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

Existing profiles keep their explicit intervals. To move a deployed profile to 30 seconds, set `interval_s = 30` and update any shorter or incompatible target intervals. Use `hourly_expected_status` for a functional check that expects a status other than 200. Hourly HTTP failures and recoveries have their own incident history, independent of the regular host or service check.

`incident_on_failure` defaults to `true`. Set it to `false` for devices that can sleep or disconnect normally. Sentry still records their failures in status and history. Changing an open target to status-only closes the existing incident as a policy change and leaves its recovery time unknown.

For a movable Ethernet connection, set `required_ipv4_subnet` at the top of its profile, for example `required_ipv4_subnet = "192.0.2.0/24"`. The collector stays in `standby` with no outbound probes until that interface holds an address in the subnet. Switching networks keeps the database and resumes probing when the configured subnet returns.

## Monitor the same home hosts through Wi-Fi and the Opal

With the Opal in router mode, connect the home switch to Opal WAN and leave the Pi on an Opal LAN port. List both approved Ethernet subnets with `allowed_ipv4_subnets` in place of `required_ipv4_subnet`. The Pi can then use either a direct home Ethernet connection or the routed Opal path. For each configured target, Sentry looks up the IPv4 route on the selected interface and records the source IP and next hop. The probe stays bound to that interface.

Set `ping = "@gateway"` for an endpoint that follows the current default gateway on its interface. For the Opal route, also configure a gateway ping to the home router and name it in `route_anchor`. When that check fails, Sentry records the upstream failure and skips targets that need a routed next hop. Direct targets can still be checked. This separates an Opal WAN outage from an AlmeidaStation outage.

Keep approved hosts and application URLs in `endpoints_file` if Wi-Fi and Ethernet should share an inventory. The file contains `[[endpoints]]` entries, checked alongside the profile’s inline entries. Set `endpoint_intervals = { server = 30 }` in a profile to override a shared target’s interval on that path. Up to 64 configured targets per profile use their own schedules, with at most eight regular checks in flight. Restart the collector after editing the inventory. `/v1/neighbors?profile=wlan0` shows existing IPv4 neighbors from the Pi’s kernel cache. That list is partial and can include stale entries. Adding a target to the inventory authorizes Sentry to check it.

`/v1/paths` groups the same configured target across interfaces. It reports healthy paths, blocked routed paths, and individual failures. If a target responds over Wi-Fi while its Opal route is blocked, the target shows as reachable with a degraded path. Impact and incident evidence remain available per profile.

`/v1/status` shows the profile and interface, current IPv4 and gateway, and Wi-Fi signal, frequency, and negotiated link rates when the OS provides them. Each sample includes interface traffic counters and rates derived from the previous interval. Those rates describe traffic the Pi saw. Negotiated Wi-Fi rates describe the radio association. The speed test measures a specific transfer to the configured peer.

## Request a speed measurement

Start the simulator on the intended Wi-Fi or Ethernet peer with its local IP and the Pi’s matching IP. Its `/speed.bin` payload must be at least as large as `speed.bytes`.

```sh
python3 monitor.py --config wifi.toml request-speed
```

This queues one test for the running collector. Requests wait for the shared cooldown and rolling daily budget, and expire after 15 minutes. `automatic = false` disables latency-triggered transfers. The explicit hourly and daily schedules also work with `automatic = false`. `/v1/speed?profile=wlan0` shows the schedules, pending work, block reason, budget, and history. A local peer measures the route to that peer. Configure an upstream peer to measure an internet path.

Set `hourly_speed = true` and `baseline_speed = true` at the top of the profile, then configure `[speed]` with a peer. The default hourly run and a daily baseline transfer can use 25 attempts in 24 hours. Set `[speed].max_tests_per_day` to a value such as 30 to leave room for manual requests. At a 2 MiB payload, the scheduled transfers use about 50 MiB per day plus protocol overhead. When cooldown can clear within the scheduled window, Sentry waits and attempts the transfer later in that window. The rolling cap still applies. Keep the peer online during the scheduled windows.

## Measure internet download and upload

Run this on the Pi with a routed interface and a public speed-test peer. The URLs below use the public Cloudflare speed test for a one-off measurement.

```bash
python3 monitor.py wan-speed --interface wlan0 \
  --download-url 'https://speed.cloudflare.com/__down?bytes=2097152' \
  --upload-url 'https://speed.cloudflare.com/__up?bytes=1048576'
```

The JSON reports both directions with their destination and route. The test fetches 2 MiB and sends 1 MiB of generated bytes in an HTTP POST. Each rate includes connection setup and the server response. DNS uses the selected interface's NetworkManager settings by default. Supply `--dns-server` if that interface uses a different IPv4 resolver. See the [Cloudflare Speedtest engine](https://github.com/cloudflare/speedtest/blob/main/README.md) for the public endpoint details.

To measure both directions hourly and in the daily baseline, use a test peer authorized for recurring traffic. In **Monitoring → Sampling and thresholds → Speed tests**, enter the download and upload URLs, set their byte limits, and enable both schedules. Set the profile’s IPv4 DNS server if the URLs use DNS names, then save and restart the affected collector. The corresponding optional TOML keys are `speed.upload_url` and `speed.upload_bytes`. Upload defaults to 1 MiB. A pair uses one attempt from the speed budget. At 2 MiB down and 1 MiB up, 25 pairs use about 75 MiB of payload per day. Hourly and baseline history retain both results. The existing slow-speed incident threshold applies to download.

## Configure an uplink check

In **Monitoring → Monitored targets → Add advanced target…**, select role **Uplink** and set its IP address, DNS name, or HTTP health URL. Choose an existing endpoint beyond the router whose upstream reachability you want to measure. The same Pi interface sends the check according to the target’s cadence. Each profile can use an appropriate target for its route. `unavailable / not_configured` means the profile has no uplink check.

## Inspect both from one API

```sh
python3 monitor.py --config wifi.toml collect
python3 monitor.py --config ethernet.toml collect
python3 monitor.py --config wifi.toml serve --include ethernet.toml --port 8766
```

Run the lines in separate shells. From the daily PC, forward `8766` to the Pi’s loopback over its Wi-Fi SSH address. Use `/v1/connections` for the overview, `/v1/summary?profile=wlan0` for home Wi-Fi, and `/v1/incidents?profile=eth0` for the bench. A report ID belongs to its own profile.

Incident reports show the sampled window when coverage is continuous. When a collector gap crosses an incident, the report shows its last and next saved samples and labels the outage duration unknown. `/v1/gaps?profile=eth0` lists those interruptions independently of incidents. If adjacent observations bracket the failure and recovery, reports include a possible duration range.

## Daily and manual baselines

A daily snapshot starts near 03:00 in the Pi’s local time. It runs all configured endpoint checks and hourly HTTP paths, and attempts a speed measurement if enabled and within budget. The daily reference uses regular samples from 03:00 to 03:30 by default and includes the snapshot when complete. `baseline_window_min` controls the window length and `baseline_min_coverage` controls coverage. An empty window is missing. Failed or insufficient windows leave the previous usable reference available for that path.

Automatic latency-triggered speed tests use configured uplink pings. The latest usable daily path reference must include at least 80% successful latency samples (48 of 60 at the default cadence and window). Three successive replies must exceed both twice the reference’s p95 and p95 plus 50 ms. A normal reply, failure, missed round, or route change breaks the streak. Sentry records the threshold and readings. The speed measurements use the existing incident confirmation policy. The legacy `latency_threshold_ms` setting is accepted for older profiles.

Queue a manual baseline from the most recent 30 minutes of already-recorded data:

```sh
python3 monitor.py --config wifi.toml request-baseline --minutes 30
```

Use `--fresh` to start a new window at request time. Use `--speed` to request one optional bounded transfer when the window closes. Daily speed testing is controlled separately by `baseline_speed` and is off by default. If Sentry misses the entire daily window, the report marks the snapshot as missed. See `/v1/baseline-status` for requests and `/v1/baselines` for completed windows.

## Keep Sentry running on the Pi

The supervised Pi deployment links `~/sentry-wifi/current` to a tested release and installs the units from `deploy/systemd/` in `~/.config/systemd/user/`. The units run as the Pi user. The API binds to loopback on port 8766. Existing configuration and SQLite state stay outside the release directory.

### Prepare management access

From the Pi's local console or an Ethernet SSH session, create a password-protected NetworkManager access point named **Sentry Management** on `wlan0`. Use `nmcli --ask device wifi hotspot ifname wlan0 con-name "Sentry Management" ssid Sentry` to create it, then set `connection.autoconnect no` on that profile. The Sentry service activates the hotspot when Wi-Fi has the Admin role. Keep a normal Wi-Fi client profile with autoconnect enabled for Wi-Fi monitoring. The hotspot command prints a generated password when invoked with `--show-secrets`. Keep that password private.

Keep SSH enabled on the Pi. For direct Ethernet, enable IPv4 link-local addressing on the normal wired NetworkManager profile with `nmcli connection modify "<wired profile>" ipv4.link-local enabled` and reconnect the interface. This supplements DHCP for normal network use. Plug the Pi directly into the laptop, leave the laptop's wired adapter on automatic addressing, and connect to the Pi's link-local IPv4 address (169.254.x.x). At release setup, run `sh deploy/install-discovery.sh wlan0 eth0` from the release directory to install and enable discovery on both interfaces. Pass only `wlan0` to offer discovery on Wi-Fi alone. Confirm direct Ethernet access before relying on it to switch Wi-Fi roles.

### Enable the Setup Mode USB trigger

The existing NetworkManager hotspot connection must be named **Sentry Management** and use WPA-PSK or WPA3-SAE. Its broadcast SSID comes from the profile. Keep the network name and password with your Setup Mode USB stick.

From the reviewed release on the Pi, install the boot helper once as an administrator. Leave the Setup Mode stick unplugged during setup.

~~~sh
sudo apt install mtools
sudo sh deploy/install-setup-usb.sh
~~~

The helper checks the labelled FAT USB volume for the marker during Pi boot. It reads the marker with `mtools` and writes a boot result under `/run/sentry-setup`. The scheduled Admin action works with the managed hotspot even when this optional USB helper has not been installed. [Use Setup Mode](ADMIN.md#setup-mode).

### Enable operating roles at boot

Enable user lingering for the Pi account. Confirm that account can activate and deactivate the hotspot through NetworkManager from a noninteractive session. Install the updated units, run `systemctl --user daemon-reload`, and disable independent collector starts with `systemctl --user disable sentry@wifi.service sentry@home-ethernet.service`. Enable `sentry-api.service` for boot. The API service starts the collectors selected by the saved roles, with Ethernet monitoring and Wi-Fi hosting management on first boot.

In the unlocked desktop console, open **Configuration → Administration → Change mode or interface roles…**. Switch Wi-Fi roles from an Ethernet management connection. Choosing Portable starts the connection-triggered assessment workflow on that interface and stops Sentry collectors. Unfinished collector diagnostics appear in diagnostic history as aborted. The previous selection is reapplied at restart. Use `systemctl --user status sentry@wifi sentry@home-ethernet sentry-api` to check health.
