# Network Check

Run these commands on the Pi. The examples use documentation addresses. Replace them with the IP or DNS name of the device you intend to test.

```sh
cd ~/sentry-wifi/current
python3 monitor.py network-check --interface eth0 http://192.0.2.20:8081/health
python3 monitor.py network-check --interface eth0 --tcp-port 443 192.0.2.20
python3 monitor.py network-check --interface wlan0 --json 192.0.2.20 > check.json
```

A bare address or name sends one ping. `--tcp-port` opens one TCP connection to that port. An HTTP or HTTPS URL performs a bounded GET on one connection and records TCP, certificate verification where applicable, and the HTTP status as separate steps. For this check, HTTP 200 is a pass. An HTTP 403 means the application or a front end returned a denial. The response body, redirects, and URL query string are omitted from the report.

The report includes the interface, carrier, IPv4 prefixes, gateway, DNS servers and DHCP lease details where the OS provides them, and the route to the destination. Ethernet speed and duplex come from the Pi's driver. Wireless signal and frequency describe the Pi's current association. A missing link skips outbound checks. DNS uses the first eligible IPv4 resolver published by NetworkManager for that interface. Use `--dns-server <IPv4>` to select a different resolver reachable over the chosen interface. These commands use Linux IPv4 and run independently of the collectors, their configuration files, and their databases.

### Switch identification

For wired connections Network Check reads LLDP advertisements already received by NetworkManager. An advertisement can include a switch or chassis ID, port ID, and advertised port VLAN ID (PVID). An empty neighbor list is reported as unknown. It can occur when the adjacent device sends no advertisement or the connection profile has LLDP reception disabled. When testing a managed switch, enable LLDP transmission on the test port and `connection.lldp=enable-rx` in the Pi's intended NetworkManager profile. Allow time for an advertisement after the link comes up. Network Check itself only reads the cached advertisements. [NetworkManager settings](https://networkmanager.pages.freedesktop.org/NetworkManager/NetworkManager/nm-settings-nmcli.html) · [Cisco LLDP fields](https://www.cisco.com/c/en/us/support/docs/smb/switches/cisco-250-series-smart-switches/smb5488-manage-the-link-layer-discovery-protocol-lldp-neighbor-infor.html)

### Check an expected connection and service

```sh
python3 monitor.py network-check --interface eth0 --expect-subnet 192.0.2.0/24 --expect-gateway 192.0.2.1 --expect-vlan 20
python3 monitor.py network-check --interface eth0 --expect-http-status 204 http://192.0.2.20:8081/health
```

Expectations show `match`, `mismatch`, or `unknown` in text and JSON. The subnet check compares assigned network prefixes, including their lengths. The gateway check compares the interface's IPv4 default gateway. The VLAN check compares advertised LLDP PVIDs. Missing or conflicting advertisements yield `unknown`. When a request never reaches HTTP, the status expectation is `unknown` and the preceding checks show where it stopped. Omit the destination for a read-only link expectation check. Use a URL to check service access. Its default HTTP expectation is 200, and `--expect-http-status` lets you choose another response.

### Trace toward a WAN destination

```sh
python3 monitor.py trace-path --interface eth0 192.0.2.30
python3 monitor.py trace-path --interface eth0 --json 192.0.2.30 > path.json
```

Choose one known destination beyond the network boundary you want to check. Tracing is a separate command and sends up to 12 ICMP probes, one per TTL, bound to the chosen interface. It uses the Linux `ping` already used by Sentry. `*` means that hop did not answer. The report names the local gateway and responding hop addresses. Firewall identity stays unknown because routers and firewalls can both answer. An `inconclusive` result leaves room for ICMP filtering and silent hops. The first responding hop after the known gateway is a lead to compare against your own topology.

The JSON uses `schema_version` 1 and includes the same check outcomes as the text output, plus structured routes, per-stage timings when available, and raw interface counters. Both commands exit successfully when they can produce a report, even if the destination is unreachable. Consumers should read the individual check results.

For a bench rehearsal, run a check against the Windows service with it up, repeat with the service stopped, then unplug Ethernet and repeat over the Wi-Fi SSH session. Keep the same test URL. The expected sequence is HTTP 200, TCP failure with carrier still up, then carrier down with outbound checks skipped.

### Wi-Fi, nearby devices, and data exports

```sh
python3 monitor.py wifi-survey --interface wlan0
python3 monitor.py wifi-survey --interface wlan0 --refresh
python3 monitor.py local-devices --interface eth0 > neighbors-before.json
python3 monitor.py local-devices --interface eth0 > neighbors-after.json
python3 monitor.py compare-snapshots neighbors-before.json neighbors-after.json
```

The Wi-Fi survey shows the current association and cached access points with signal, channel, frequency, and security. Driver counters include transmit retries, transmit failures, and beacon loss when available. Missing counters are `null`. A refresh explicitly asks NetworkManager for a scan and can briefly compete with management traffic on the same radio. [NetworkManager Wi-Fi commands](https://networkmanager.pages.freedesktop.org/NetworkManager/NetworkManager/nmcli.html)

`local-devices` reads the current IPv4 neighbor cache. Entries are partial and may be stale. Comparing snapshots shows which IPv4 addresses appeared or disappeared from that cache. Use `network-check --json` to save a named before/after pair for a link or service, then use the same `compare-snapshots` command to see changed fields. Files belong to the operator and can be discarded after use.

### Investigate a possible address conflict

```sh
python3 monitor.py observe-neighbor --interface eth0 192.0.2.20 > neighbor-before.json
# Repeat after the symptom or after the next normal interaction with the device.
python3 monitor.py observe-neighbor --interface eth0 192.0.2.20 > neighbor-after.json
python3 monitor.py compare-snapshots neighbor-before.json neighbor-after.json
```

Each capture reads one IPv4 address from the selected interface's existing kernel neighbor cache. It sends no probes. The comparison requires the same address and interface and shows `changed`, `unchanged`, or `unknown` with both MAC observations and cache states. A changed MAC is a clue to investigate. Device replacement, failover, and cached entries can also explain it. Missing, failed, or ambiguous observations stay `unknown`. The two JSON files hold the evidence locally.

### Compare DNS and measure a local link

```sh
python3 monitor.py compare-dns --interface eth0 service.example 192.0.2.53 192.0.2.54
python3 monitor.py lan-throughput --interface eth0 192.0.2.20
python3 monitor.py lan-throughput --interface eth0 --download 192.0.2.20
```

DNS comparison makes one IPv4 query per eligible resolver and returns the IPv4 answer sets, per-resolver elapsed times, and errors. Different valid answer sets can occur with load balancing or split DNS. Throughput requires `iperf3` on the Pi and a listening server at the chosen on-link peer. The command uses one TCP stream, requests four seconds at up to 10 Mbps, and applies a 10-second process deadline. Use the result as a bounded throughput check. [iperf3 options](https://software.es.net/iperf/invoking.html)

`/v1/summary` includes `icmp_quality` for ping targets. No-echo rate uses attempted probes. Median absolute RTT change uses adjacent successful readings on the same path at the target's cadence. `/v1/baseline-comparison` exposes `suggested_latency_review_ms` when the matching healthy baseline has at least 20 latency readings. The value is p95 plus the difference between p95 and median. It is a starting point for review and leaves configured alert settings alone.
