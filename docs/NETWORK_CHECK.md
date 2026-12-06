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

### Trace toward a WAN destination

```sh
python3 monitor.py trace-path --interface eth0 192.0.2.30
python3 monitor.py trace-path --interface eth0 --json 192.0.2.30 > path.json
```

Choose one known destination beyond the network boundary you want to check. Tracing is a separate command and sends up to 12 ICMP probes, one per TTL, bound to the chosen interface. It uses the Linux `ping` already used by Sentry. `*` means that hop did not answer. The report names the local gateway and responding hop addresses. Firewall identity stays unknown because routers and firewalls can both answer. An `inconclusive` result leaves room for ICMP filtering and silent hops. The first responding hop after the known gateway is a lead to compare against your own topology.

The JSON uses `schema_version` 1 and includes the same check outcomes as the text output, plus structured routes, per-stage timings when available, and raw interface counters. Both commands exit successfully when they can produce a report, even if the destination is unreachable. Consumers should read the individual check results.

For a bench rehearsal, run a check against the Windows service with it up, repeat with the service stopped, then unplug Ethernet and repeat over the Wi-Fi SSH session. Keep the same test URL. The expected sequence is HTTP 200, TCP failure with carrier still up, then carrier down with outbound checks skipped.
