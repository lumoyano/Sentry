# Sentry Administration Setup

Use the **ⓘ Setup** button in the upper-right corner or press **F1** to open this guide. You can leave the guide open while following the steps. Select a command and press **Ctrl+C** to copy it.

## 1. Connect to the Pi

Start the desktop app and choose **Connect…**. Enter the Pi’s IP address or DNS hostname and its SSH username. Keep SSH port `22` and Pi management API port `8766` unless the Pi uses different values. You can specify an SSH key file or use your OpenSSH defaults.

On Windows, OpenSSH opens its own window for host-key verification, passwords, and key passphrases. Verify a new host key against the Pi before accepting it. Keep that SSH window open while using the connection. On Linux, the direct option uses existing noninteractive SSH credentials, such as an SSH agent. Sentry’s **Unlock** still uses the separate Sentry admin token.

If somebody already opened a local SSH tunnel, choose **Connect… → Use existing tunnel**. The desktop app uses the local port configured at startup. To open a tunnel yourself, run this in PowerShell and leave that terminal open. Replace `<pi-user>` and `<pi-wifi-ip>` with the Pi's SSH username and Wi-Fi address.

```sh
ssh -N -L 127.0.0.1:8766:127.0.0.1:8766 <pi-user>@<pi-wifi-ip>
```

Open another PowerShell window in the Sentry folder on the workstation to start the app.

```powershell
python admin_desktop.py
```

The app needs Python with Tk. Use `--port` if your local SSH tunnel listens on a port other than `8766`. The supervised Pi API uses `--admin`.

### Discover the Pi on a LAN

On the Pi, enable discovery for the interface you want to announce. This example runs it in the foreground on Wi-Fi. Use `eth0` for Ethernet. Override the printed device name and SSH/API connection details with `--name`, `--ssh-user`, `--ssh-port`, and `--api-port` if needed.

```sh
cd ~/sentry-wifi/current
python3 monitor.py announce-admin --interface wlan0
```

For persistent discovery on a supervised Pi, copy `deploy/systemd/sentry-admin-discovery@.service` to `~/.config/systemd/user/`, run `systemctl --user daemon-reload`, and enable `sentry-admin-discovery@wlan0.service` with `systemctl --user enable --now`. Discovery is opt-in and the service replies only to local IPv4 multicast requests. The reply carries a device name and SSH connection details. SSH verifies the device independently before authentication.

In the desktop app, choose **Connect… → Discover on LAN**, then select the device in **Discovered devices** to fill in the connection form. The app checks the workstation’s local IPv4 adapters. Enter a specific desktop IPv4 address to limit discovery to that adapter. Guest Wi-Fi, separate subnets, and networks that block multicast may require entering the Pi’s address manually.

## 2. Unlock and navigate

To make changes, run this from a separate PowerShell window to retrieve your admin token. Paste the printed token into **Unlock**. The desktop app keeps it in memory until you lock or close the window.

```sh
ssh <pi-user>@<pi-wifi-ip> "python3 ~/sentry-wifi/current/monitor.py --config ~/sentry-wifi/wifi.toml admin-token"
```

Pick Wi-Fi or Ethernet from **Connection profile** at the top. Select a row and choose **Properties…** or double-click the row.

- **Monitoring** shows collection settings and monitored targets.
- **Operations** shows logs, incidents, gaps, and Portable sessions. You can request a baseline or speed test and export closed incident reports.
- **Configuration** contains mode and interface roles, the advanced TOML editor, and dashboard data settings.

On **Monitoring → Collection settings**, select a profile to see its assigned role, live link, and collector freshness. Unlock to edit checks and control the selected collector. **Idle** means the interface is assigned to Admin or Portable. **Stale** means the collector’s last reading has aged past the freshness window. The **Interface roles** dialog explains invalid combinations before you can apply them.

After saving a target or sampling change, **Restart changed collectors** applies changes to running, managed Sentry collectors. **Monitoring → Collection settings** shows which saved changes need a restart, which take effect the next time a collector starts, and which need an external restart. Editing a shared target affects every profile that uses the inventory. Use **Select tests by target…** to opt a target in or out for just the selected profile. Removing a target preserves incident evidence and closes any open incident for that target as a configuration change.

For a device and its optional application check, select the connection profile and choose **Monitoring → Monitored targets → Add device…**. Enter a target ID and IPv4 address. An optional HTTP(S) URL on that same address uses the hourly schedule and expects HTTP 200 unless you specify another status. The ping uses the profile's regular schedule. Each check has independent incident evidence. Use **Add advanced target…** for gateways, uplinks, DNS names, standalone services, or an entry in a shared target inventory.

Use **Configuration → Configuration files → Reset monitoring settings…** to reset monitoring settings across all profiles. Review the summary and confirm. The reset clears configured targets and speed settings and detaches shared target inventories. It keeps the inventory files, retention policy, SQLite history, credentials, interface roles, dashboard feed, and current management connection. Select **Restart changed collectors** to apply the defaults to running, managed Sentry collectors.

Open **Operations → Logs → Regular checks** to see recent checks for the selected profile, including link, host, and application results. Each row shows when the check ran, its outcome, latency, HTTP status when available, and any failure or skip reason. Use **F5** to fetch the latest results. Targets on separate schedules appear in the rounds when their checks are due.

Double-click a connection, path, regular check, diagnostic run, baseline, speed test, incident, or collection gap to open its recorded data. You can also select a row and press **Enter**. The **Readable** tab groups labeled fields and lets you expand details. The **JSON** tab shows the original record. Use **Copy readable text** or **Copy JSON** to copy either format. A regular check includes its full collection round, and an incident includes its saved evidence. Use **Save report…** in the incident list to export a closed incident's Markdown report.

Regular checks and Target paths show each name with its destination. Incidents show the destination and the recorded opening path. Open an incident to review its opening and recovery routes separately, including the interface, source IPv4, and any next hop. A route marked unavailable has no matching recorded route evidence. HTTP destinations omit URL query parameters in result data.

Under **Monitoring → Collection settings → Properties…**, use **Scheduled checks** to control regular probes, hourly service checks, and baseline capture independently. Open **Speed tests** to enable Cloudflare or select a custom endpoint. Hourly, daily baseline, and latency-triggered transfers each have their own switch. Cloudflare needs a WAN route and a DNS resolver on the selected interface. New speed configurations default to 30 attempts per rolling 24 hours.

Hourly checks start on the hour for Wi‑Fi and at the half hour for Ethernet. A speed transfer waiting on cooldown or another transfer can run later in its scheduling window. **Logs → Baselines** shows the daily snapshot and the reference built from regular samples. **Logs → Speed tests** shows the latest and next scheduled runs, throughput, and skip reasons. **Incidents** shows the recorded failure and recovery status alongside the observed duration.

Click a table heading to sort and click again to reverse. Drag a heading onto another column to move it. The desktop remembers the column order separately for each table. The **Timezone** and **Timestamps** controls apply to all tables and readable record details, with UTC and Full as the defaults.

## 3. Run a portable assessment

Assign the test interface to **Portable** and the other interface to **Admin** under **Configuration → Administration → Change mode or interface roles…**. Plug Ethernet into the test jack or join the test Wi-Fi using the Pi's configured client profile. Open **Operations → Portable sessions** over the admin connection. Each new link starts an assessment and records IPv4 prefixes, gateway, DNS, and available switch and port advertisements. Sentry waits briefly for IPv4 and records if it saw only a link-local address or no address.

The **Current assessment** section identifies the assessment on the test link. Its **Stop** and **Run Bash file** buttons act on that assessment while you browse **Session history**. **Run again** starts another facts-only assessment, and **Run with targets** also checks the selected interface's configured hosts and HTTP paths. Stopping a run, switching modes, or losing the test link saves the partial assessment as aborted with its reason in the history list. Open a history row to view or save JSON and readable text. Sessions live in `.portable/sessions.sqlite3` beside the Pi's primary profile.

To add a trusted local Bash diagnostic, install a regular file named `portable-diagnostic.sh` next to the Pi's primary profile, owned by the service account or root and writable only by its owner. With the test link still connected and the assessment complete, click **Run Bash file**. The file runs once per assessment as the existing Sentry user, with `SENTRY_INTERFACE` and `SENTRY_SESSION_ID` available. Sentry saves up to 32 KiB of combined output and the exit status. The 20-second time limit, **Stop**, and test-link loss end the run. Connecting a cable starts only the built-in assessment.

## 4. Publish dashboard data

1. Open **Configuration → Dashboard data → Properties…** and check **Enable dashboard listener**.
2. Choose `127.0.0.1` for a tunnel or reverse proxy. Choose the Pi's LAN address for direct access from that LAN. Keep port `8770` unless another port is needed.
3. If a browser dashboard uses a different origin, enter its exact origin including the port when applicable, such as `https://dashboard.example` or `http://localhost:5173`.
4. Click **Apply**. Use **Copy Sentry API URL** for clients that read the feed directly and **Copy data token** for the `Authorization: Bearer` header. Use **Grafana setup…** to open the import steps from this page.

The feed is read-only and uses a separate token from the admin console. **Apply** takes effect immediately. If the new address or port is unavailable, the previous listener keeps running. The Pi saves the choice in `dashboard-feed.json` beside the primary profile.

For a dashboard on the workstation with a loopback listener, forward the feed port through SSH in its own terminal. The dashboard then uses `http://127.0.0.1:8770/v1/` on the workstation. Keep the existing management tunnel on port `8766`.

```sh
ssh -N -L 127.0.0.1:8770:127.0.0.1:8770 <pi-user>@<pi-wifi-ip>
```

For encrypted access, use SSH forwarding or an HTTPS reverse proxy in front of the loopback listener. To verify the feed, request `/v1/connections` with the data token. The response lists the connection profiles.

### Import the network health dashboard

1. Install the [Infinity data source](https://grafana.com/grafana/plugins/yesoreyeram-infinity-datasource/) on your Grafana server and create a data source named **Sentry JSON**. Use Grafana 12.4 or later with a compatible Infinity release.
2. In the data source connection settings, set **Base URL** and **Allowed hosts** to the origin the Grafana **server** can reach, such as `http://127.0.0.1:8770` when the SSH tunnel terminates on the Grafana host. **Copy Grafana base URL** gives you the listener's origin without `/v1/`. If Grafana reaches the feed through a different address or HTTPS proxy, enter that origin instead. Infinity sends the requests from Grafana, so leave the feed's browser origin blank for this setup.
3. Choose **Bearer token** authentication and paste the dashboard data token from Sentry. Select **Save & test**. The [Infinity connection settings](https://grafana.com/docs/plugins/yesoreyeram-infinity-datasource/latest/configure/) cover proxy and TLS settings.
4. Select **Dashboards → New → Import** and upload [`sentry-network-health.json`](../dashboards/sentry-network-health.json). In the desktop admin app, **Copy import file path** gives you the path to paste into the file picker. Select **Sentry JSON** when prompted, then choose the interface and target. The dashboard refreshes every ten seconds by default. The baseline panels default to 30 days.

**Connection freshness** marks stale collectors after three configured intervals. Use the **Details** cell inspector to read incident evidence and expand **Operational events** for diagnostic runs and collection gaps. The target selector filters latency, check outcomes, baseline latency, and incidents. Narrow the time range to review older rows in a busy event or incident list.

### Dashboard feed queries

| Endpoint | Returns |
| --- | --- |
| `/v1/dashboard/profiles` | Interface roles, freshness, and configured cadence |
| `/v1/dashboard/targets` | Configured targets and their latest results without URL query strings |
| `/v1/dashboard/metrics` | Bucketed latency and counts by outcome, with nulls for missing observations |
| `/v1/dashboard/baselines` | Daily baseline latency by target and measured route |
| `/v1/dashboard/throughput` and `/v1/dashboard/baseline-throughput` | Measured transfer rates and daily baseline transfer rates |
| `/v1/dashboard/events` | Diagnostic runs and collection gaps |
| `/v1/dashboard/incidents` and `/v1/dashboard/incident-trend` | Incidents overlapping the selected range, plus counts of starts and confirmed recoveries |

Historical endpoints accept `profile` and an inclusive `from` and exclusive `to` in Unix milliseconds, up to 366 days. They default to the latest 24 hours. Use `target` for one monitored target or `*` for all on applicable routes. For events and incidents, a returned `next_before` can be passed as `before` with the same range and filters. The table endpoints return up to 200 rows per page. Metrics summarize up to the newest 20,000 raw rounds and return `truncated` and `loaded_from` when relevant. Use a shorter range for full detail where readings are dense.
