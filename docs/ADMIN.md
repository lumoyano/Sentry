# Sentry Administration Setup

Use the **ⓘ Setup** button in the upper-right corner or press **F1** to open this guide. You can leave the guide open while following the steps. Select a command and press **Ctrl+C** to copy it.

## 1. Connect to the Pi

Run **Sentry Admin Setup.exe** once on Windows. Open **Sentry Admin** from the Start menu. Choose **Find my Pi** for a local connection, or enter the Pi's address and username. **Advanced** contains the SSH and API ports, key-file picker, and adapter override. On future launches Admin reconnects to the saved Pi.

Compare a new device fingerprint with a trusted copy before approving it. On the Pi, you can read the usual Ed25519 fingerprint with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`. Admin uses the Windows SSH agent or an existing key, and prompts inside the app for a key passphrase or the Pi SSH password if needed.

The supervised Pi release can enable discovery at installation with `sh deploy/install-discovery.sh wlan0` or `sh deploy/install-discovery.sh wlan0 eth0`. Discovery replies on the chosen local networks. **Find my Pi** searches active Wi-Fi and Ethernet addresses, including direct IPv4 link-local Ethernet. If the network blocks discovery, enter the Pi address in the same window.

For source development, install `requirements-desktop.txt` and run `python admin_desktop.py`. The existing `--port` option connects to a local API port for bench testing or an externally managed connection.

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

### Setup Mode

Setup Mode gives you a temporary Wi-Fi path into Admin. Ethernet uses its Sentry profile and Wi-Fi collection pauses while the hotspot runs. The Pi keeps your saved roles, settings, and history. If you can still reach Admin, **Configuration → Administration → Start next boot in Setup Mode** schedules the same mode without a USB stick.

#### Prepare a Setup Mode USB stick on Windows

1. Use a USB stick formatted **FAT32**. In File Explorer, open **This PC**, right-click the USB drive, and choose **Properties** to check its file system. If the drive uses another file system, use a spare FAT32 stick or back up everything before formatting. Formatting erases the drive.
2. Rename the drive to **`SENTRYSETUP`**. This is the **volume label**, shown beside the drive letter in File Explorer.
3. Put a file named **`SENTRY-SETUP.TXT`** directly on the drive, for example `E:\SENTRY-SETUP.TXT`. It can be empty. In File Explorer, select **View → Show → File name extensions** so you can verify it ends in a single `.TXT`. You can use **Configuration → Administration → Prepare Setup Mode USB…** in Sentry Admin to create the file.
4. Eject the drive safely. Keep the management Wi-Fi name and password somewhere you can find them when you are away from the usual network.

The Pi needs the [USB boot helper installed once](CONNECTIONS.md#enable-the-setup-mode-usb-trigger), a Sentry release that supports Setup Mode, and a configured password-protected **Sentry Management** NetworkManager profile. The profile's SSID is the name you join in Windows.

#### Use the thumbstick when you cannot reach the Pi

1. Shut down the Pi. Insert the stick into the powered-off Pi, then turn it on.
2. Join the Pi's management Wi-Fi from Windows and open **Sentry Admin → Find my Pi**. If discovery gets no reply, enter the IPv4 gateway listed for that Wi-Fi network in Windows. Sign in as usual and use **Unlock** to make changes.
3. In **Configuration → Administration**, use **Edit roles for after Setup Mode…** to adjust the saved roles if needed. Remove the stick, then choose **Exit Setup Mode…**. The confirmation shows the roles that will take effect and whether the hotspot will close. Setup Mode persists across reboots until you exit it.

During a planned maintenance window, test the stick once while another way into the Pi is available. Verify **Setup Mode active** in Admin before relying on it in the field.

#### Prepare the Pi for a presentation from Windows

1. Join the Opal's regular Wi-Fi. Leave the Pi connected to a LAN port on the Opal.
2. Double-click [Presentation Setup.cmd](../deploy/Presentation%20Setup.cmd). It defaults to `redleader@192.168.8.128`. Authenticate with your Pi SSH credentials when prompted.
3. Save the Wi-Fi name, password, and Pi address displayed in the terminal. The launcher verifies that the management hotspot is active and leaves Ethernet assigned to Sentry. The Pi keeps its hotspot running when your PC switches networks.

To restore the prior interface roles, reconnect to the Opal and run the launcher with `-Restore`. If the Pi's Ethernet address changed, pass `-PiAddress <new-address>`. Keep the launcher and `presentation-setup.ps1` in the same folder.

## 3. Run a portable assessment

Assign the test interface to **Portable** and the other interface to **Admin** under **Configuration → Administration → Change mode or interface roles…**. Plug Ethernet into the test jack or join the test Wi-Fi using the Pi's configured client profile. Open **Operations → Portable sessions** over the admin connection. Each new link starts an assessment and records IPv4 prefixes, gateway, DNS, and available switch and port advertisements. Sentry waits briefly for IPv4 and records if it saw only a link-local address or no address.

The **Current assessment** section identifies the assessment on the test link. Its **Stop** and **Run Bash file** buttons act on that assessment while you browse **Session history**. **Run again** starts another facts-only assessment, and **Run with targets** also checks the selected interface's configured hosts and HTTP paths. Stopping a run, switching modes, or losing the test link saves the partial assessment as aborted with its reason in the history list. Open a history row to view or save JSON and readable text. Sessions live in `.portable/sessions.sqlite3` beside the Pi's primary profile.

To add a trusted local Bash diagnostic, install a regular file named `portable-diagnostic.sh` next to the Pi's primary profile, owned by the service account or root and writable only by its owner. With the test link still connected and the assessment complete, click **Run Bash file**. The file runs once per assessment as the existing Sentry user, with `SENTRY_INTERFACE` and `SENTRY_SESSION_ID` available. Sentry saves up to 32 KiB of combined output and the exit status. The 20-second time limit, **Stop**, and test-link loss end the run. Connecting a cable starts only the built-in assessment.

## 4. Open the dashboard from either Pi interface

1. In Admin, unlock the Pi and open **Configuration → Dashboard data → Set up Grafana on this Pi…**. The installer needs 64-bit Raspberry Pi OS, about 1 GiB of free space, and internet access on the Pi for Grafana and Infinity. It runs as the existing supervised Pi user.
2. When setup completes, copy the displayed temporary Grafana password. Use **Open via Wi-Fi** or **Open via Ethernet** and sign in as `admin`. Replace the temporary password in Grafana, then click **I signed in** in Admin to clear its bootstrap copy. Reopening setup before confirming sign-in recovers the same temporary password.
3. Bookmark either URL. Both addresses open the same dashboard on port 3000 by default, and the dashboard keeps refreshing after Admin closes. **Test dashboard connection** checks both addresses from your workstation. Use these HTTP links on your trusted local networks.
4. Use **Feed settings…** to configure the separate read-only Sentry API. The guided setup enables it on Pi loopback when it is off and uses the existing listener if already configured. If you change its address or replace its data token, run setup again to refresh the Grafana data source.

The following manual import is available for an existing Grafana server. Its server must be able to reach the read-only feed.

### Import the network health dashboard

1. Install the [Infinity data source](https://grafana.com/grafana/plugins/yesoreyeram-infinity-datasource/) on your Grafana server and create a data source named **Sentry JSON**. Use Grafana 12.4 or later with a compatible Infinity release.
2. In the data source connection settings, set **Base URL** and **Allowed hosts** to the origin the Grafana **server** can reach, such as `http://127.0.0.1:8770` when the SSH tunnel terminates on the Grafana host. Use **Copy Sentry API URL** and omit the `/v1/` suffix to get the listener's origin. If Grafana reaches the feed through a different address or HTTPS proxy, enter that origin instead. Infinity sends the requests from Grafana, so leave the feed's browser origin blank for this setup.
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
