# Sentry Administration

The console is served under `/admin/` by the same loopback process as the read-only `/v1` API. It presents a navigation tree, a working pane, and an actions pane. View live profile status, paths, incidents, gaps, and diagnostic history before unlocking changes.

## Open the Pi console

Forward the existing loopback API over SSH and visit `http://127.0.0.1:8766/admin/`. The supervised Sentry API unit enables the console with `--admin`. For an unsupervised preview, add `--admin` to the normal `serve` command.

To unlock configuration changes, run this from the Pi's terminal or an existing SSH session. The command prints a private token for that deployment. Paste it in **Admin access** in your browser tab; keep it out of shared logs and screenshots.

```sh
python3 ~/sentry-wifi/current/monitor.py --config ~/sentry-wifi/wifi.toml admin-token
```

The token stays in tab memory until the tab reloads or you lock the controls. The console accepts local HTTP hosts over the SSH tunnel and requires a same-origin request and token for changes.

## Manage the system

| Page | What you can do |
| --- | --- |
| Overview | See connection freshness and target reachability on each path. |
| Monitored targets | Add, edit, or remove a host or application. Set IP or URL, cadence, expectations, and incident policy. Shared targets display their inventory file. |
| Sampling & thresholds | Set collection timing, confirmation counts, history retention, daily baseline, and speed-test limits. |
| Diagnostics & baselines | Request a manual baseline or speed test, then review the queue and recent results. Requests use the collector's existing budget and configuration. |
| Incidents & gaps | Open incident history, download closed reports, and see gaps separately. |
| Collector services | Start, stop, or restart the configured Wi-Fi and Ethernet collector units under the Pi user account. |
| Configuration files | Edit TOML directly for routing, shared inventory, or advanced settings. The panel validates changes across affected profiles before saving. |

Saving writes the configuration atomically and checks for conflicting edits. Use **Restart changed collectors** to apply the settings to the running process. Database paths, interface IDs, and inventory paths are deployment settings. Editing a shared target applies to every profile that uses that inventory after those collectors restart. Removing a target closes any existing open incident as a configuration change and preserves the recorded evidence.

Form edits normalize TOML layout. Use the configuration editor to keep the surrounding comments and formatting when making a manual edit.
