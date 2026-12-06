# Sentry Administration

The desktop administrator uses a navigation tree, lists, and Properties dialogs. It runs on the workstation or on the Pi's desktop with Python and Tk. Status is available as soon as it connects. Configuration changes and collector controls require the admin token.

## Connection

From the workstation, forward the Pi's management port over SSH. Use the actual Pi username and address. Reuse the existing tunnel when it already forwards this port.

```sh
ssh -N -L 127.0.0.1:8766:127.0.0.1:8766 <pi-user>@<pi-wifi-ip>
```

From the Sentry checkout on the workstation, open the desktop administrator.

```powershell
python admin_desktop.py
```

Use `--port` if the local tunnel listens on a different port. The supervised Pi API uses `--admin`. On the Pi, retrieve the existing token with the following command and paste it in **Unlock**. The desktop app holds the token in memory until you lock it or close the window.

```sh
python3 ~/sentry-wifi/current/monitor.py --config ~/sentry-wifi/wifi.toml admin-token
```

## Desktop views

| View | Operation |
| --- | --- |
| Connections, Target paths | Review link freshness and the route and outcome for each monitored path. |
| Monitored targets | Add or edit a host or application. Set its cadence, HTTP expectations, and incident policy. |
| Sampling and thresholds | Set the connection name, resolver, sampling, retention, baseline, and speed-test limits. |
| Diagnostics and baselines | See recent checks, baseline windows and speed tests. Request a manual test. |
| Incidents, Collection gaps | Review history and save closed incident reports to a local file. |
| Collector services | Start, stop, or restart a configured Pi collector. |
| Configuration files | Open and validate advanced settings in a TOML editor. |
| Dashboard data | Configure a separate read-only listener and copy its URL or access token. |

Select a record and choose **Properties** or double-click it. Saving validates settings and checks for concurrent edits. Use **Restart changed collectors** to apply edits. Edits to a shared target cover each profile that uses its inventory. Removing a target preserves incident evidence and closes an open incident as a configuration change.

## Dashboard data listener

Under **Configuration → Dashboard data → Properties**, enable the listener, choose a specific Pi IPv4 address and TCP port, and click **Apply**. The default address is `127.0.0.1`. Apply starts or stops the listener immediately and saves the choice across API restarts. If a new address or port is unavailable, the previous listener keeps running. Settings are stored beside the Pi's primary profile in `dashboard-feed.json`.

The listener provides the existing `/v1/` read-only routes and uses a separate bearer token. Copy the base URL and token with the buttons on the Dashboard data page. If a browser dashboard is served from a different origin, enter its exact origin such as `https://dashboard.example`. The dashboard frontend is served separately. Use a loopback listener with an SSH tunnel or HTTPS reverse proxy for encrypted access. Selecting a LAN address serves HTTP directly on that interface.

```sh
curl -H "Authorization: Bearer $SENTRY_DASHBOARD_TOKEN" http://127.0.0.1:8770/v1/connections
```
