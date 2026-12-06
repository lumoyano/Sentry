# Sentry Administration Setup

Use the **ⓘ Setup** button in the upper-right corner or press **F1** to open this guide. You can leave the guide open while following the steps. Select a command and press **Ctrl+C** to copy it.

## 1. Connect to the Pi

The desktop app connects through a local port. If **Connections** already shows your Pi's profiles, the tunnel is ready. Otherwise, run this in PowerShell and leave that terminal open. Replace `<pi-user>` and `<pi-wifi-ip>` with the Pi's SSH username and Wi-Fi address.

```sh
ssh -N -L 127.0.0.1:8766:127.0.0.1:8766 <pi-user>@<pi-wifi-ip>
```

Open another PowerShell window in the Sentry folder on the workstation to start the app.

```powershell
python admin_desktop.py
```

The app needs Python with Tk. Use `--port` if your local SSH tunnel listens on a port other than `8766`. If the connection fails, check that the SSH terminal is still open, then click **Refresh** or press **F5**. The supervised Pi API uses `--admin`.

## 2. Unlock and navigate

To make changes, run this from a separate PowerShell window to retrieve your admin token. Paste the printed token into **Unlock**. The desktop app keeps it in memory until you lock or close the window.

```sh
ssh <pi-user>@<pi-wifi-ip> "python3 ~/sentry-wifi/current/monitor.py --config ~/sentry-wifi/wifi.toml admin-token"
```

Pick Wi-Fi or Ethernet from **Connection profile** at the top. Select a row and choose **Properties…** or double-click the row.

- **Monitoring** shows connections, target paths, monitored targets, and sampling settings.
- **Operations** shows incidents, gaps, diagnostics, and collector services. You can request a baseline or speed test and export closed incident reports.
- **Configuration** contains the advanced TOML editor and dashboard data settings.

After saving a target or sampling change, click **Restart changed collectors** to apply it. A shared target affects every profile that uses that inventory. Removing a target preserves incident evidence and closes any open incident for that target as a configuration change.

Open **Operations → Diagnostics and baselines → Regular checks** to see recent checks for the selected profile, including link, host, and application results. Each row shows when the check ran, its outcome, latency, HTTP status when available, and any failure or skip reason. Use **F5** to fetch the latest results. Targets on separate schedules appear in the rounds when their checks are due.

## 3. Publish dashboard data

1. Open **Configuration → Dashboard data → Properties…** and check **Enable dashboard listener**.
2. Choose `127.0.0.1` for a tunnel or reverse proxy. Choose the Pi's LAN address for direct access from that LAN. Keep port `8770` unless another port is needed.
3. If a browser dashboard uses a different origin, enter its exact origin including the port when applicable, such as `https://dashboard.example` or `http://localhost:5173`.
4. Click **Apply**, then use **Copy URL** and **Copy data token**. Give the dashboard the URL and send the token in its `Authorization: Bearer` header.

The feed is read-only and uses a separate token from the admin console. **Apply** takes effect immediately. If the new address or port is unavailable, the previous listener keeps running. The Pi saves the choice in `dashboard-feed.json` beside the primary profile.

For a dashboard on the workstation with a loopback listener, forward the feed port through SSH in its own terminal. The dashboard then uses `http://127.0.0.1:8770/v1/` on the workstation. Keep the existing management tunnel on port `8766`.

```sh
ssh -N -L 127.0.0.1:8770:127.0.0.1:8770 <pi-user>@<pi-wifi-ip>
```

For encrypted access, use SSH forwarding or an HTTPS reverse proxy in front of the loopback listener. To verify the feed, request `/v1/connections` with the data token. The response lists the connection profiles.
