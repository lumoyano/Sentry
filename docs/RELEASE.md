# Sentry release acceptance

The release target is the Raspberry Pi 5 deployment on Raspberry Pi OS. The Pi needs Python 3.11 or newer at `/usr/bin/python3`, NetworkManager with IPv4 link-local support, systemd user services, OpenSSH, `ip`, and `ping`. Build the Windows distribution with `python -m pip install -r requirements-windows-build.txt` and `powershell -File deploy/build-windows.ps1`. Distribute `.state/windows-package/dist/Sentry Admin Setup.exe`. Admin users open it from the Start menu.

## Before the bench run

1. Record the candidate commit with `git rev-parse HEAD` and run `python -B -m unittest -q` in that checkout. Run `python3 -B -m unittest -q test_portable_script` on Linux to exercise Bash output and the deadline.
2. Use the supervised [Pi setup](CONNECTIONS.md#keep-sentry-running-on-the-pi). The user service expects `wifi.toml` for `wlan0` and `home-ethernet.toml` for `eth0` under `~/sentry-wifi/`. Give each its own SQLite path. Keep configuration and data outside the versioned source directory.
3. Confirm the installed units point at the candidate checkout. Check `systemctl --user status sentry-api.service` and the collector units for the selected roles. Review existing profiles for explicit cadence and retention settings. Set the intended 30-second cadence and update incompatible target intervals before the run.

## Bench checks

| Area | What to verify |
| --- | --- |
| Windows launch and discovery | Install using Sentry Admin Setup, then launch from Start. No console should appear. Find the Pi over Wi-Fi and direct Ethernet with both Windows adapters active. Repeat after an address change and a Pi reboot. Verify manual entry when multicast is blocked. |
| Interfaces and admin | On the default role setup, confirm that Ethernet collects and reach the desktop admin console through the Wi-Fi hotspot. Reach the same authenticated console over a direct Ethernet cable. Check that both interfaces can collect when assigned Sentry and that choosing Portable stops the collectors. |
| Setup Mode | With both interfaces set to Sentry, arm the next boot and verify an API service restart leaves the request pending. Reboot and connect from Windows on the hotspot. Check Ethernet collection and Wi-Fi pause. Repeat from an unplanned power-off with the prepared USB stick and confirm a normal USB stick leaves saved roles in place. Remove the Setup stick, exit, and verify both saved roles and monitoring history. |
| Configuration reset | With disposable bench profiles, confirm the reset clears configured checks and leaves recorded history and the authenticated management connection available. |
| Monitoring and device checks | With the configured target reachable, confirm the regular ping and hourly HTTP result show separately. Use the [wired-host simulator](WIRED_HOST.md) to interrupt a configured service while its host remains reachable. Confirm an incident opens on the affected check and closes after recovery. |
| Baselines and speed | Review the standalone daily snapshot and the overnight reference in **Operations → Logs**. If a speed peer is configured, confirm the stored transfer result or the reason it was skipped. |
| Portable mode | Connect the test link and confirm an assessment starts. Watch it from the other interface, then drop the test link during an in-progress run. Confirm the partial session is marked **Aborted** and can be reopened and exported. If Bash is enabled, confirm one manual run saves its output and exit status. |
| Dashboard | [Set up Grafana on the Pi](ADMIN.md#4-open-the-dashboard-from-either-pi-interface) and sign in via both Pi addresses. Check one address while the other interface is disconnected. Verify a new address works after refreshing Admin. Close Admin, reboot the Pi, and verify Grafana resumes. Retry an interrupted setup. Match a recorded incident to its evidence, expand **Operational events**, and check that a stopped collector becomes stale after three configured intervals. |
| Restart and persistence | With configuration and recorded history in place, reboot the Pi. Verify the saved roles and schedules resume, SSH and the admin token still work, and prior incidents, baselines, and portable sessions remain readable. Record the time of the last pre-reboot and first post-reboot monitoring samples. |

A restart can lose work still in progress. Sentry keeps committed observations and marks interrupted Portable runs as aborted. Monitoring records a gap when the time between saved observations exceeds its gap threshold. An incident spanning a gap has incomplete coverage. A daily snapshot missed during downtime remains missed. Record any observed gap and the associated interface with the candidate commit.
