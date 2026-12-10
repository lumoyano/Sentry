# Windows wired-host simulation

The spare PC can stand in for a server with two application VMs. The simulator gives each application a fast readiness endpoint and a separate functional check. Its second service stays healthy while you break the first. You can later point the same Sentry checks at the individual IPv4 addresses of real VMs.

## Start on Windows 10

1. Plug the spare PC and the Pi into the travel router’s LAN. Keep the router’s WAN disconnected. Use `ipconfig` on the spare PC and `ip -4 -br addr show eth0` on the Pi to get their actual Ethernet IPv4 addresses.
2. Copy `bench_host.py` to the spare PC. Check `python --version` in PowerShell. Install Python if needed. The simulator uses the standard library. [Python for Windows](https://docs.python.org/3.14/using/windows.html)
3. From the directory containing the script, run this command with the actual addresses. The example assumes the Windows Ethernet address is `.20` and the Pi Ethernet address is `.10`.

```powershell
python .\bench_host.py --bind 192.168.50.20 --allow 192.168.50.10
```

The process accepts requests only from the Pi’s Ethernet address. If Windows Firewall blocks the Pi, an administrator can allow only the Pi’s IP and the simulator’s TCP port. Run this in elevated PowerShell with the real addresses. [Microsoft firewall rule reference](https://learn.microsoft.com/en-us/powershell/module/netsecurity/new-netfirewallrule?view=win10-ps)

```powershell
New-NetFirewallRule -Name 'SentryBench8081' -DisplayName 'Sentry bench from Pi' `
  -Direction Inbound -Action Allow -Protocol TCP -LocalPort 8081 `
  -LocalAddress 192.168.50.20 -RemoteAddress 192.168.50.10
```

## Configure the Pi

Keep `interface = "eth0"` and the existing gateway entry. Replace the two existing service entries in the Pi’s `config.toml` with these, substituting the Windows Ethernet IP. The optional `[speed]` section uses the simulator’s fixed-size payload. Leave it out for readiness and application checks alone.

```toml
[[endpoints]]
name = "service_1"
role = "service"
url = "http://192.168.50.20:8081/service-1/ready"
expected_body = "ok"
hourly_url = "http://192.168.50.20:8081/service-1/check"
hourly_expected_body = "result=42"

[[endpoints]]
name = "service_2"
role = "service"
url = "http://192.168.50.20:8081/service-2/ready"
expected_body = "ok"
hourly_url = "http://192.168.50.20:8081/service-2/check"
hourly_expected_body = "result=63"

[speed]
url = "http://192.168.50.20:8081/speed.bin"
```

Use application checks that are small and free of persistent side effects, such as reading a known record or running a synthetic calculation. The hourly URL can use a different port on the same configured IPv4 address. On a real VM bench, use a separate entry per guest IP. Add an independent hypervisor check if you also need to see host-wide reachability.

## Run the scenarios

Type commands in the simulator’s PowerShell prompt. The program writes no log files and makes no outbound requests.

| Command | Service 1 | What to inspect |
| --- | --- | --- |
| `normal` | Readiness `200`, functional check `result=42` | `/v1/status` and hourly `program_checks` under `/v1/diagnostics`. |
| `down` | Readiness and functional check return `503` | `/v1/incidents` after two failed readiness checks. Service 2 should remain healthy. |
| `lag` | Replies are delayed by about 400 ms | `/v1/summary` shows the latency. If speed testing is enabled, this can trigger a normal-speed test. |
| `appfail` | Readiness stays `200`; the functional check returns `500` | `/v1/diagnostics` records the hourly functional failure while the readiness check stays healthy. |
| `slow` | Replies are delayed, and the test payload is paced at about 4 Mbps | `/v1/diagnostics` shows a slow transfer when speed testing is enabled and the shared budget allows it. |

Type `normal` to recover or `quit` to shut down. The hourly program checks make one request per configured application per hourly slot, one application at a time. For a short isolated rehearsal, temporarily set `hourly_interval_s = 60` at the top level of the Pi config, then restore `3600` after the test. To observe the first hourly result quickly, select `appfail` before starting a collector with a fresh demo database. It will run the hourly check after three regular rounds. An individual hourly failure is recorded in diagnostics. Five-second readiness and speed confirmation rules still drive incidents.
