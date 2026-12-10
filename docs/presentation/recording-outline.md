# Sentry recording outline

| Time | On screen | What to explain |
| --- | --- | --- |
| 0:00–0:35 | Sentry title and Admin workflow diagram | Sentry checks network targets on a schedule and writes each observation to SQLite. |
| 0:35–1:35 | **Monitoring → Monitored targets** | Choose the active connection profile. Show a monitored target and its check interval. |
| 1:35–3:00 | **Operations → Logs → Regular checks**, then **Incidents** | Open a check and point out its timestamp, outcome, latency, and HTTP status or failure reason. If a recovered incident is available, open it and show its failure and recovery evidence. |
| 3:00–3:30 | Grafana data path diagram | Grafana queries the same history over the read-only Sentry API. |
| 3:30–5:00 | **Sentry Network Health** in Grafana | Choose the populated profile and time range. Show latency, check outcomes, and the matching incident when available. |

If recording on the local bench, introduce it as a simulation with two local HTTP services. The monitored application briefly slows down and returns HTTP 503 before recovering. The control application stays available. Sentry generates the check history and incident from those responses in real time.
