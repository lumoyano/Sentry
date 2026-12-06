# Sentry approval backlog

This backlog records the earlier review draft. See [the current implementation](../README.md) for the handwritten plan's API-first scope and diagnostics schedules.

The draft design is in [DESIGN.md](DESIGN.md). All items are proposed. The default release is a workstation-tested collector, browser dashboard, and two rehearsed bench faults. Build and test in `D:\Sentry`. Deploy each approved candidate over Wi-Fi SSH while the operator handles the physical bench work.

## Decisions for approval

| ID | Decision | Proposed default | Consequence to review |
| --- | --- | --- | --- |
| A1 | Bench and access | Travel-router Ethernet LAN with WAN unplugged. Spare PC serves `health.txt`. The regular Wi-Fi LAN carries Pi SSH and the browser tunnel. Keep the local GUI as a fallback. | Requires the two subnets to stay distinct and the gateway signal to be checked on the actual router. |
| A2 | Scope and runtime | Keep Python 3.11, SQLite, standard-library HTTP, two foreground processes, and an offline dashboard. Required live scenarios are Ethernet loss and local HTTP loss. | Gateway evidence supports the second scenario. DNS becomes live only if the bench has a reliable known-answer resolver. |
| A3 | Sampling and retention | Five-second collector and UI cadence, one second per network probe, two rounds to open and recover, 15 seconds to stale, seven days of raw history. | A short fault can show in history without opening an incident. Measure transition times and capacity before changing these defaults. |
| A4 | Evidence and reports | Keep sampled downtime, explicit coverage, opening and recovery evidence, Markdown and JSON incident exports. Keep the data private by default and redact classroom artifacts. | A collector gap can make elapsed time longer than sampled downtime. The report shows both when coverage is incomplete. |
| A5 | Deployment and startup | Copy a pinned Git SHA into the existing Pi account and keep state separate. Start manually for the demo and keep the API local through SSH forwarding. | Automatic startup or access changes require their own review. |

Suggested first approval batch is **A1–A5** plus **B01–B04**. B01 and B02 can proceed in parallel. A live fault claim waits on bench evidence from B01 and B03. The remaining required items can be approved in the same pass or reviewed after the first live slice.

## Required build items

| ID | Item and owner | Depends on | Complete when |
| --- | --- | --- | --- |
| B01 | **Prepare the bench** · Operator, with Codex over SSH | A1 | Wire the Pi and spare PC to the travel router, record their LAN addresses, and start the disposable HTTP service. Record an Ethernet-bound baseline, test the gateway signal, pull/reseat the Pi Ethernet cable with SSH still connected, and confirm HTTP loss and recovery without Wi-Fi fallback. Reset to a healthy baseline. |
| B02 | **Create project skeleton and fixture mode** · Codex | A2–A4 | Use the Sentry task branch. Add validated TOML config, separate fixture/live databases, ignore rules for local state, and three `/v1` read endpoints. Workstation tests cover read bounds, source labeling, fresh/stale/empty fixtures, and persistence after API restart. |
| B03 | **Deploy the first live slice** · Codex, with operator for cable pull | B01, B02, A5 | The Pi runs carrier and Ethernet-bound HTTP probes under the current account, stores rounds in SQLite, and serves them through `/v1` and the SSH tunnel. One cable pull opens and closes one live link incident. Record the deployed SHA, actual timing, and route evidence. |
| B04 | **Complete collector and restart behavior** · Codex | B02 and the live observations from B03 | Add the verified gateway check, incident classification, bounded daily pruning, and missed-round accounting. Test an isolated service failure, single timeout, unknown check, conflicting evidence, restart with an incident open, and restart after recovery. Gap-covered time stays out of sampled downtime. |
| B05 | **Build the offline dashboard** · Codex | B02 fixture contract, confirm against B03 | Serve all assets locally. Display source, status, one latency chart with gaps, and recent incidents with evidence and duration. Verify healthy, open, closed, stale, and empty states via the daily PC without travel-router WAN. |
| B06 | **Implement incident exports** · Codex | B04 | An operator can export a stored incident by stable ID to Markdown and JSON. Test open, closed, and incomplete coverage examples. The same snapshot yields consistent values in both formats after raw sample pruning. |
| B07 | **Rehearse, soak, and freeze the candidate** · Operator and Codex | B04–B06 | Repeat each live fault twice. Record transition visibility, stopwatch comparison, incident count, and recovery evidence. Run a two-hour soak, measure misses, API responsiveness and storage growth, and save redacted fallback evidence. Verify one SHA on the task branch and on the Pi for manual review. |

## Optional items

| ID | Item | Advance when |
| --- | --- | --- |
| O01 | Live DNS check and classification | A resolver can return a known answer offline, a controlled DNS fault can be induced, and independent reachability is proven. Until then, exercise the rule with fixtures if it ships. |
| O02 | Automatic collector/API startup | Repeated bench startup warrants it. Review process lifecycle, logging and rollback before enabling a persistent user service. |
| O03 | Live WAN-path fault | Both core scenarios pass and a verified independent endpoint across the router’s WAN boundary exists. |

## Bench handoff with two people

1. **Operator starts the bench.** Connect the router, Pi, and spare PC. Start the test service. Keep the daily PC and Pi on the regular Wi-Fi. Codex can begin fixture work while this happens.
2. **Codex stages the candidate.** Check addresses and route eligibility over SSH, copy the approved SHA, start the foreground processes, and verify `/v1/status` through the tunnel. Record baseline samples before changing a cable or service.
3. **Operator makes one physical change at a time.** Pull/reseat the Pi Ethernet cable for the first scenario. Stop/restart the spare PC’s HTTP service for the second. Mark the stopwatch at each change and restore a healthy baseline between runs.
4. **Codex records and compares observations.** Check Wi-Fi access, sample evidence, incident IDs, recovery, and timing. If an observation is missing, preserve the partial evidence and repeat after identifying the cause.
5. **Codex packages the result.** Produce redacted incident evidence, the soak measurements, and a pinned commit. Publish only the task branch for manual review. Keep the Git source of truth in Sentry and the running snapshot on the Pi.
