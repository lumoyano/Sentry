# Sentry feature review backlog

Each item is open for discussion. Call out its ID to review what it would add, what it needs, and its limits. After review, mark it **Adapt** or **Discard**. The [Network Check guide](NETWORK_CHECK.md) records the features already delivered in this slice.

| ID | Item | What it would add or require |
| --- | --- | --- |
| F01 | ICMP loss and latency variation | Derive loss and round-trip variation from comparable ping samples per path. Report how many probes ran and how many were skipped. |
| F02 | Named before/after snapshots | Capture and compare the same link, route, and service checks around a jack move, firewall cutover, or ISP change. |
| F03 | Client-ready ticket report | Turn one or two captures into a concise, redacted handoff with observed results, change times, and outstanding questions. |
| F04 | Split DNS and resolver health | Compare expected answers from specifically selected resolvers, measure lookup latency, and track errors for configured names. |
| F05 | TLS expiry and failure details | Surface expiry horizon, hostname mismatch, and validation failures for configured services. |
| F06 | Path MTU and repeated path checks | Estimate usable packet size along one chosen path and compare repeated traces to a known destination. |
| F07 | Controlled LAN throughput | Add `iperf3` to a known peer for bounded upload, download, and optional UDP measurements. The existing HTTP test remains available. |
| F08 | Wi-Fi field survey | Review nearby SSIDs and channels and add retries or roaming evidence where the adapter supports it. Evaluate a separate USB adapter for capture while connected. |
| F09 | Managed switch details | Read authorized switch inventory for the actual jack, VLAN membership, and access-control status. Consider CDP where the site uses it. |
| F10 | Static, VLAN, and 802.1X field profiles | Load a prepared test profile, show authentication state, and restore the prior network settings after the test. Use a separate management interface. |
| F11 | Inventory changes and address conflicts | Track new observations from the local neighbor table or approved infrastructure feeds, and compare them to a known inventory. Review duplicates, DHCP anomalies, and device moves. |
| F12 | Field asset map | Show a site inventory or a technician-provided list of devices and their known addresses. Review which presence checks add value and what traffic they would generate. |
| F13 | Flow and application visibility | Evaluate mirror-port or tap collection for bandwidth by device or application. Define hardware placement, storage, and site data-handling rules first. |
| F14 | Network-wide DNS and anomaly trends | Evaluate resolver or passive feeds for lookup errors and other traffic changes. Define useful signals and false positives before adding alerts. |
| F15 | Bench and serial utilities | Consider a serial-console workflow, isolated DHCP/HTTP fixture, and a controlled bench-only bridge for troubleshooting a test drop. |
| F16 | Multi-site operation and storage | Set site-specific profiles, plan export and retention, and evaluate SSD-backed logging where appropriate. |
| F17 | Evidence-based alert thresholds | Suggest path-specific thresholds from observed baselines with coverage and failure checks. Decide separately when an operator accepts a suggestion. |
| F18 | Physical-layer and RF test hardware | Evaluate separate tools or imported results for PoE under load, distance-to-fault, copper/fiber certification, and spectrum measurements. |
