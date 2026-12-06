# Sentry feature review backlog

Sentry monitors configured targets. Its field tools run on demand against a chosen connection, name, or peer. Reports expose observed data. Use an ID to revisit a decision. [Field tools guide](NETWORK_CHECK.md)

| ID | Decision | Scope |
| --- | --- | --- |
| F01 | Implemented | Recent ICMP no-echo rate and median absolute RTT change per path, with attempt counts and gaps accounted for. |
| F02 | Implemented | Save snapshots as ordinary named JSON files and compare a pair. |
| F03 | Adapted | Keep text results, JSON snapshots, and structured diffs. Discard the long-form client report generator. |
| F04 | Implemented | Compare IPv4 answers and response times from two explicitly selected DNS resolvers. |
| F05 | Hold | Existing HTTPS checks retain certificate verification. Revisit expiry tracking when a real HTTPS target needs it. |
| F06 | Hold | Keep the one-shot trace. Revisit path MTU or repeated traces for a concrete VPN, tunnel, or intermittent routing case. |
| F07 | Implemented | On-demand, bounded TCP `iperf3` upload or download to one on-link peer. Hold UDP testing until a use case needs it. |
| F08 | Implemented | Current Wi-Fi association and driver counters when available, plus cached access points and an explicit refresh. Hold roaming timelines and capture hardware. |
| F09 | Discard management access | Retain passive LLDP switch, port, and advertised VLAN fields. Device logins, credential storage, and control interfaces are out of scope. |
| F10 | Hold | Keep reporting OS-assigned settings. Park static and VLAN profile switching. Managed access and 802.1X credential workflows are out of scope. |
| F11 | Adapted | Compare two saved neighbor snapshots from one interface. Additions and removals describe the cache. Automated inventory, device tracking, and conflict or DHCP anomaly detection are out of scope. |
| F12 | Adapted | Show a one-shot list of locally observed IPv4 neighbors. Discard the site asset map and maintained inventory. |
| F13 | Discard | Mirror-port capture and per-device application attribution would shift Sentry into managed network surveillance. |
| F14 | Discard network-wide scope | Keep targeted DNS checks. Drop network-wide ingestion and anomaly detection. |
| F15 | Hold | Keep the existing Windows bench simulator. Hold a dedicated serial workflow. Drop temporary DHCP and bridge management from this release. |
| F16 | Discard site features | Keep settings interface-based and geography- and organization-agnostic. Existing local retention and exports cover device operation. |
| F17 | Implemented | Show a path-specific advisory value from a sufficiently sampled healthy baseline. Operators still own active thresholds. |
| F18 | Discard from software scope | Keep PoE load, cable fault distance, certification, and RF spectrum measurements with dedicated instruments. |
