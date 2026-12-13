# Changelog

## 0.1.0 — initial public release candidate

- Hybrid IPv4/IPv6 source-address blocklists, four profiles and independent provider polling.
- Validated SQLite snapshots retained on stale age or download failure; safety limits and whitelist subtraction.
- Incremental atomic synchronization replaces full populated-set flushes, preserving rules and counters on ordinary updates.
- Five-minute feed polling tolerance prevents scheduler-boundary skips.
- Optional management allowlist, forwarding and established bypass; root-owned systemd installation and Zabbix schema 2 monitoring.
- Staging benchmark with optional iperf3 or Ookla Speedtest; randomized and native namespace transaction tests.
- Repository packaging, conservative example config, maximum-profile example and offline feed regression tests.

The watcher, health collector, benchmark, original incremental test, systemd units and Zabbix template are unchanged from their tested development versions. Version 0.1.0 is a suggested first release tag, consistent with the watcher's existing HTTP user-agent version.
