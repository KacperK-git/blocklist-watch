# Blocklist Watch

A lightweight, one-shot public IP threat-feed updater and nftables firewall manager for Linux servers. It combines public IPv4 and IPv6 blocklists into compact, deduplicated sets and synchronizes them with the kernel. No persistent Python daemon, external Python packages, CrowdSec account or API key is required.

> **Warning:** This is a source-IP denylist, not a complete firewall or intrusion detection system. Public feeds can contain false positives. Test on a staging machine and keep out-of-band console access, especially before enabling forwarding or disabling the established-connection bypass.

## Features

- Spamhaus DROP, FireHOL levels 1–4, IPsum and Blocklist.de feeds, with four selectable profiles.
- Conditional HTTPS downloads, independent polling intervals, a five-minute scheduling tolerance and SQLite last-known-good cache.
- Strict feed parsing, record-count and coverage safeguards; valid stale snapshots are retained rather than expired automatically.
- Exact address-range union and subtraction of built-in exclusions and configurable allowlists.
- Four hybrid nftables sets: individual hosts (including ranges of up to 8 addresses) and larger address intervals, separately for IPv4 and IPv6.
- Atomic incremental synchronization: only changed elements are added or removed; unchanged transactions are skipped. Normal updates do not flush sets or replace rules.
- Silent `drop` rules, per-rule packet/byte counters, optional forwarding and established-connection bypass.
- Dedicated `inet blocklist_watch` table with ownership and rule validation; no global ruleset flush.
- Optional systemd scheduling, health metrics, Zabbix monitoring and a staging benchmark.

## Requirements

Linux with nftables and kernel support for interval sets, Python **3.10+** (older versions not tested), CA certificates, and root access for firewall operations. systemd is required only for the supplied timers and health collector. SQLite is included in the Python standard library. Debian 12 and 13 were exercised during development; other distributions and nftables versions should be tested before deployment.

```bash
sudo apt install python3 nftables ca-certificates jq
```

GNU `time` is required only for the benchmark. `iperf3` and the official Ookla Speedtest CLI are optional benchmark dependencies.

## Quick start

Create your local configuration:

```bash
cp -n blocklist-config.example.json blocklist-config.json
sudo python3 blocklist-watch.py refresh
sudo python3 blocklist-watch.py status
sudo python3 blocklist-watch.py test 172.17.0.1
```

`refresh` downloads and caches data without changing nftables. `test` checks the **desired cached state**, not live packet behavior. Review `Safe to apply`, coverage, your management addresses, and existing firewall before authorizing the next command. Use the provider console or another recovery path.

```bash
sudo python3 blocklist-watch.py sync --apply
sudo python3 blocklist-watch.py sync --json | jq .kernel
```

Expected: `table_present: true`, `in_sync: true`, and no missing or extra addresses. Test a new SSH session and your applications. To remove only this project's owned table during a manual test, use `sudo python3 blocklist-watch.py disable --apply`. If systemd timers are installed, stop them before removing protection.

For permanent installation, upgrades, boot behavior and rollback, follow [Deployment](docs/deployment.md).

## Profiles

Every profile includes Spamhaus IPv4/IPv6 DROP and Blocklist.de.

| Profile | FireHOL levels | IPsum minimum score | Policy |
|---|---|---:|---|
| `standard` | 1–3 | 2 | Suggested starting point |
| `extended` | 1–3 | 1 | Broader host coverage |
| `aggressive` | 1–4 | 2 | Includes broader Level 4 ranges |
| `maximum` | 1–4 | 1 | Broadest coverage; higher false-positive risk |

IPsum scores count appearances across source lists, not independent evidence. Feed overlap is normal. Coverage and resource usage change as providers update their data.

## Configuration

Copy `blocklist-config.example.json` to `blocklist-config.json` next to the watcher; this local file is gitignored. The shipped example uses the watcher's conservative defaults (`standard`, input only, established bypass enabled, priority -11). `blocklist-config.maximum.json` is a more aggressive configuration for a VPS (`maximum`, priority -50, forward enabled). Review it before use; it is **not** the default installation.

| Key | Example default | Purpose |
|---|---:|---|
| `profile` | `standard` | Select feeds and IPsum threshold |
| `priority` | `-11` | nftables base-chain hook priority; lower numbers run earlier |
| `forward` | `false` | Also filter routed/forwarded packets (including many container paths) |
| `established_bypass` | `true` | Let through packets of established/related connections, including replies to connections this host or its containers opened |
| `whitelist_ips` | `[]` | Additional trusted IPs/CIDRs |
| `management_allowlist` | `[]` | Optional trusted administration IPs/CIDRs; empty produces a warning |
| `state_dir` | `blocklist-watch-state` | SQLite directory, relative to config or absolute |
| `timeout` | `30` | Timeout for a single network operation in seconds; a whole download may take four times as long |
| `nft_timeout` | `180` | Timeout per nft subprocess in seconds |
| `workers` | `4` | Concurrent feed workers (1–8) |
| `max_ipv4_percent` | `2.0` | Maximum percentage of all IPv4 space covered |
| `max_ipv6_percent` | `0.01` | Maximum percentage of all IPv6 space covered |
| `max_elements` | `1000000` | Maximum merged logical elements |
| `max_record_growth` | `4.0` | Maximum accepted record-count multiple vs previous snapshot |
| `min_record_fraction` | `0.25` | Minimum accepted record-count fraction vs previous snapshot |

Built-in exclusions include `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, CGNAT `100.64.0.0/10`, IPv4 link-local, IPv6 ULA/link-local/loopback and other selected special-use ranges. See `WHITELIST` and `exclusions()` for the exact list. The managed chains return for loopback-interface traffic. Ordinary RFC1918 Docker networks are covered; public-address container networks need explicit exclusions if trusted. Exclusions only affect this manager, not other firewall rules.

### Established bypass

Keep `established_bypass` enabled unless you have a specific reason not to. Listed addresses still cannot open connections to this host. With it disabled, replies are dropped too, so any wrongly listed site becomes unreachable from this host and its containers. This happens in practice: FireHOL level 3 has repeatedly listed addresses of `raw.githubusercontent.com`, which this project downloads feeds from. The updater logs a warning when a feed server is affected.

With the bypass enabled, a connection that is already open when its address becomes listed stays open until it ends.

The setting can be changed at any time. The next `refresh --apply` or `sync --apply` adds or removes one rule per chain in place, without reloading the sets or resetting counters; `--rebuild` is not needed.

## How it works

```mermaid
flowchart TD
  A[Public HTTPS feeds] --> B[Parse and validate snapshots]
  B --> C[(Local SQLite cache)]
  C --> D[Merge ranges and subtract exclusions]
  D --> E[Coverage safety checks]
  E --> F[Compare desired state with live sets]
  F --> G[Atomic incremental nftables transaction]
  G --> H[Verify live sets]
  C --> I[Health collector]
  H --> I
  I --> J[Read-only metrics JSON]
  J --> K[Optional Zabbix Agent 2]
```

The kernel performs source-address matching; Python is not in the packet-processing path. `input_guard` is always installed and `forward_guard` is optional. No output hook is created. When established bypass is disabled, incoming replies from listed public addresses can be dropped, including replies to locally initiated or container-initiated connections. Chain policy is `accept`, so other firewall chains still apply their own policy; the `drop` verdict terminates processing of a matching packet.

Each feed has its own check interval (not all feeds are fetched on every timer tick). The updater accepts valid snapshots however long ago they were published; it rejects empty, cut-off, malformed or missing-timestamp downloads and suspicious record-count changes. A problem with one feed does not affect the others. If a provider serves an older version than the cached one, the newer snapshot is kept. A previously valid snapshot survives failed downloads, but valid newer data replaces it, so delisted IPs are removed. A missing required initial snapshot, excessive coverage or an empty union prevents deployment.

A feed is **stale** when it has gone too long without a successful check, which allows for at least two missed checks. HTTP 304 and identical bodies count as successful checks. How long ago the provider published is reported separately and is not a fault: some lists, notably Spamhaus DROP, can go days without a new version.

| Feed | Nominal poll interval | Stale without a successful check for |
|---|---:|---:|
| Spamhaus DROP v4/v6 | 24h | 50h |
| FireHOL 1/3/4 | 6h | 14h |
| FireHOL 2 | 3h | 8h |
| IPsum | 24h | 50h |
| Blocklist.de | 30m | 6h |

The five-minute tolerance prevents an otherwise due download from missing an entire timer cycle. A separate one-hour minimum for Spamhaus applies even to forced requests. Failed feeds are retried on later invocations, subject to this minimum; the cached list stays in use meanwhile. These are local scheduling choices, not promises of upstream publication frequency.

## Commands

Run from the repo or installed directory (use `sudo` for kernel access or root-owned state).

| Command | Effect |
|---|---|
| `python3 blocklist-watch.py refresh` | Fetch due feeds and update cache; no firewall changes |
| `python3 blocklist-watch.py refresh --apply` | Refresh and synchronize kernel |
| `python3 blocklist-watch.py refresh --dry-run` | Fetch/compute with an in-memory cache; no persistent cache or firewall writes |
| `python3 blocklist-watch.py refresh --accept-size FEED` | Download one feed now and accept it even if its size changed a lot |
| `python3 blocklist-watch.py status` | Cached coverage and feed status |
| `python3 blocklist-watch.py sync` | Verify kernel coverage and expected rules |
| `python3 blocklist-watch.py sync --apply` | Apply cached desired state without downloading |
| `python3 blocklist-watch.py test IP` | Check exclusions and desired membership |
| `python3 blocklist-watch.py stats` | Read live rule counters |
| `python3 blocklist-watch.py history` | Recent cache and kernel events |
| `python3 blocklist-watch.py disable --apply` | Remove the owned table only |

The exit status is 0 when the command finished, all lists are available and pass the safety checks, and the firewall (if checked or changed) matches them. A failed download alone does not change it: failures are reported per feed.

`--config PATH` selects another configuration. `--profile NAME` overrides the profile for one run. `--json` produces machine-readable watcher output. `refresh --force` bypasses normal polling intervals, except the Spamhaus minimum. `status --export FILE` exports a fresh-table transaction to a new file without executing it (not an incremental transaction). `sync --apply --rebuild` explicitly recreates the owned table, resets counters and is only for reviewed schema changes; it is not routine maintenance. Keep systemd services stopped while changing hook structure or running manual rebuilds.

## Monitoring, benchmarking and tests

- [Deployment and systemd](docs/deployment.md): installation, updates, rollback, troubleshooting.
- [Health and Zabbix](docs/monitoring.md): schema, thresholds, import instructions and checks.
- [Benchmark and validation](docs/benchmark.md): staging procedure, native tests and interpretation of measurements.
- [Data sources and usage terms](docs/sources.md): upstream URLs, attribution and data licensing.

## Limitations

Public reputation feeds are advisory and may block legitimate services. Coverage counts measure addresses represented by the sets, not unique active attackers; IPv6 counts can be extremely large. Incremental updates avoid the full-set flush that caused kernel atomic allocation failures during testing, but large updates can still fail under memory pressure. Check monitoring, keep recovery access, and provision adequate memory: with the maximum profile an update needs up to about 270 MiB for a few seconds and a health check about 190 MiB. Runs wait for each other, so these do not add up. Protection is restored from the saved lists shortly after boot, not by a persistent nftables ruleset export; unrelated firewall rules should provide baseline protection. Do not edit the managed table directly or flush the whole ruleset to reload it. There is no guarantee of compatibility with every kernel, distro or nftables JSON schema. The benchmark is not a line-rate packet-processing test.

## License

[MIT](LICENSE) applies to the project code and documentation, not the upstream IP datasets. Read [data sources and terms](docs/sources.md). The repository does not bundle feed contents, operational logs or cached databases.
