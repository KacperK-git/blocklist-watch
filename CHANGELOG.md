# Changelog

## Unreleased

- A feed is now stale when it has gone too long without a successful check, not when the provider has not published recently. Publication age is still reported and raises only an information event in Zabbix, after 14 days.
- Conditional requests are used for every scheduled check again, including feeds published long ago.
- An older version served by a provider is ignored instead of being treated as a failed download.
- Metrics: `max_age_hours` is replaced by `check_age_hours` and `max_check_age_hours`. Update the watcher and the health collector together, then re-import the Zabbix template.
- `blocklist-config.maximum.json` now enables `established_bypass`, so wrongly listed sites such as GitHub stay reachable from the host and its containers.
- Changing `established_bypass` no longer needs `--rebuild`: the next apply updates the rule in place.
- The updater warns when `established_bypass` is off and a list blocks one of the servers feeds are downloaded from.
- Downloads are saved before the firewall is updated, so a run that is killed or fails midway no longer loses them.
- Much faster large updates: new ranges of up to 8 addresses are stored as single addresses, because nft is slow at removing ranges. Existing small ranges are converted when they change, or all at once when the table is next created, for example after a reboot.
- A download that is cut off is rejected instead of being accepted as a shorter list, and one that never finishes is stopped.
- No kind of download error can end the run or affect other feeds any more.
- A failed download no longer makes the whole run count as failed, which used to raise "No successful update in 75 minutes" although the firewall was fine.
- `refresh --accept-size FEED` accepts a list whose size really changed a lot. Before, such a list was rejected on every attempt, even with `--force`. The error now shows both sizes and this command.
- Zabbix alerts name the failed, stale or missing feeds. Import the template again after updating the scripts.
- `history` keeps download errors, also when the firewall update fails afterwards.
- New `blocklist-restore.service` loads the firewall from the saved lists right after boot instead of after the first scheduled update. Install all units again and enable it.
- Added the `.gitignore` the documentation already described, so that the local configuration, saved lists and benchmark results cannot be committed by accident.
- Files always use Linux line endings, and the documentation covers running from a git clone.
- About half the memory: an update with all lists due peaks at roughly 270 MiB instead of 560 MiB with the maximum profile, and a health check at 190 MiB instead of 290 MiB.
- Only one run at a time. An update, a health check and a manual command wait for each other instead of adding up their memory use, which could bring a small server to a standstill.
- After a large change the firewall is checked again for a few seconds before a mismatch is reported, because the kernel can list a set incompletely while it is still resizing it.

## 0.1.0 — initial public release candidate

- Hybrid IPv4/IPv6 source-address blocklists, four profiles and independent provider polling.
- Validated SQLite snapshots retained on stale age or download failure; safety limits and whitelist subtraction.
- Incremental atomic synchronization replaces full populated-set flushes, preserving rules and counters on ordinary updates.
- Five-minute feed polling tolerance prevents scheduler-boundary skips.
- Optional management allowlist, forwarding and established bypass; root-owned systemd installation and Zabbix schema 2 monitoring.
- Staging benchmark with optional iperf3 or Ookla Speedtest; randomized and native namespace transaction tests.
- Repository packaging, conservative example config, maximum-profile example and offline feed regression tests.

The watcher, health collector, benchmark, original incremental test, systemd units and Zabbix template are unchanged from their tested development versions. Version 0.1.0 is a suggested first release tag, consistent with the watcher's existing HTTP user-agent version.
