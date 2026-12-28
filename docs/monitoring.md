# Monitoring with Zabbix

`blocklist-health.py` is a root-run, read-only firewall inspection script. It reads the configured desired state, verifies kernel contents and rule structure, checks the updater's systemd status and heartbeat, and publishes schema 2 JSON atomically. It does not update feeds or change the firewall.

- Metrics: `/var/lib/blocklist-watch-monitor/metrics.json` (0640)
- Heartbeat: `/var/lib/blocklist-watch-monitor/last-success`
- Collector: every 15 minutes; updater: every 30 minutes

The heartbeat is touched by the updater service's `ExecStartPost` only after a run that finished with the firewall in sync. A failed download does not hold it back, because the cached list stays in use; it is reported per feed instead. Collector success means the metrics file was published, not necessarily that firewall health is good.

## Install the template

Install the services using [Deployment](deployment.md). The collector and agent must be on the actual firewall host. Zabbix server/database/frontend can be elsewhere or containerized; the server must be able to reach the host agent. There is no need to mount metrics into a Zabbix server container, add a UserParameter, grant sudo to the agent or deploy another agent.

For a host Zabbix Agent 2, test:

```bash
sudo systemctl start blocklist-health.service
sudo jq . /var/lib/blocklist-watch-monitor/metrics.json
sudo -u zabbix zabbix_agent2 -t 'vfs.file.contents[/var/lib/blocklist-watch-monitor/metrics.json]'
```

In the Zabbix web interface:

1. Go to **Data collection → Templates → Import**; choose `zabbix/blocklist-watch-zabbix-7.0.yaml`.
2. Enable Create new / Update existing, and leave Delete missing disabled. Review and confirm the import.
3. Go to **Data collection → Hosts**, select the monitored Linux host, link **Blocklist Watch by Zabbix agent** and save. Keep existing templates. The template uses passive agent polling; an accessible agent interface is required.
4. Open **Monitoring → Latest data**, filter by host and tag `component: blocklist`. Verify the raw JSON and dependent items. The master item polls once a minute; actual collector data changes every 15 minutes.

The supplied export uses Zabbix 7.0 format and was imported successfully during development. Test compatibility on your specific server version. Existing host-level items with matching keys may be adopted by the template and have their settings updated; review any conflicts before deleting items. No production host names or IDs are included.

The template provides 40 items (one master, 39 dependent), 20 triggers, three value maps and six graphs. It monitors per-feed publication age, overall health, synchronization, updater status, coverage and cumulative counters. Exact IPv6 address counts are stored as text to avoid overflow. Add its graphs/item-value widgets to your host dashboard.

Alerts about failed, stale or missing feeds name the feeds, for example `Blocklist Watch: Stale feeds: spamhaus6, ipsum`. The alert name shows the feeds at the moment it was raised; the operational data shows the current ones. The reason for a failed download is in the updater journal and in `blocklist-watch.py history`; it is not published, because it can contain text from the provider.

## Update the template

After updating this project, import `zabbix/blocklist-watch-zabbix-7.0.yaml` again with the same settings as above. Items, history and alerts are updated in place because their IDs do not change. An older template keeps working with newer scripts, but update the scripts before the template: a newer template may read metrics that older scripts do not write yet. The file uses the Zabbix 7.0 format, which newer versions such as 7.4 can import too.

## Health values

| Value | Meaning |
|---:|---|
| 0 | Healthy |
| 1 | Degraded updater, failed provider or inactive updater timer |
| 2 | Stale/missing feeds or safety issue |
| 3 | Firewall out of sync |
| 4 | Firewall table missing |
| 5 | Inspection failed |

`health` is an aggregate with precedence; inspect individual fields for simultaneous issues. `null` means unavailable, not zero. The template discards unavailable numeric samples. Coverage is the **desired cached coverage**, not necessarily live coverage if synchronization fails. Dropped counters are cumulative packets/bytes, summed across managed input/forward rules; they do not count unique IPs. Normal incremental updates preserve counters; explicit rebuilds and reboots reset them.

| Macro | Default |
|---|---|
| `{$BLOCKLIST.UPDATE.MAXAGE}` | 4500 seconds (75 min) |
| `{$BLOCKLIST.METRICS.MAXAGE}` | 2400 seconds (40 min) |
| `{$BLOCKLIST.NODATA}` | 5m |
| `{$BLOCKLIST.PUBLISHED.MAXAGE}` | 336 hours (14 days) |

The metrics timestamp trigger catches stale file contents even if the agent keeps reading them. The no-data trigger catches failed polling. The collector has its own hard-coded 75-minute heartbeat health threshold; changing the Zabbix macro alone does not change it.

Two different ages are reported for each feed:

- `check_age_hours` is the time since the last successful check. When it exceeds `max_check_age_hours` the feed is stale, which raises a warning: the updater is not getting through to that provider. See the updater journal for the reason.
- `age_hours` is the time since the provider last published. It keeps growing while a provider returns HTTP 304 or an identical body, and that is normal. Only an information event is raised, after `{$BLOCKLIST.PUBLISHED.MAXAGE}`, so that a discontinued feed does not go unnoticed.

Neither removes validated addresses.

## Safe alert test

With no updater currently running, stop only `blocklist-watch.timer`, run the health collector and confirm `updater.timer_active` becomes 0. Wait for Zabbix to register the problem, then restart the timer and collector. The firewall remains installed throughout. Do not stop or delete the firewall solely to test alerts.

If using an existing systemd discovery template, exclude these two oneshot services from always-running daemon checks if necessary. Their normal idle state is inactive; the dedicated metrics track success and schedule instead.
