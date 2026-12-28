# Deployment

These instructions assume a Debian/Ubuntu-style systemd host. Run from the repository root. Start on a staging VM; keep your provider's recovery console available. Do not copy a live production cache, private configuration, metrics or logs into the repository.

## Fresh installation

Install dependencies and inspect existing rules and memory:

```bash
sudo apt install python3 nftables ca-certificates jq
free -h
sudo nft list tables
sudo sh -c 'umask 077; nft list ruleset > /root/nftables-before-blocklist-watch.nft'
```

The ruleset backup is for inspection/recovery; do not blindly reload it over Docker or other firewall managers. Do not enable/restart `nftables.service` solely for this project.

Install into a root-owned directory:

```bash
sudo install -d -o root -g root -m 0755 /usr/local/blocklist-watch
sudo install -o root -g root -m 0755 blocklist-watch.py blocklist-health.py /usr/local/blocklist-watch/
# Fresh deployment only; preserve an existing local config.
if ! sudo test -e /usr/local/blocklist-watch/blocklist-config.json; then
    sudo install -o root -g root -m 0600 blocklist-config.example.json /usr/local/blocklist-watch/blocklist-config.json
fi
sudoedit /usr/local/blocklist-watch/blocklist-config.json
```

The alternative `blocklist-config.maximum.json` is available for users who explicitly want broad coverage and forwarded traffic filtering. Consider adding your trusted management IPs to `management_allowlist`. Use canonical CIDRs (no host bits) and plain IP addresses.

Initialize and review before applying:

```bash
cd /usr/local/blocklist-watch
sudo python3 blocklist-watch.py refresh
sudo python3 blocklist-watch.py status
sudo python3 blocklist-watch.py test 127.0.0.1
sudo python3 blocklist-watch.py test 172.17.0.1
```

Proceed only when coverage is appropriate and `Safe to apply: True`. A stale warning alone is not a rejection. Check your own public management IP with `test` as well. Then:

```bash
sudo python3 blocklist-watch.py sync --apply
sudo python3 blocklist-watch.py sync --json | jq .kernel
sudo nft list chain inet blocklist_watch input_guard
```

If `forward` is enabled, inspect `forward_guard` too. Open a new SSH session and check your services, container ingress and egress. Never assume a private-source exclusion protects a connection whose remote source address is public.

## Enable scheduling and health collection

Return to the extracted repository root. With a host Zabbix agent, use the `zabbix` group; otherwise the collector can publish root-only metrics. The setgid directory ensures new metrics files inherit the chosen group.

```bash
if getent group zabbix >/dev/null; then
    sudo install -d -o root -g zabbix -m 2750 /var/lib/blocklist-watch-monitor
else
    sudo install -d -o root -g root -m 2750 /var/lib/blocklist-watch-monitor
fi
sudo install -o root -g root -m 0644 systemd/blocklist-*.service systemd/blocklist-*.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemd-analyze verify /etc/systemd/system/blocklist-*.service /etc/systemd/system/blocklist-*.timer
sudo systemctl start blocklist-watch.service
sudo systemctl enable --now blocklist-watch.timer
sudo systemctl start blocklist-health.service
sudo systemctl enable --now blocklist-health.timer
sudo systemctl enable blocklist-restore.service
```

Run the commands in order and stop if a start or verification fails. Check:

```bash
systemctl list-timers --all 'blocklist-*'
sudo jq '{health, updater, kernel, feeds: {failed: .feeds.failed, stale: .feeds.stale, missing: .feeds.missing}}' /var/lib/blocklist-watch-monitor/metrics.json
```

| Unit | Schedule |
|---|---|
| `blocklist-restore.service` | Once at boot, from the saved lists |
| `blocklist-watch.timer` | Every 30 minutes at :00/:30; boot activation after 2 minutes |
| `blocklist-health.timer` | Every 15 minutes at :05/:20/:35/:50; boot activation after 5 minutes |

Timers are persistent and may activate earlier if a missed calendar event is eligible. Successful oneshot services normally return to `inactive (dead)`. A timer should be `active (waiting)` between invocations.

After a reboot, `blocklist-restore.service` loads the firewall from the saved lists. It waits for neither the network nor downloads, but it does not hold up the network either, so there is a short time without the blocklists while the system starts. The updater and the collector wait until it has finished. If it fails, the scheduled updater restores the firewall instead. Keep an independent baseline firewall. The unit expects the default `state_dir`; adjust its `ConditionPathExists` if you changed that.

## Run from a git clone

The installed directory can also be a git clone, so that an update is a `git pull`. Keep the clone owned by root: the timers run this code as root, so anyone who can change it can become root. The local configuration and the saved lists live inside the clone and are ignored by Git.

To replace a copied installation, stop the timers and wait for running jobs as described in the next section. Then:

```bash
sudo mv /usr/local/blocklist-watch /usr/local/blocklist-watch.old
sudo git clone https://github.com/KacperK-git/blocklist-watch.git /usr/local/blocklist-watch
sudo cp -a /usr/local/blocklist-watch.old/blocklist-config.json /usr/local/blocklist-watch.old/blocklist-watch-state /usr/local/blocklist-watch/
cd /usr/local/blocklist-watch
sudo python3 blocklist-watch.py sync --apply
```

Install and enable the units as described above, and delete the `.old` directory once everything works.

To update later:

```bash
cd /usr/local/blocklist-watch
sudo git pull --ff-only
sudo install -o root -g root -m 0644 systemd/blocklist-*.service systemd/blocklist-*.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl start blocklist-watch.service
sudo systemctl start blocklist-health.service
```

## Upgrade an existing installation

Do not reinstall configuration, reset the database or recreate the table to upgrade the Python code. Stop timers and allow any running jobs to finish before copying code. Use `systemctl status` to check that neither oneshot is still executing.

```bash
sudo systemctl stop blocklist-watch.timer blocklist-health.timer
systemctl status blocklist-watch.service blocklist-health.service --no-pager
```

From the new repository root, after jobs have completed:

```bash
sudo cp -a /usr/local/blocklist-watch/blocklist-watch.py /root/blocklist-watch.py.before-upgrade
sudo cp -a /usr/local/blocklist-watch/blocklist-health.py /root/blocklist-health.py.before-upgrade
sudo install -o root -g root -m 0755 blocklist-watch.py blocklist-health.py /usr/local/blocklist-watch/
sudo python3 -m py_compile /usr/local/blocklist-watch/blocklist-watch.py /usr/local/blocklist-watch/blocklist-health.py
sudo python3 /usr/local/blocklist-watch/blocklist-watch.py sync --apply
sudo python3 /usr/local/blocklist-watch/blocklist-watch.py sync --json | jq .kernel
```

After verifying `in_sync: true`, restart the updater, timers and collector as above. If systemd units changed or were added (see the [changelog](../CHANGELOG.md)), install them and run `daemon-reload` and `systemd-analyze verify` first, and enable new ones as above. Do not use `--rebuild` unless the actual schema is intentionally changing and you have reviewed the effects.

## Diagnostics

```bash
sudo journalctl -u blocklist-watch.service -n 100 --no-pager
sudo journalctl -u blocklist-health.service -n 50 --no-pager
sudo python3 /usr/local/blocklist-watch/blocklist-watch.py history
sudo python3 /usr/local/blocklist-watch/blocklist-watch.py stats
sudo python3 /usr/local/blocklist-watch/blocklist-watch.py sync --json | jq .kernel
free -h
```

A successful cache refresh is not proof of kernel synchronization. If a transaction fails, inspect the precise error, existing rules and kernel logs. Incremental synchronization normally leaves the existing set contents intact if an atomic batch fails; a post-commit verification failure requires inspecting the live table. Do not delete the cache or flush the ruleset to fix it. A stale but included feed is not a missing feed; distinguish upstream publication age from local download time.

### A feed is rejected because its size changed

If a list suddenly has less than `min_record_fraction` or more than `max_record_growth` times its previous number of records, the updater keeps the previous list and reports a failed download:

```text
blocklist_de: ERROR: size changed from 24,564 to 5,100 records (0.21x); if this is right, run: refresh --accept-size blocklist_de
```

This is usually a problem at the provider and goes away by itself. If the provider really changed the list, look at the download first, then accept it once:

```bash
sudo python3 /usr/local/blocklist-watch/blocklist-watch.py refresh --accept-size blocklist_de
```

The next scheduled run applies it to the firewall. The coverage limits still apply. Spamhaus feeds can only be checked once an hour, so for those the command may ask you to wait.

## Disable / rollback

Disable scheduled jobs first, then remove only the owned table. This stops this project's protection; existing Docker and unrelated firewall tables are not intentionally modified.

```bash
sudo systemctl disable --now blocklist-watch.timer blocklist-health.timer blocklist-restore.service
sudo systemctl stop blocklist-watch.service blocklist-health.service
sudo python3 /usr/local/blocklist-watch/blocklist-watch.py disable --apply
sudo nft list tables
```

Retain config/state for possible reuse. If uninstalling completely, remove the five specific systemd unit files, run `sudo systemctl daemon-reload`, and remove the installation and monitoring directories only after reviewing their contents and backing up any data you want to keep. Unlink the Zabbix template separately if no longer needed.
