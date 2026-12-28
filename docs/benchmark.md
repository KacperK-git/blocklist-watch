# Benchmark and tests

## Offline tests

Run from the repository root, without root or network access:

```bash
python3 test-incremental.py
python3 test-feeds.py
python3 test-health.py
```

The incremental test covers 1,000 deterministic randomized transitions, interval splitting/merging, migration between host and range sets, no-op/empty sets and a large host delta. The feed tests use synthetic snapshots and mocked downloads. The health tests check the collector's results and that the Zabbix template only reads metrics that exist.

## Native nftables tests

On a disposable Linux VM with nftables and network namespace support:

```bash
sudo unshare --net -- python3 test-incremental.py --native
```

This also creates and updates a small real nftables table inside a separate network namespace. It also switches `established_bypass` on and off in place and updates a table with the previous set layout. The native test checks the namespace and refuses a preexisting managed table. Do not invoke native mode outside a fresh isolated namespace. This checks transaction semantics, not large-scale memory or forwarding performance.

## Full staging benchmark

**Never run the benchmark on a live production host.** It installs a real firewall, requires `--apply`, and deliberately leaves the table installed at completion. `--reset-existing` removes an existing owned table before baseline; it is not a normal update. Keep recovery console access. Stop both blocklist timers and services if installed and ensure the managed table is absent, unless deliberately using the reset option in staging.

```bash
sudo apt install python3 nftables ca-certificates time
cp -n blocklist-config.example.json blocklist-config.json
# Use the repository copies rather than the installed watcher path.
sudo python3 blocklist-benchmark.py --watcher ./blocklist-watch.py --profile maximum --apply
```

Optional: use a controlled and authorized iperf3 peer (replace `IPERF_HOST` with its address; peer must run `iperf3 -s`):

```bash
sudo apt install iperf3
sudo python3 blocklist-benchmark.py --watcher ./blocklist-watch.py --profile maximum --iperf-host IPERF_HOST --apply
```

Alternatively, install the official Ookla Speedtest CLI separately if its terms permit your use. Run it manually as root once and review/accept its license and privacy terms before unattended testing. Select a server from `sudo speedtest -L`; replace `SERVER_ID` with its numeric ID. This is not the Python `speedtest-cli` package.

```bash
sudo python3 blocklist-benchmark.py --watcher ./blocklist-watch.py --profile maximum --speedtest-server SERVER_ID --speedtest-repeats 3 --apply
```

Each benchmark expects a clean baseline. Between separate runs, remove the owned staging table with `sudo python3 blocklist-watch.py disable --apply` or explicitly use `--reset-existing` on staging. Only choose one throughput tool per run. Use `--config blocklist-config.maximum.json` if you want to benchmark with forwarding enabled (this also uses the specified config's state directory). To measure the set lookup for every packet, use a copy of it with `established_bypass` set to `false`. Use `--help` for all options.

The benchmark captures wall time, host-wide CPU, available memory, slab, swap, interface counters, GNU time process peak RSS and optional throughput/latency tests. Output is written to a new `blocklist-bench-*` directory with `summary.txt`, `summary.json`, `samples.csv`, command logs and timing details. These directories are ignored by Git; do not publish raw results without reviewing for host identifiers, IP addresses and speedtest result URLs.

## Development observations (not guarantees)

On a two-vCPU Debian 13 staging VM with the maximum profile, an earlier hybrid benchmark measured roughly 17.5 MiB additional persistent system slab, approximately 172 MiB peak installation RSS, and 3.8 seconds installation wall time. Idle CPU was unchanged. Internet throughput tests varied across runs; they did not demonstrate a consistent throughput penalty, but are not evidence of line-rate or forwarded-packet performance.

On a 2 GB Debian 12 production VPS, full populated-set flushes failed with kernel GFP_ATOMIC allocation errors. The revised incremental updater successfully applied 7,394 additions and 4,303 removals in a 199,700-byte transaction (about 25 seconds for check and commit together), and all four sets subsequently verified in sync. A later unchanged synchronization had approximately 165 MiB peak RSS; that was **not** a measurement of the incremental transaction's peak memory. Subsequent scheduled runs were observed succeeding. These are illustrative measurements, not capacity guarantees.

## Cleanup (staging)

```bash
sudo python3 blocklist-watch.py disable --apply
```

Use the same config as the benchmark if a non-default configuration was supplied. Stop scheduled jobs before cleanup. Never flush the entire nftables ruleset.
