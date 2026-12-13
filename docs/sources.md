# Data sources and attribution

This project is an independent client of publicly accessible threat intelligence feeds; it is not affiliated with or endorsed by the providers. It does not ship, host, sell or redistribute their IP datasets. The software license does not grant rights to the third-party data. Review the current terms of every upstream feed before use, particularly for commercial deployment or redistribution.

| Provider | Source / documentation | Downloads used |
|---|---|---|
| Spamhaus DROP | [DROP information](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) · [Fair Use Policy](https://www.spamhaus.org/blocklists/drop-fair-use-policy/) | [IPv4 JSON](https://www.spamhaus.org/drop/drop_v4.json), [IPv6 JSON](https://www.spamhaus.org/drop/drop_v6.json) |
| FireHOL blocklist-ipsets | [Project](https://github.com/firehol/blocklist-ipsets) · [IP lists](https://iplists.firehol.org/) | `firehol_level1.netset` through `firehol_level4.netset` in the upstream repository |
| IPsum | [Project and terms](https://github.com/stamparm/ipsum) | [ipsum.txt](https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt) |
| Blocklist.de | [Provider](https://www.blocklist.de/) | [all.txt](https://lists.blocklist.de/lists/all.txt) |

Spamhaus DROP is a Spamhaus dataset. See its [usage guidance](https://www.spamhaus.org/faqs/do-not-route-or-peer-drop/) for polling and attribution requirements. The watcher retains the provider's embedded copyright metadata when supplied. Normal Spamhaus polling is daily with a five-minute scheduling tolerance; even forced or failed requests are constrained by a separate one-hour minimum. The DROP terms also restrict use of the provider name and data references in commercial promotional materials; do not imply endorsement. FireHOL and IPsum aggregate other sources; consult the upstream projects for applicable source-level terms and list provenance.

Public availability is not a blanket license for redistribution. Do not commit raw feeds, merged address sets, SQLite snapshots, firewall exports or operational logs to a public repository. Respect providers' rate limits and do not run forced refreshes in tight loops. Feed content, availability and publication times are outside this project's control.

The optional benchmark uses separately installed iperf3 or Ookla Speedtest. Those tools have their own licensing and usage terms; they are not redistributed here.
