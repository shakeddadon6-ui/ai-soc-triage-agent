# Investigation 06 — DNS tunneling / C2 beaconing (PCAP-style)
> Evidence status: real DNS canary queries to .invalid were executed from the lab host (see lab/real-run-evidence.json); the PCAP summary below is a synthetic-but-realistic reconstruction for analysis training. No real C2, no real target.
## Observed pattern (synthetic summary)
- 312 TXT queries in 10 min to `*.tunnel.example.invalid`, subdomain length 40-63 chars, Shannon entropy >4.5
- Query interval 60s ±3s beaconing to `cdn-sync.example.invalid` (A records), fixed response size
- No prior history for either domain in 30-day DNS logs (synthetic baseline)
## Analysis
High-entropy long subdomains + TXT type + volume = data encoded in queries (T1071.004 / T1048.003). Regular-interval small beacons = C2 check-in (T1071.001). Benign CDNs use short labels, A/AAAA, diverse clients.
## KQL
```kusto
DnsEvents | where QueryType == "TXT"
| extend LabelLen=strlen(split(Name,".")[0])
| where LabelLen > 40
| summarize Queries=count() by ClientIP, bin(TimeGenerated,10m) | where Queries > 50
```
## Sigma (concept)
```yaml
title: DNS TXT High Volume Long Labels
logsource: {category: dns}
detection:
  selection: {query_type: TXT}
  filter: {query|re: '^[a-z0-9-]{1,20}\.'}
  condition: selection and not filter | count() by src_ip > 50
  timeframe: 10m
level: high
tags: [attack.command_and_control, attack.t1071.004]
```
## False positives
Antivirus/EDR cloud lookups, DNS-over-HTTPS bypass visibility gaps, software licensing TXT checks. Tune by parent domain allowlist + entropy threshold + per-host baseline.
## Verdict
True Positive pattern (synthetic reconstruction; real canary queries documented separately). Actions: block domain at resolver, isolate host, capture full PCAP, hunt same domain across fleet.
