# Case Study 3 — DNS Tunneling Exfiltration

> Synthetic scenario (`DEMO-1006`). The domain is intentionally unnamed;
> counts are illustrative.

## Summary

A workstation issued 1,842 TXT-record queries to a single rare domain in
10 minutes — two orders of magnitude above normal resolution behavior and
consistent with data being tunneled out (or commands tunneled in) over DNS,
a channel many egress controls forget.

## Timeline

| Time (UTC) | Event | Signal |
|---|---|---|
| 2026-01-05 11:20 | `DEMO-1006` — 1,842 TXT queries / 10 min from `demo-ws-114` (`carol.demo`) to one rare domain | Record type + volume + single destination |
| 11:20 | Enrichment: internal source, abuse score 0 | Again behavioral: the *pattern* is the indicator |

## Triage verdict

- **Verdict:** True Positive · **Severity:** High · **Confidence:** 84%
- **MITRE ATT&CK:** Command and Control → [T1071.004 DNS](https://attack.mitre.org/techniques/T1071/004/)
- **Why not a false positive:** normal DNS in the labeled dataset is a few
  A/AAAA lookups for productivity domains. TXT-heavy, single-domain,
  sustained querying is how tunneling tools (iodine, dnscat2-style) encode
  payloads in subdomains and answers. Confidence is 84%, not 95%+, because
  some legitimate services (SPF/DKIM checks, AV lookups) also use TXT —
  volume and rarity are what tip it.

## Response

1. Block the domain at the resolver and sinkhole it to find other clients.
2. Isolate `demo-ws-114`; image before remediation.
3. Decode a sample of queried subdomains to estimate what left the network
   (encoded chunks often reveal file type/size even when encrypted).
4. Egress review: force all DNS through the internal resolver, alert on
   direct-to-internet UDP/53 and DNS-over-HTTPS to unknown providers.

## Detection-as-code

The Sigma export targets `network/dns` with `txt-record` / `dns tunnel`
keywords at level `high`; in production pair it with a per-host query-rate
threshold (e.g. >200 TXT queries / 10 min to one registrable domain).

## Lessons

- DNS is an exfiltration channel, not just plumbing — monitor record types
  and per-domain volume, not only known-bad domains.
- Honest confidence matters: 84% with a stated benign alternative (TXT-using
  services) is more useful to an analyst than a false 99%.
- One workstation tunneling usually means a foothold elsewhere in the
  chain — this case is step 2 of the purple-team
  *Recon → DNS tunneling* scenario, whose known gap (a quiet valid-account
  login) is exactly where the foothold hides.
