# Investigation 04 — Entra ID impossible travel + password spray
> Evidence status: synthetic-but-realistic sign-in records (RFC5737 IPs, lab users). Queries are production-ready; run them against a real tenant/lab to reproduce. No real tenant data.
## Timeline (UTC)
| Time | Event |
|---|---|
| 02:11 | 47 failed sign-ins, 38 distinct lab users, one source 203.0.113.40, error 50126 (password spray pattern) |
| 02:19 | Success for lab-user-3 from same source, MFA satisfied by push approval |
| 02:24 | Success for lab-user-3 from 198.51.100.9 (different country) 5 min later — impossible travel |
| 02:31 | Mailbox forwarding rule created (synthetic audit record) |
## Analysis
Spray (many users, few passwords each) evades per-account lockout. The success + impossible travel + forwarding rule is the escalation chain: credential access T1110.003 → valid accounts T1078 → collection/exfiltration prep T1114.003.
## KQL (Sentinel)
```kusto
SigninLogs | where TimeGenerated > ago(1d) and ResultType == 50126
| summarize Users=dcount(UserPrincipalName), Attempts=count() by IPAddress, bin(TimeGenerated,10m)
| where Users > 20
```
```kusto
SigninLogs | where ResultType == 0
| sort by UserPrincipalName, TimeGenerated asc
| extend PrevTime=prev(TimeGenerated), PrevLoc=prev(Location)
| where datetime_diff('minute',TimeGenerated,PrevTime) < 60 and Location != PrevLoc
```
## Sigma (concept)
```yaml
title: Password Spray - Many Users One Source
logsource: {product: azure, service: signinlogs}
detection:
  selection: {resultType: '50126'}
  condition: selection | count(user) by ip > 20
  timeframe: 10m
level: high
tags: [attack.credential_access, attack.t1110.003]
```
## False positives
Corporate VPN/NAT egress (many users, one IP, mostly successes), travel + VPN exit change, mobile carrier CGNAT. Tune: require failure ratio >80% and exclude known VPN egress; impossible travel requires device-compliance + ASN change check.
## Verdict
True Positive (synthetic scenario). Escalate: revoke sessions, reset password, remove forwarding rule, hunt mailbox rules + consent grants for the user, block source at Conditional Access.
