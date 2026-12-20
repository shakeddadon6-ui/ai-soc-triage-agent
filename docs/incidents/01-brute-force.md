# Incident Write-Up 01 — Brute Force Against a Lab Account

> **Lab exercise — synthetic data.** This investigation was produced from the
> controlled simulation in [`../../lab/attack-simulation.md`](../../lab/attack-simulation.md)
> (Scenario A) against a dedicated test account on an isolated VM. Host,
> account, timestamps, and addresses are fictional; IPs come from the RFC 5737
> documentation ranges and cannot exist on the public internet. The analysis
> workflow, evidence types, and decisions are the real content.

| Field | Value |
|---|---|
| Incident ID | LAB-INC-001 |
| Severity | High (would be Critical if the success were unexplained in production) |
| Status | Closed — confirmed lab simulation |
| Affected host | `LAB-WS01` (isolated Windows lab VM) |
| Affected account | `lab-test-user` (dedicated test account, no privileges) |
| Source address | `192.0.2.45` (RFC 5737 documentation IP, synthetic) |
| Detection | Wazuh repeated-failed-logon rule; Sentinel KQL equivalent in [`../../lab/sentinel-kql.md`](../../lab/sentinel-kql.md) |

## Summary

The SIEM raised a repeated-failed-logon alert for `lab-test-user` on
`LAB-WS01`: 11 failed logons (Windows Security 4625) in under two minutes
from a single source, followed by one successful logon (4624) for the same
account. Success-after-failures is the pattern that separates password
guessing that *worked* from background noise, so the alert was triaged as
High immediately. Correlation with the recorded simulation window confirmed
the activity was the planned lab exercise: the failures were intentional
wrong-password attempts against the test account, and the success was the
operator's correct-password control logon. No real credential was guessed,
no other account was targeted, and no persistence or lateral movement
followed.

## Timeline (UTC, synthetic lab clock)

| Time | Event |
|---|---|
| T+00:00 | Simulation window opened; VM snapshot `pre-bruteforce` recorded |
| T+00:20 | First 4625 failure for `lab-test-user` from `192.0.2.45`, logon type 3 |
| T+00:20–T+01:50 | 10 further 4625 failures, same account, same source, ~9 s apart |
| T+01:35 | Wazuh frequency rule fires (8 failures / 2 min threshold crossed) |
| T+02:10 | 4624 successful logon for `lab-test-user` (operator control logon) |
| T+02:40 | Success-after-failures escalation rule fires; alert raised to High |
| T+06:00 | Analyst confirms simulation window + test account; verdict recorded |
| T+15:00 | Test account disabled, snapshot reverted, incident closed |

## Evidence (synthetic, labelled)

Representative failed-logon event, abbreviated to the fields that mattered:

```text
[Synthetic lab event — not real telemetry]
EventID:        4625 (An account failed to log on)
Computer:       LAB-WS01
TargetUserName: lab-test-user
IpAddress:      192.0.2.45        (RFC 5737 documentation range)
LogonType:      3 (Network)
Status:         0xC000006D        (bad username or password)
SubStatus:      0xC000006A        (wrong password for an existing account)
Workstation:    LAB-WS01
```

Key observations from the full (synthetic) event set:

- **One account, one source, steady cadence** — classic guessing shape, not
  a password spray (which would show many accounts) and not a stale-credential
  retry storm (which usually shows a service or mapped-drive workstation and
  stops after a reset).
- **SubStatus `0xC000006A`** confirms the account exists and the password was
  wrong — the guesser knew a valid username.
- **The 4624 success used the same source and logon type** as the failures,
  which in production would mean the guessed password worked from the
  attacker's position. In the lab it was the operator's control logon, proven
  by the simulation record — exactly the fact an analyst must establish
  before downgrading.
- No 4672 (special privileges assigned), no new service/task, no outbound
  connection from the host in the following hour of lab telemetry.

## Indicators of compromise (synthetic — do not blocklist)

| Type | Value | Note |
|---|---|---|
| Source IP | `192.0.2.45` | RFC 5737 documentation range; fictional |
| Account | `lab-test-user` | Lab-only test account |
| Host | `LAB-WS01` | Isolated lab VM |

These values are documentation placeholders. They must never be added to a
real blocklist or shared as threat intelligence.

## MITRE ATT&CK mapping

| Tactic | Technique | Why |
|---|---|---|
| Credential Access | **T1110.001 Password Guessing** | Repeated 4625 failures against one account |
| Initial Access / Persistence | **T1078 Valid Accounts** | The 4624 success after failures (lab control logon; in production, treat as compromise until disproven) |

## Verdict

**True positive detection, benign lab activity.** The detection worked as
designed: frequency threshold, then success-after-failures escalation. The
activity itself was the authorized simulation, confirmed against the recorded
window, account, and source. Confidence: high, based on the simulation log —
not on the alert looking harmless.

## Containment (lab actions; production equivalents in brackets)

1. Disabled the test account at the end of the exercise.
   [Production: force password reset + revoke sessions for the account;
   block the source at the edge only after confirming it is not a shared NAT
   egress for legitimate users.]
2. Reverted `LAB-WS01` to the pre-simulation snapshot.
   [Production: isolate the host if post-logon activity is unexplained;
   preserve volatile evidence before reimaging.]
3. Kept the alert and this write-up as detection evidence; no blocklist entry
   was created for a documentation IP.

## Escalation

No escalation required in the lab. In production this pattern escalates to
Tier 2 / incident response immediately when: the success cannot be explained
by the user, the account is privileged or a service account, the source is
external and previously unseen, or any post-logon discovery/persistence
activity appears. Notify the account owner through an out-of-band channel —
never by replying inside a possibly compromised mailbox.

## Lessons learned

- **Success-after-failures is the signal.** Eleven failures alone are noise
  in many environments; one success from the same source changes the incident.
  Both rules (frequency + escalation) earned their place.
- **SubStatus codes save time.** `0xC000006A` (wrong password) vs
  `0xC0000064` (no such user) immediately separates guessing from spraying.
- **Record the simulation window.** Without the operator's start/stop log,
  this alert would have been indistinguishable from a real compromise —
  which is the point of the exercise, and why the log is part of the evidence.
- **Tuning idea:** suppress repeat alerts for the same account/source for
  30 minutes after the first escalation, but never suppress a *new* success.
