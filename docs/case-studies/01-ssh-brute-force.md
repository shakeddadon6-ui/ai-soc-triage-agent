# Case Study 1 — SSH Brute-Force Campaign

> Synthetic scenario (`DEMO-1001` / `DEMO-1004`). IPs are RFC 5737
> documentation addresses; no real telemetry.

## Summary

An external source ran a high-volume SSH password-guessing campaign against
two hosts within ~8 hours. Threat-intel enrichment marked the source as
known-bad, correlation linked the second wave to the first, and the SOAR
step auto-blocked the source (simulated in demo mode).

## Timeline

| Time (UTC) | Event | Signal |
|---|---|---|
| 2026-01-05 02:14 | `DEMO-1001` — 47 failed `root` logins in 2 min on `demo-web-01` from `203.0.113.45` | Failure volume far above baseline |
| 02:14 | Enrichment: abuse score **98/100** for the source | Known-bad actor, not a typo burst |
| 09:12 | `DEMO-1004` — 31 more failures, same source, now against `demo-db-01` | Correlation: **REPEAT SOURCE IP** → severity/confidence escalated |

## Triage verdict

- **Verdict:** True Positive · **Severity:** Critical · **Confidence:** 94→99% after correlation
- **MITRE ATT&CK:** Credential Access → [T1110 Brute Force](https://attack.mitre.org/techniques/T1110/)
- **Why not a false positive:** a benign explanation (expired token, caps
  lock) produces a handful of failures from a clean source followed by a
  success — see the labeled dataset's benign cases. 47 failures in 2 minutes
  from a 98/100 source has no benign story.

## Response

1. Block `203.0.113.45` at the perimeter (SOAR auto-block for Critical True
   Positives from public IPs; written as `DEMO-SIMULATED` in demo mode).
2. Enforce key-only SSH / MFA; disable direct `root` password login.
3. Hunt for any *successful* login from that source across all hosts —
   blocking the source does not undo a success that already happened.

## Detection-as-code

Exported from the triaged alert with `src/detection_export.py`
(status `test` — tune thresholds before production):

```yaml
title: "SOC triage: Brute Force (T1110) on demo-web-01"
status: test
logsource:
    product: linux
    category: authentication
detection:
    selection:
        EventType: "SSH_AUTH_FAILURE"
        SourceIp: "203.0.113.45"
    keywords:
        - "failed password"
    condition: selection and keywords
level: critical
tags:
    - attack.credential_access
    - attack.t1110
```

In production the `SourceIp` would be dropped and replaced with a
count-over-time aggregation (e.g. ≥20 failures / 5 min per source) — the
export is a starting point, not a finished rule.

## Lessons

- Volume alone is ambiguous; volume **× reputation** is decisive.
- Correlation turned two medium-looking waves into one campaign and raised
  confidence — stateful history is what separates triage from alert sorting.
- The blocklist is containment, not closure: always hunt for successes.
