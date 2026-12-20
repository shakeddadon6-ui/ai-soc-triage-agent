# Incident Write-Up 03 — Phishing-Shaped Delivery and Execution

> **Lab exercise — synthetic data.** This investigation was produced from the
> controlled simulation in [`../../lab/attack-simulation.md`](../../lab/attack-simulation.md)
> (Scenario C). No real phishing mail was sent, no credential page existed,
> no macro or malware ran, and the only domain involved is an unresolvable
> `.invalid` name. Sender, headers, host, account, timestamps, and addresses
> are fictional; IPs come from the RFC 5737 documentation ranges. The
> mail-flow analysis is done on synthetic headers to practice the workflow
> safely.

| Field | Value |
|---|---|
| Incident ID | LAB-INC-003 |
| Severity | Critical shape at detection; closed as benign lab activity after correlation |
| Status | Closed — confirmed lab simulation |
| Affected host | `LAB-WS01` (isolated Windows lab VM) |
| Affected account | `lab-analyst` (lab operator account) |
| Detection | Sysmon Events 11 + 1 + 22 → document-parent/shell and DNS-canary rules in [`../../lab/detection-rules.md`](../../lab/detection-rules.md); Sentinel KQL in [`../../lab/sentinel-kql.md`](../../lab/sentinel-kql.md) |

## Summary

A file named like an invoice appeared in the lab user's Downloads folder,
followed within a minute by a shell process and a DNS query for
`login.example.invalid`. That sequence — document-like drop, shell
execution, outbound name lookup — is the endpoint fingerprint of a phishing
attachment or link that worked, so it was triaged as Critical until proven
otherwise. Investigation showed every step was the planned simulation: the
"invoice" was a plain-text marker file, the shell ran only the harmless
`Write-Host "SOC-LAB-SIMULATION"` payload from incident 02, and the
`.invalid` domain failed to resolve exactly as designed. The synthetic mail
headers were then analyzed on paper to practice the delivery-side half of a
phishing investigation: authentication failures, look-alike sender domain,
and recipient scoping.

## Timeline (UTC, synthetic lab clock)

| Time | Event |
|---|---|
| T+00:00 | Simulation window opened; synthetic message "delivered" to lab mailbox (paper exercise) |
| T+02:00 | Sysmon Event 11: `invoice-lab.txt` created in `Downloads` |
| T+03:10 | File opened in Notepad (simulated user click); marker + `.invalid` link observed |
| T+03:40 | Sysmon Event 1: shell launched with encoded marker payload (simulated execution) |
| T+03:45 | Sysmon Event 22: DNS query for `login.example.invalid` — NXDOMAIN, by design |
| T+04:00 | Document-parent/shell and DNS-canary detections fire |
| T+10:00 | Headers, file, process tree, and DNS outcome reviewed; simulation confirmed |
| T+20:00 | Test file deleted, snapshot reverted, incident closed |

## Evidence (synthetic, labelled)

Endpoint evidence, abbreviated:

```text
[Synthetic lab events — not real telemetry]
Sysmon 11 FileCreate:  C:\Users\lab-analyst\Downloads\invoice-lab.txt
Sysmon 1  ProcessCreate: powershell.exe -EncodedCommand <lab marker, see incident 02>
                         ParentImage: C:\Windows\System32\cmd.exe (simulated click chain)
Sysmon 22 DnsQuery:    login.example.invalid  -> NXDOMAIN (unresolvable by design)
Network:               no successful external connection (no Sysmon Event 3 to any public IP)
```

Synthetic message headers analyzed for the delivery-side workflow:

```text
[Synthetic headers — fictional sender, documentation IPs only]
From:            "Billing Dept" <billing@examp1e-billing.example>
Reply-To:        <billing@examp1e-billing.example>
Subject:         Invoice overdue — action required
Authentication-Results: spf=fail (sender IP 198.51.100.23 not authorized)
                        dkim=none
                        dmarc=fail (domain has no aligned pass)
X-Lab-Note:      Paper exercise only; no message was actually sent.
```

What the analyst established, in order:

1. **Delivery:** SPF fail + no DKIM + DMARC fail on a look-alike domain
   (`examp1e-…` with a digit `1`) is a textbook spoofing profile. In
   production the next questions are gateway verdict, how it reached the
   inbox, and how many other mailboxes received it.
2. **Execution:** file drop → shell → DNS is the full phishing kill-chain
   shape on the endpoint. Each step alone is weak; the sequence inside
   two minutes is the detection.
3. **Impact:** payload decoded to the harmless lab marker; DNS could not
   resolve; no credential prompt existed to fall for; no persistence, no
   mailbox rule, no token theft indicators in lab telemetry.
4. **Scope:** one lab host, one lab account, one synthetic message. The
   production equivalent — searching all mailboxes for the sender/subject/
   attachment hash and all endpoints for the domain — is listed under
   Containment because it is the step most often skipped.

## Indicators of compromise (synthetic — do not blocklist)

| Type | Value | Note |
|---|---|---|
| Sender domain | `examp1e-billing.example` | Fictional look-alike; `.example` never resolves |
| Link domain | `login.example.invalid` | `.invalid` is unresolvable by design |
| Sender IP | `198.51.100.23` | RFC 5737 documentation range |
| Attachment | `invoice-lab.txt` | Plain-text lab marker, not a real attachment |
| Host / account | `LAB-WS01` / `lab-analyst` | Lab-only identities |

## MITRE ATT&CK mapping

| Tactic | Technique | Why |
|---|---|---|
| Initial Access | **T1566.001 Spearphishing Attachment** / **T1566.002 Spearphishing Link** | Invoice lure with attachment + link (simulated) |
| Execution | **T1204.002 Malicious File** | User-opened file leading to shell execution (simulated) |
| Execution | **T1059.001 PowerShell** | Encoded marker payload (see incident 02) |
| Command and Control | **T1071.004 DNS** (shape only) | Shell-driven lookup of the lure domain; unresolvable in the lab |

## Verdict

**True positive detection of a phishing-shaped sequence, benign lab
activity.** The endpoint sequence and the header profile would both justify
Critical handling in production. Closure rests on three independent facts —
decoded harmless payload, unresolvable domain, and the recorded simulation
window — not on the message "looking like a test".

## Containment (lab actions; production equivalents in brackets)

1. Deleted `invoice-lab.txt`, reverted the VM snapshot.
   [Production: purge the message from all mailboxes, block sender domain
   and link domain at gateway/proxy/DNS, and hunt endpoints for the
   attachment hash and domain.]
2. No credentials were entered anywhere, so no reset was needed.
   [Production: if a user entered credentials, force reset + revoke
   sessions/tokens immediately, check mailbox rules and OAuth grants, and
   assume the password is burned even if MFA held.]
3. Recorded the synthetic indicators in this write-up only.
   [Production: share real IOCs with the team/threat-intel platform with
   first/last-seen and confidence, clearly separated from lab placeholders.]

## Escalation

No escalation required in the lab. In production, escalate to Tier 2 / IR
and notify the mail/security engineering owner when: the message bypassed
the gateway despite authentication failures, more than one user received or
clicked it, credentials were submitted, the payload executed with network
success, or mailbox rules/forwarding appeared afterward. A single-user
report with no click is a hunt-and-purge task; a click with execution is an
incident.

## Lessons learned

- **Sequence beats single events.** File drop, shell, and DNS are each
  explainable alone; together inside two minutes they are a phishing
  execution until disproven. Correlate across Sysmon event types, not just
  within one.
- **Headers are evidence, not decoration.** SPF/DKIM/DMARC results plus the
  look-alike domain explained *how* the lure was built and what to block;
  endpoint telemetry alone would have missed the delivery fix.
- **Scope before closure.** "One user reported it" is never the scope.
  Search mailboxes and endpoints for the sender, subject, hash, and domain
  before closing — in the lab this was trivial, which is why the habit is
  practiced here.
- **Safe simulation has limits, stated plainly.** This exercise proves the
  endpoint and analysis workflow; it does not test gateway filtering, user
  reporting behavior, or credential-page defense. Those need their own
  authorized tests, not improvisation.
