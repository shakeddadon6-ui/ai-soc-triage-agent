# Incident Write-Up 02 — Suspicious Encoded PowerShell

> **Lab exercise — synthetic data.** This investigation was produced from the
> controlled simulation in [`../../lab/attack-simulation.md`](../../lab/attack-simulation.md)
> (Scenario B): a harmless `Write-Host` marker launched through an encoded
> PowerShell command on an isolated VM. Host, account, timestamps, hashes,
> and addresses are fictional; IPs come from the RFC 5737 documentation
> ranges. No malware was used and nothing connected to a real network.

| Field | Value |
|---|---|
| Incident ID | LAB-INC-002 |
| Severity | High at detection; closed as benign lab activity after decode |
| Status | Closed — confirmed lab simulation |
| Affected host | `LAB-WS01` (isolated Windows lab VM) |
| Affected account | `lab-analyst` (lab operator account) |
| Detection | Sysmon Event 1 → Wazuh encoded-PowerShell rule; Sigma + Sentinel KQL equivalents in [`../../lab/detection-rules.md`](../../lab/detection-rules.md) and [`../../lab/sentinel-kql.md`](../../lab/sentinel-kql.md) |

## Summary

Sysmon recorded `powershell.exe` starting with `-NoProfile
-ExecutionPolicy Bypass -EncodedCommand <Base64>` on `LAB-WS01`, spawned by
an interactive shell. Encoded commands plus execution-policy bypass are a
high-fidelity malicious shape — legitimate software rarely needs both — so
the alert was triaged as High before anyone knew what the payload did. The
analyst decoded the Base64 (UTF-16LE, as PowerShell expects) and corroborated
it with script-block logging: the entire payload was
`Write-Host "SOC-LAB-SIMULATION"`. No network connection, file drop,
persistence, or child process followed. The activity matched the recorded
simulation window and was closed as a true-positive detection of benign lab
activity.

## Timeline (UTC, synthetic lab clock)

| Time | Event |
|---|---|
| T+00:00 | Simulation window opened; benign control command (`Get-Date`) run first |
| T+01:00 | Sysmon Event 1: `powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand …` |
| T+01:05 | Wazuh encoded-PowerShell rule fires (level 11) |
| T+01:10 | PowerShell 4104 script block logged: decoded `Write-Host` marker |
| T+03:00 | Analyst decodes Base64 offline; payload confirmed harmless |
| T+05:00 | Parent/child tree, network, and file activity reviewed — clean |
| T+08:00 | Verdict recorded against simulation log; incident closed |

## Evidence (synthetic, labelled)

Abbreviated Sysmon process-create event:

```text
[Synthetic lab event — not real telemetry]
EventID:        1 (ProcessCreate, Microsoft-Windows-Sysmon/Operational)
Computer:       LAB-WS01
User:           LAB-WS01\lab-analyst
Image:          C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
CommandLine:    powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand VwByAGkAdABlAC0ASABvAHMAdAAgACIAUwBPAEMALQBMAEEAQgAtAFMASQBNAFUATABBAFQASQBPAE4AIgA=
ParentImage:    C:\Windows\System32\cmd.exe
Hashes:         SHA256=0000000000000000000000000000000000000000000000000000000000000000  (synthetic placeholder)
IntegrityLevel: Medium
```

Decoded payload (Base64 → UTF-16LE), verified two ways — offline decode and
the 4104 script-block log:

```powershell
Write-Host "SOC-LAB-SIMULATION"
```

What the analyst checked before downgrading:

- **Decode first, judge second.** The flags alone could not distinguish an
  installer from a download cradle; the decoded text could.
- **Parent chain:** interactive `cmd.exe` under the operator's session — not
  Office, not a browser, not a service. A document parent would have kept
  this at High regardless of payload (see incident 03).
- **No follow-on activity:** no Sysmon Event 3 network connection from the
  process, no Event 11 file creation, no registry Run-key write, no child
  processes.
- **Control comparison:** the benign `Get-Date` run minutes earlier produced
  a plain process-create event with no flags — confirming the rule fires on
  the *shape*, not on PowerShell existing.

## Indicators of compromise (synthetic — do not blocklist)

| Type | Value | Note |
|---|---|---|
| Command line | `-EncodedCommand VwByAGkAdABlAC0ASABvAHMAdAAgACIAUwBPAEMALQBMAEEAQgAtAFMASQBNAFUATABBAFQASQBPAE4AIgA=` | Decodes to a harmless lab marker |
| File hash | `SHA256=000…000` | Synthetic placeholder, not a real hash |
| Host / account | `LAB-WS01` / `lab-analyst` | Lab-only identities |

No network indicator exists: the simulation made no connection, by design.
In a real case, the decoded payload's URL/IP (here it would be a
documentation address such as `203.0.113.77` or a `.invalid` domain) becomes
the IOC to hunt across the fleet.

## MITRE ATT&CK mapping

| Tactic | Technique | Why |
|---|---|---|
| Execution | **T1059.001 PowerShell** | Shell used as the execution vehicle |
| Defense Evasion | **T1027 Obfuscated Files or Information** | Base64-encoded command hides intent from casual inspection |
| Defense Evasion | **T1140 Deobfuscate/Decode Files or Information** | (Attacker-side counterpart the analyst reverses during triage) |

## Verdict

**True positive detection, benign lab activity.** The rule correctly flagged
a malicious *shape*; decoding and script-block logging proved a harmless
*payload*; the simulation log proved authorization. All three steps were
necessary — skipping the decode and trusting the lab context would have been
exactly the habit that misses a real intrusion hiding inside a maintenance
window.

## Containment (lab actions; production equivalents in brackets)

1. No host isolation needed; shell closed, snapshot retained for the next
   scenario. [Production: if the payload is unknown or malicious, isolate
   the host, kill the process tree, and preserve the command line and script
   blocks before they rotate.]
2. Marker string `SOC-LAB-SIMULATION` recorded so future lab events can be
   recognized — and so its *absence* in a similar alert is meaningful.
   [Production: hunt the decoded payload's indicators and the parent
   document/hash across all endpoints and mailboxes.]
3. No allow-list entry created for encoded PowerShell. [Production:
   allow-list only a specific signed parent + script path, never the flag.]

## Escalation

No escalation required in the lab. In production, escalate to Tier 2 / IR
when: the payload cannot be decoded, script-block logging is missing or
tampered with, the parent is Office/a browser/a service, any network
connection or persistence follows, or the same shape appears on multiple
hosts. Missing 4104 logging on a host that runs encoded PowerShell is itself
a finding.

## Lessons learned

- **Flags detect, decode decides.** `-EncodedCommand` + `-ExecutionPolicy
  Bypass` is a reliable *detection*; only the decoded payload plus 4104
  logging supports a *verdict*.
- **Script-block logging is non-negotiable.** Without Event 4104, the analyst
  depends on the command line surviving intact — attackers truncate and
  nest encoding precisely to break that.
- **Parent process is half the story.** The same command from `cmd.exe` in a
  lab and from `WINWORD.EXE` in production are different incidents.
- **Keep a benign control.** Running `Get-Date` first proved the pipeline
  distinguishes normal PowerShell from the flagged shape, which is what makes
  the alert trustworthy.
