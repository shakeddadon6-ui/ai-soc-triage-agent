# Case Studies

Three worked investigations on the platform's synthetic dataset. Every
event, host and IP here is fictional (RFC 5737 documentation ranges and
private addresses); the value is the workflow: enrichment → correlation →
MITRE ATT&CK mapping → containment → detection-as-code export.

| # | Case | Primary technique | Outcome |
|---|---|---|---|
| 1 | [SSH brute-force campaign](01-ssh-brute-force.md) | T1110 Brute Force | Critical True Positive, source auto-blocked (simulated) |
| 2 | [Encoded PowerShell loader](02-powershell-loader.md) | T1059.001 PowerShell | Critical True Positive, host isolation recommended |
| 3 | [DNS tunneling exfiltration](03-dns-tunneling.md) | T1071.004 DNS | High True Positive, domain block + hunt recommended |

Each case ends with the Sigma/YARA rules the platform now generates from the
triaged alert (`src/detection_export.py`), so a one-off investigation becomes
a reusable detection. The same three patterns are playable in the
[purple-team simulator](../../src/purple_team.py) and the
[live demo](https://ai-soc-triage-agent.vercel.app).
