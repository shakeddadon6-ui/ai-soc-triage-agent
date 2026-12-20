# Detection Pack (Sigma)

Ten Sigma detection rules with labeled test data and a false-positive
measurement harness. Every rule carries MITRE ATT&CK tags and a
`falsepositives` section; every rule ships with attack events that must
fire and benign near-miss events that must not.

```text
detections/
├── sigma/       # 10 Sigma rules (YAML)
├── tests/       # per-rule labeled events: {"attack": [...], "benign": [...]}
└── evaluate.py  # FP/FN measurement report (exit 1 on any FP or missed attack)
```

## Rules

| Rule | MITRE | Level |
| --- | --- | --- |
| PowerShell Encoded Command Execution | T1059.001 | high |
| LSASS Memory Access for Credential Dumping | T1003.001 | critical |
| Registry Run Key Persistence | T1547.001 | medium |
| SSH Brute Force From Single Source | T1110.001 | high |
| AWS Console Login Without MFA | T1078.004 | medium |
| Volume Shadow Copy Deletion via vssadmin | T1490 | critical |
| Outbound Connection to Non-Standard Port | T1571 | medium |
| Ransomware Ransom Note File Creation | T1486 | high |
| Certutil Download of Remote File | T1105 | high |
| Windows Security Event Log Cleared | T1070.001 | high |

## Measure false positives

```bash
python -m detections.evaluate          # table: TP/FP/FN/TN per rule + totals
python -m detections.evaluate --json   # machine-readable
```

The evaluator (`src/detection_pack.py`) implements the Sigma subset this
pack uses: field selections with `contains` / `startswith` / `endswith` /
`all` / `gt`/`gte`/`lt`/`lte` / `exists` modifiers, list values (OR), and
conditions with `and` / `or` / `not`, parentheses and
`1 of selection_*` / `all of selection_*`. The same measurement runs in
the existing unit suite (`tests/test_detection_pack.py`), so CI fails if
a rule change introduces a false positive or misses an attack event.
All sample IPs use RFC 5737 documentation ranges; all events are synthetic.
