# Evaluation at scale
- `sample_data/labeled_alerts_330.json`: 330 labeled cases (180 malicious / 10 attack families, 150 benign twins / 10 families), RFC5737 IPs.
- `tests/test_evaluation_330.py`: per-family accuracy printed, precision/recall gate >=0.85 in existing CI (test discovery picks it up; no workflow change needed).
- Real public data: CISA KEV catalog 2026.12.18 analyzed live — 1,861 known-exploited vulns, 366 ransomware-known (see lab/real-run-evidence.json). This is real feed data, not synthetic.
- Honest limit: labeled alerts are synthetic; they measure triage logic and tuning, not production SOC performance.
