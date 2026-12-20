# Evidence Pack — Controlled Encoded-PowerShell Run

> **Dynamic view:** open [`index.html`](index.html) for a replayable timeline,
> payload decoder, and a false-positive tuning toggle. Static render:
> [`dashboard.svg`](dashboard.svg).

![Evidence dashboard render](dashboard.svg)

## The analyst story in 30 seconds

A document-shaped parent spawned PowerShell with `-ExecutionPolicy Bypass`
and an `-EncodedCommand`. Rule **100201** fired at level 11 (MITRE
**T1059.001 / T1027**). Flags alone do not decide severity — decode does:
script-block logging (Event 4104) shows the payload is only
`Write-Host "SOC-LAB-SIMULATION"`. Verdict: **true positive for the
controlled simulation, harmless in impact** — no network connection, no
persistence, no credential access. A signed-updater twin with identical
flags was suppressed by parent + signer allow-listing, which is the tuning
that keeps this detection usable in a real SOC.

## Timeline

| Time | Event | Outcome |
|---|---|---|
| T+0s | Benign control: `powershell -Command Get-Date` | No alert |
| T+7s | Controlled attack: encoded command + bypass flags | **Alert 100201, level 11** |
| T+9s | Script-block 4104: decoded harmless marker | Ground truth |
| T+14s | Signed updater, same flags, SYSTEM | Suppressed (FP tuning) |
| T+18s | DNS canary `login.example.invalid` | NXDOMAIN by design |

## Measurement

[`metrics.json`](metrics.json): 10 labeled variants (5 attack shapes,
5 benign) → TP=5, FP=0, FN=0, TN=5, precision/recall 1.00 on this small
lab set. That proves the rule logic and the tuning decision; it is **not**
a production performance claim. The repo-wide labeled evaluation
(54 alerts) and the 10-rule Sigma pack with CI false-positive gating live
at the repository root and in `detections/`.

## False-positive tuning — the decision that matters

Never allow-list the *flag*; allow-list a specific signed parent process.
The run proves both directions: unsigned/document parent alerts, signed
updater parent suppresses. Toggle it in [`index.html`](index.html) to see
the alert count change from 1 to 2 without tuning.

## Files

| File | What it is |
|---|---|
| [`run_evidence.py`](run_evidence.py) | Reproducible run: executes the harmless marker, shapes telemetry, applies detection + tuning, measures variants |
| [`telemetry.jsonl`](telemetry.jsonl) | Sanitized Sysmon-like / PowerShell events |
| [`alerts.json`](alerts.json) | Wazuh-shaped alert envelope (rule 100201) |
| [`run-summary.json`](run-summary.json) | Run facts, suppression decision, verdict |
| [`metrics.json`](metrics.json) | Labeled-variant measurement |
| [`queries.md`](queries.md) | Wazuh + Sentinel KQL + Sigma reproduction queries |
| [`index.html`](index.html) | Dynamic Evidence Explorer (replay, decode, tuning toggle) |
| [`dashboard.svg`](dashboard.svg) | Static dashboard render of the same run |

## Honesty note — what ran, what is synthetic

- **Actually executed:** the harmless decoded marker ran locally via
  `run_evidence.py` (exit code and stdout recorded in `run-summary.json`),
  and the detection/tuning/measurement logic ran over the telemetry.
- **Synthetic by design:** the Windows endpoint (`LAB-WS01`), user, parent
  chain, binary hashes, RFC 5737 source IP, and the Wazuh alert envelope
  shape. Field names match [`../detection-rules.md`](../detection-rules.md).
- **Not claimed:** a live Wazuh manager/indexer/dashboard stack ingested
  this run. The full stack is documented in [`../README.md`](../README.md)
  (localhost-bound Compose, env-only secrets); run it on a Docker host you
  control, enroll an isolated Windows VM with Sysmon, replay
  [`../attack-simulation.md`](../attack-simulation.md) Scenario B, and the
  same rule, queries, and verdict apply end to end.
- **Safety:** no malware, no real target, no network egress, `.invalid`
  canary only. Nothing here needs or contains a secret.
