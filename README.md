# 🛡️ AI SOC Triage & Autonomous SOAR Platform

An end-to-end Security Operations Center (SOC) alert triage, stateful correlation, and incident response platform built in Python. Designed to reduce Tier-1/Tier-2 alert fatigue by combining live endpoint telemetry, dynamic log parsing, Threat Intelligence enrichment, historical attack correlation, structured LLM reasoning, and automated firewall containment.

---

## 🏗️ System Architecture & Pipeline

```text
[ Windows Event Viewer ] ──┐
[ CSV / JSON Log Upload ] ─┼─► [ Pydantic Normalization ] ─► [ Threat Intel (AbuseIPDB) ]
[ Sample Telemetry ] ──────┘                                            │
                                                                        ▼
[ CISO Incident Report ] ◄── [ SOAR Firewall Blocklist ] ◄── [ Gemini Structured Triage ] ◄── [ Stateful SQLite Correlation ]