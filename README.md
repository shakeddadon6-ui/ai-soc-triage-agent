# 🛡️ AI SOC Triage & SOAR Assistant

An automated Tier-1/Tier-2 Security Operations Center (SOC) pipeline that ingests security alerts, enriches indicators of compromise (IoCs) with threat intelligence, maps behaviors to the **MITRE ATT&CK** framework using **Gemini**, and provides an interactive **Streamlit** analyst workbench with one-click **SOAR** containment actions.

## 📸 Dashboard Preview

![SOC Triage Overview](docs/dashboard-overview.png)
![Incident Investigation & SOAR Actions](docs/incident-investigation.png)


## 🏗️ Architecture

```text
[Raw Security Logs (JSON)]
          │
          ▼
[Threat Intel Enrichment (AbuseIPDB API / RFC-1918 Filter)]
          │
          ▼
[AI Triage Engine (Gemini + Pydantic Structured Output)]
          │
          ├──► MITRE ATT&CK Tactic & Technique Mapping
          ├──► True Positive vs. False Positive Verdict
          │
          ▼
[SQLite Persistence (soc_alerts.db)] ──► [Streamlit SOC Dashboard & SOAR Actions]