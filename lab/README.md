# SOC Home Lab — Wazuh SIEM + Sysmon Telemetry

> **Honest scope:** This is a documented, reproducible **lab design** for learning
> detection engineering and SOC triage. It is not a production deployment, it
> the companion write-ups use synthetic events. The stack itself was really
> run on the author's Windows PC on 2026-12-20 — see
> [`REAL-RUN-2026-12-20.md`](REAL-RUN-2026-12-20.md) for what ran, the 187
> dashboard alerts observed, and the honest limits (no endpoint agent yet). Run it only on hardware and virtual
> machines you own.

This lab complements the AI SOC Triage platform in the repository root: Wazuh
collects and correlates endpoint telemetry, Sysmon enriches Windows events,
and the triage workflow (or a human analyst) works the resulting alerts.
Microsoft Sentinel equivalents of the same detections are provided as KQL in
[`sentinel-kql.md`](sentinel-kql.md) for analysts who also work in Azure.

## Architecture

```mermaid
flowchart LR
    subgraph Endpoint["Isolated lab VM (Windows)"]
        WIN["Windows Security log<br/>4624 / 4625 / 4672"]
        SYS["Sysmon<br/>sysmonconfig.xml"]
        AGENT["Wazuh agent"]
        WIN --> AGENT
        SYS --> AGENT
    end

    subgraph SIEM["Docker host (localhost only)"]
        MGR["Wazuh manager<br/>rules + correlation"]
        IDX["Wazuh indexer<br/>alert storage"]
        DASH["Wazuh dashboard<br/>127.0.0.1:5601"]
        MGR --> IDX --> DASH
    end

    subgraph Triage["Analysis"]
        RULES["detection-rules.md<br/>Wazuh + Sigma"]
        KQL["sentinel-kql.md<br/>Sentinel equivalents"]
        INC["docs/incidents/<br/>worked write-ups"]
        APP["AI SOC Triage<br/>repository root"]
    end

    AGENT -->|"1514/1515 (lab network)"| MGR
    DASH --> RULES
    DASH --> INC
    RULES -.->|"same logic, cloud SIEM"| KQL
    DASH -.->|"exported alert JSON"| APP
```

## Contents

| File | Purpose |
|---|---|
| [`docker-compose.yml`](docker-compose.yml) | Single-node Wazuh stack (manager, indexer, dashboard), localhost-bound ports, secrets via environment only |
| [`sysmonconfig.xml`](sysmonconfig.xml) | Balanced Sysmon configuration: process, network, file, registry, DNS, and process-access telemetry |
| [`attack-simulation.md`](attack-simulation.md) | Safe, controlled, malware-free simulations that generate the telemetry the detections expect |
| [`detection-rules.md`](detection-rules.md) | Wazuh custom rules and Sigma equivalents, with tuning and false-positive notes |
| [`sentinel-kql.md`](sentinel-kql.md) | Microsoft Sentinel KQL versions of the same detections |

Worked investigations built on this lab live in
[`../docs/incidents/`](../docs/incidents/): brute force, suspicious
PowerShell, and phishing.

## Prerequisites

- A Docker host you control (Linux recommended) with Docker Engine and the
  Compose plugin. Wazuh's indexer needs generous memory; budget at least
  4 GB RAM for the stack and raise `vm.max_map_count` as the upstream Wazuh
  Docker documentation describes.
- One isolated Windows lab VM (snapshot before you start) for the Wazuh agent
  and Sysmon. Keep it on a host-only or otherwise isolated network; never
  bridge a simulation VM onto a production LAN.
- Certificates for the indexer/manager/dashboard TLS: generate them with the
  upstream Wazuh certificate tooling for your chosen version and mount them
  as the compose file expects. Certificates and keys are **never** committed
  to this repository.

## Configuration — documented lab-only password, no hash step

All published ports bind to `127.0.0.1` only. The lab uses one documented
lab-only password, `LabPass123!`, for the indexer `admin`/`kibanaserver`
users (precomputed bcrypt hashes in
`config/wazuh_indexer/internal_users.yml`), the dashboard, filebeat and the
manager API. No `.env`, environment variables or manual hashing are needed.
This is not a real secret: never expose the ports, never reuse the password,
and do not paste real credentials into issues, screenshots, or commits.
First run only, generate local certificates:
`docker compose -f generate-indexer-certs.yml run --rm generator`.
If a previous broken run exists, reset with `docker compose down -v` so the
indexer re-initializes its security index from the precomputed hashes.

## Run

```bash
cd lab
docker compose config        # validates port bindings
docker compose up -d
docker compose ps
docker compose logs -f wazuh.manager
```

Then open the dashboard at <https://localhost:8443> (log in as `admin` / `LabPass123!`) **on the Docker host
itself**. All published ports bind to `127.0.0.1` only (see the compose
file); reaching the lab from another machine is intentionally not supported
by this configuration. If you need remote access, put the host behind your
own VPN and re-bind deliberately — do not simply change `127.0.0.1` to
`0.0.0.0` on an internet-facing machine.

Install the Wazuh agent and Sysmon on the isolated Windows VM, enroll the
agent with the manager over the lab network, and load the Sysmon
configuration:

```powershell
# On the lab VM only, from an elevated prompt, with Sysmon from Microsoft Sysinternals
.\Sysmon64.exe -accepteula -i .\sysmonconfig.xml
# Verify / update later:
.\Sysmon64.exe -c .\sysmonconfig.xml
```

## Verify the pipeline

1. Confirm the agent shows as active in the dashboard.
2. Generate one harmless event (for example, a single failed logon for a
   dedicated lab test account — see [`attack-simulation.md`](attack-simulation.md)).
3. Confirm the event is searchable in the dashboard and matches the expected
   rule in [`detection-rules.md`](detection-rules.md).
4. Export or copy the alert JSON and run it through the triage app in the
   repository root to compare the analyst verdict with the write-ups.

## Teardown

```bash
cd lab
docker compose down            # stop containers, keep volumes
docker compose down -v         # also delete lab data volumes (destructive)
```

Revert the Windows VM to its pre-lab snapshot, remove the test account, and
delete local `.env` and certificate files when you are done. `down -v`
permanently deletes the indexed lab alerts; export anything you want to keep
first.

## Safety rules

- **Isolation first.** Simulations run only in the lab VM on an isolated
  network, against accounts and hosts created for the lab.
- **No malware, ever.** The simulations in this folder use built-in OS
  features and harmless payloads (for example, an encoded `Write-Host`).
  Nothing here downloads or executes real malicious code.
- **No real targets.** Never point a simulation at a system, account, or
  network you do not own and have explicit permission to test.
- **Localhost binding.** Keep the published ports on `127.0.0.1`. A SIEM
  dashboard with lab credentials must not become an internet-facing service.
- **Synthetic data only.** Documentation IP ranges (RFC 5737:
  `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and `.invalid` /
  `.example` domains are used in every example so nothing here can be
  mistaken for, or collide with, a real indicator.
