# Run the real Wazuh stack on your own PC (step by step)

Honest status: the full manager+indexer+dashboard stack could not complete in the cloud sandbox (memory exhausted, indexer needs several GB). A real local telemetry run and real CISA KEV feed analysis were executed and saved in `real-run-evidence.json`. The steps below run the **real** stack on your computer.

## Requirements
- Docker Desktop (Windows) or Docker Engine (Linux), 8 GB RAM free recommended, 20 GB disk.
- Isolated Windows VM (snapshot first) for agent+Sysmon. Host-only network.

## Steps
1. Clone: `git clone https://github.com/shakeddadon6-ui/ai-soc-triage-agent.git` then `cd ai-soc-triage-agent/lab`
2. No `.env` or password hashing needed: the lab uses the documented localhost-only password `LabPass123!` everywhere, with precomputed bcrypt hashes in `config/wazuh_indexer/internal_users.yml`. Never expose the ports or reuse this password.
3. Generate certificates: `docker compose -f generate-indexer-certs.yml run --rm generator` (do not commit certs). If a previous broken run exists, first restore any locally modified config (`git checkout -- lab/config lab/docker-compose.yml` from repo root) and reset volumes with `docker compose down -v` so the indexer re-initializes its security index from the precomputed hashes.
4. `docker compose config` — verify ports bind to 127.0.0.1 only.
5. `docker compose up -d` then `docker compose ps` (wait 3-5 min for indexer).
6. Open https://localhost:8443 on the host (self-signed lab cert: Advanced -> Proceed), log in as `admin` with password `LabPass123!`. Manager API is on https://127.0.0.1:55100.
7. In the isolated VM: install Sysmon `.\Sysmon64.exe -accepteula -i .\sysmonconfig.xml`, install Wazuh agent, enroll to manager.
8. Confirm agent Active in dashboard.
9. Run one harmless simulation from `attack-simulation.md` (encoded Write-Host marker).
10. Verify alert in dashboard, note rule id/level/MITRE, export alert JSON, screenshot dashboard (crop credentials/hostname).
11. Save evidence under `lab/evidence-real/` with timeline + verdict. Do not claim more than ran.
12. Teardown: `docker compose down`, revert VM snapshot, delete local certs.

## Troubleshooting
- Indexer exits: raise Docker memory, set `vm.max_map_count=262144` on Linux host.
- Dashboard 502: indexer still starting; check `docker compose logs wazuh.indexer`.
- Agent disconnected: check lab-network routing to manager 1514/1515, enrollment key.
