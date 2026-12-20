# Controlled Attack Simulation — Safe, Malware-Free

Purpose: generate **real telemetry for fake attacks** so the detections in
[`detection-rules.md`](detection-rules.md) and the investigations in
[`../docs/incidents/`](../docs/incidents/) can be practiced end to end.

## Ground rules (read first)

1. **Lab only.** Run every step inside the isolated Windows lab VM, against
   accounts and hosts created for the lab, on a host-only/isolated network.
   Never run these steps against a work, school, or production system, and
   never against an account that is not yours to test.
2. **No malware.** Nothing here downloads, builds, or executes malicious
   code. Payloads are harmless built-in commands (`Write-Host`, `echo`,
   `whoami`) chosen because they produce the same *log shape* as the real
   technique without the harm.
3. **Snapshot first, revert after.** Take a VM snapshot before each scenario
   and revert when done. Record the start/stop time of every run so alerts
   can be matched to the simulation window.
4. **Small and slow.** A handful of events proves a detection. Do not flood
   the SIEM, lock out real accounts, or leave test artifacts behind.
5. **Stop conditions.** Stop immediately if the VM can reach anything outside
   the lab network, if a real account gets locked, or if an endpoint
   protection product quarantines a test file — that quarantine is itself a
   finding to record, not something to work around.

## Scenario A — Password guessing against a lab account (brute force shape)

Maps to: [`../docs/incidents/01-brute-force.md`](../docs/incidents/01-brute-force.md),
MITRE ATT&CK **T1110.001 Password Guessing**.

Setup: create a dedicated local test account on the lab VM (for example
`lab-test-user`) with a password you control, and note the account-lockout
policy so you stay below it or deliberately observe it.

Simulation: from the lab VM console, attempt to log on as the test account
with an intentionally wrong password a small, fixed number of times
(8–12 attempts over about two minutes is enough), then log on once with the
correct password. Use the normal Windows logon screen or `runas` with the
test account — no password-cracking or guessing tools are needed or wanted.

Expected telemetry:

- Windows Security **4625** (failed logon) repeated for the test account,
  with logon type and source workstation recorded.
- One **4624** (successful logon) if the correct password is then used —
  the "success after failures" pattern is the highest-value signal.
- Wazuh authentication-failure rules firing, escalating with frequency
  (see `detection-rules.md`).

Cleanup: unlock/reset the test account if needed, delete it when the lab
session ends, and revert the snapshot.

What this does **not** do: it does not guess real passwords, spray a
directory, or touch any network service outside the lab VM.

## Scenario B — Suspicious PowerShell (encoded command shape)

Maps to: [`../docs/incidents/02-suspicious-powershell.md`](../docs/incidents/02-suspicious-powershell.md),
MITRE ATT&CK **T1059.001 PowerShell**, **T1027 Obfuscated Files or Information**.

Simulation: on the lab VM, run a harmless command through an encoded
PowerShell invocation so Sysmon records the same command-line shape an
analyst would flag. The decoded payload only prints a marker:

```powershell
# The Base64 below decodes to: Write-Host "SOC-LAB-SIMULATION"
powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand VwByAGkAdABlAC0ASABvAHMAdAAgACIAUwBPAEMALQBMAEEAQgAtAFMASQBNAFUATABBAFQASQBPAE4AIgA=
```

Also run one plainly benign control command (`Get-Date`) so you can compare
a normal PowerShell process-create event with the encoded one.

Expected telemetry:

- Sysmon **Event 1** (ProcessCreate) for `powershell.exe` with
  `-EncodedCommand` and `-ExecutionPolicy Bypass` in the command line,
  parent process, user, and SHA256 recorded.
- PowerShell **4104** script-block logging (if enabled) showing the decoded
  harmless marker — the analyst's ground truth for "what did it actually do".
- The encoded-PowerShell detection firing in Wazuh/Sigma form.

Cleanup: none required beyond closing the shell; the marker string makes lab
events easy to find and exclude later.

What this does **not** do: no download cradle, no network connection, no
persistence, no credential access. If a step would need any of those to
"work", it is out of scope for this lab.

## Scenario C — Phishing shape without a phish

Maps to: [`../docs/incidents/03-phishing.md`](../docs/incidents/03-phishing.md),
MITRE ATT&CK **T1566.001 Spearphishing Attachment** / **T1566.002
Spearphishing Link**.

Simulation: **do not send real phishing mail and do not harvest
credentials.** Instead, reproduce the endpoint half of the story locally:

1. Create a plain-text file named like an invoice (for example
   `invoice-lab.txt`) in the lab VM's Downloads folder containing only a
   marker line and a link to a documentation domain such as
   `https://login.example.invalid/` (`.invalid` can never resolve to a real
   site).
2. Open the file with Notepad, then simulate the "user clicked" moment by
   launching the harmless encoded PowerShell marker from Scenario B as a
   child of a document-like parent you control, or simply record in your
   notes that the click is simulated.
3. Optionally, query the `.invalid` name once so a DNS event exists; it will
   fail to resolve, which is the safe and expected outcome.

Expected telemetry:

- Sysmon **Event 11** (FileCreate) for the dropped file in Downloads.
- Sysmon **Event 1** for the follow-on shell, with the parent chain visible.
- Sysmon **Event 22** (DnsQuery) for the `.invalid` lookup, if attempted.
- No successful external connection — by design.

Cleanup: delete the test file, clear the marker from your notes into the
incident timeline, revert the snapshot.

What this does **not** do: no spoofed sender, no credential page, no macro,
no attachment that executes code. The mail-flow half of phishing defense
(SPF/DKIM/DMARC, gateway verdicts) is analyzed on paper in the incident
write-up using synthetic headers.

## Recording results

For each run, write down: scenario, start/stop time (UTC), VM snapshot name,
expected rule, whether it fired, time-to-alert, and any false-positive or
missing-field surprises. That short log is what turns "I ran a simulation"
into detection-engineering evidence, and it is the honest basis for the
write-ups in `docs/incidents/`.
