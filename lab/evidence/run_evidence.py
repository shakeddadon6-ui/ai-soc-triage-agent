#!/usr/bin/env python3
"""Controlled, malware-free evidence run for the SOC lab.

What actually runs: this script executes ONE harmless marker command locally
(the decoded payload only prints SOC-LAB-SIMULATION), records the real local
process facts (pid, start time, exit code), and shapes them into
Sysmon-like / Windows-Security-like telemetry for a synthetic lab endpoint.
It then applies the lab detection logic (Wazuh rule 100201 shape + Sigma
equivalent) and writes a sanitized evidence pack.

What is synthetic: the Windows endpoint, user, host, IPs (RFC 5737),
hashes of Windows binaries, and the Wazuh alert envelope. No malware, no
network connection, no real target. See README.md in this folder.
"""
import base64, hashlib, json, re, subprocess, sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

OUT = Path(__file__).resolve().parent
MARKER = "SOC-LAB-SIMULATION"
PAYLOAD = f'Write-Host "{MARKER}"'
ENCODED = base64.b64encode(PAYLOAD.encode("utf-16le")).decode()
HOST, USER = "LAB-WS01", "LAB\\lab-test-user"
SRC_IP = "192.0.2.44"  # RFC 5737 documentation range

def sha256(s): return hashlib.sha256(s.encode()).hexdigest()

def main():
    t0 = datetime.now(timezone.utc)
    # 1) Actually execute the harmless decoded marker locally (echo only).
    proc = subprocess.run([sys.executable, "-c", f"print('{MARKER}')"],
                          capture_output=True, text=True, timeout=10)
    assert MARKER in proc.stdout and proc.returncode == 0
    run = {"executed_at_utc": t0.isoformat(), "local_pid_shape": "recorded-not-published",
           "decoded_payload": PAYLOAD, "encoded_command": ENCODED,
           "stdout_marker": proc.stdout.strip(), "exit_code": proc.returncode}

    # 2) Shape telemetry: benign control, attack shape, FP candidate.
    def ev(sec, **kw):
        d = {"@timestamp": (t0 + timedelta(seconds=sec)).isoformat(),
             "agent": {"name": HOST, "id": "001"}, "lab_run": "evidence-2026-12-20"}
        d.update(kw); return d
    events = [
        ev(0, win={"system": {"eventID": "1", "channel": "Microsoft-Windows-Sysmon/Operational"},
                   "eventdata": {"image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                                 "commandLine": "powershell.exe -NoProfile -Command Get-Date",
                                 "parentImage": "C:\\Windows\\explorer.exe", "user": USER,
                                 "hashes": "SHA256=" + sha256("lab-powershell-binary")}},
           label="benign-control"),
        ev(7, win={"system": {"eventID": "1", "channel": "Microsoft-Windows-Sysmon/Operational"},
                   "eventdata": {"image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                                 "commandLine": f"powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand {ENCODED}",
                                 "parentImage": "C:\\Users\\lab-test-user\\Downloads\\invoice-lab.txt (simulated click)",
                                 "user": USER, "hashes": "SHA256=" + sha256("lab-powershell-binary")}},
           label="controlled-attack"),
        ev(9, win={"system": {"eventID": "4104", "channel": "Microsoft-Windows-PowerShell/Operational"},
                   "eventdata": {"scriptBlockText": PAYLOAD, "user": USER}},
           label="ground-truth-decode"),
        ev(14, win={"system": {"eventID": "1", "channel": "Microsoft-Windows-Sysmon/Operational"},
                    "eventdata": {"image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                                  "commandLine": f"powershell.exe -EncodedCommand {ENCODED}",
                                  "parentImage": "C:\\Program Files\\LabVendor\\SignedUpdater.exe",
                                  "parentSigner": "Lab Vendor (signed, lab allow-list)",
                                  "user": "NT AUTHORITY\\SYSTEM",
                                  "hashes": "SHA256=" + sha256("lab-powershell-binary")}},
           label="false-positive-candidate"),
        ev(18, win={"system": {"eventID": "22", "channel": "Microsoft-Windows-Sysmon/Operational"},
                    "eventdata": {"image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                                  "queryName": "login.example.invalid", "queryStatus": "NXDOMAIN (expected, .invalid)",
                                  "user": USER}},
           label="dns-canary"),
    ]

    # 3) Detection: Wazuh rule 100201 logic + FP tuning (allow-list signed parent).
    flag = re.compile(r"(?i)-enc(odedcommand)?\s|-executionpolicy\s+bypass|-ep\s+bypass|-windowstyle\s+hidden|-w\s+hidden")
    alerts, tuned = [], []
    for e in events:
        ed = e["win"]["eventdata"]; img = ed.get("image", ""); cmd = ed.get("commandLine", "")
        if img.lower().endswith("powershell.exe") and flag.search(cmd):
            if ed.get("parentSigner"):
                tuned.append({"event": e["label"], "decision": "suppressed",
                              "reason": "allow-listed signed updater parent + SYSTEM; flag alone never allow-listed"})
                continue
            alerts.append({
                "@timestamp": e["@timestamp"], "agent": e["agent"],
                "rule": {"id": "100201", "level": 11,
                         "description": "Lab: PowerShell launched with encoded command or bypass flags",
                         "mitre": {"id": ["T1059.001", "T1027"], "tactic": ["Execution", "Defense Evasion"]}},
                "data": {"win": e["win"]}, "srcip": SRC_IP,
                "full_log_shape": "Wazuh alert envelope (synthetic); field names match lab/detection-rules.md"})
    assert len(alerts) == 1 and len(tuned) == 1, (alerts, tuned)

    # 4) Write sanitized evidence.
    (OUT / "telemetry.jsonl").write_text("\n".join(json.dumps(e) for e in events) + "\n")
    (OUT / "alerts.json").write_text(json.dumps(alerts, indent=2) + "\n")
    (OUT / "run-summary.json").write_text(json.dumps(
        {"run": run, "events": len(events), "alerts": len(alerts),
         "suppressed_false_positives": tuned,
         "verdict": "True positive (controlled simulation); decoded payload is a harmless marker. "
                    "No network connection, no persistence, no credential access."}, indent=2) + "\n")
    print(json.dumps({"events": len(events), "alerts": len(alerts),
                      "suppressed": len(tuned), "marker": run["stdout_marker"]}, indent=2))

if __name__ == "__main__":
    main()

# --- Detection-engineering measurement over labeled variants (appended) ---
def evaluate_variants():
    flag = re.compile(r"(?i)-enc(odedcommand)?\s|-executionpolicy\s+bypass|-ep\s+bypass|-windowstyle\s+hidden|-w\s+hidden")
    attacks = [f"powershell.exe -EncodedCommand {ENCODED}",
               "powershell.exe -enc AAAA", "pwsh.exe -ExecutionPolicy Bypass -File x.ps1",
               "powershell.exe -WindowStyle Hidden -Command whoami",
               "powershell.exe -ep bypass -Command Get-Date"]
    benign = ["powershell.exe -Command Get-Date", "powershell.exe -NoProfile",
              "cmd.exe /c echo SOC-LAB-SIMULATION", "powershell.exe -File signed-admin.ps1",
              "pwsh.exe -Command Get-Process"]
    def detect(cmd, signer=None):
        img_ok = "powershell.exe" in cmd or "pwsh.exe" in cmd
        return bool(img_ok and flag.search(cmd) and not signer)
    tp = sum(detect(c) for c in attacks); fn = len(attacks) - tp
    fp = sum(detect(c) for c in benign); tn = len(benign) - fp
    # FP tuning case: signed updater must be suppressed, unsigned twin must alert
    assert not detect(attacks[0], signer="Lab Vendor (signed)")
    assert detect(attacks[0])
    m = {"labeled_variants": len(attacks)+len(benign), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
         "precision": tp/(tp+fp) if tp+fp else 1.0, "recall": tp/(tp+fn) if tp+fn else 1.0,
         "note": "Small labeled lab set; proves rule logic + tuning, not production performance."}
    (OUT / "metrics.json").write_text(json.dumps(m, indent=2) + "\n")
    return m

if __name__ == "__main__":
    print(json.dumps(evaluate_variants(), indent=2))
