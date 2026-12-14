import json
import os
import re
import socket
import subprocess
from datetime import datetime, timezone
from src.models import RawSecurityLog


IP_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def collect_windows_events(max_events: int = 5) -> list[RawSecurityLog]:
    """
    Collects recent real Windows Event Logs via PowerShell and converts them
    into RawSecurityLog objects for AI SOC triage.
    Tries the Security log first (requires Admin); falls back to System/Application logs.
    """
    ps_script = f"""
    $events = @()
    try {{
        $events = Get-WinEvent -LogName Security -MaxEvents {max_events} -ErrorAction Stop
    }} catch {{
        $events = Get-WinEvent -FilterHashtable @{{LogName='System','Application'; Level=1,2,3}} -MaxEvents {max_events} -ErrorAction SilentlyContinue
    }}
    $events | ForEach-Object {{
        [PSCustomObject]@{{
            Id = $_.Id
            RecordId = $_.RecordId
            LogName = $_.LogName
            ProviderName = $_.ProviderName
            TimeCreated = $_.TimeCreated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
            Message = ($_.Message -replace "\\s+", " ").Trim()
        }}
    }} | ConvertTo-Json -Depth 3
    """

    completed = subprocess.run(
        ["powershell", "-NoProfile", "-Command", ps_script],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
    )

    raw_output = completed.stdout.strip()
    if not raw_output:
        return []

    parsed = json.loads(raw_output)
    if isinstance(parsed, dict):
        parsed = [parsed]

    hostname = socket.gethostname()
    current_user = os.getenv("USERNAME", "local_user")
    logs: list[RawSecurityLog] = []

    for item in parsed:
        msg = (item.get("Message") or "No message details")[:500]
        ip_match = IP_REGEX.search(msg)
        source_ip = ip_match.group(0) if ip_match else "127.0.0.1"

        event_code = item.get("Id", 0)
        record_id = item.get("RecordId", int(datetime.now(timezone.utc).timestamp()))
        log_name = item.get("LogName", "Windows")
        provider = item.get("ProviderName", "WinEvent")

        logs.append(
            RawSecurityLog(
                event_id=f"WIN-{log_name[:3].upper()}-{event_code}-{record_id}",
                timestamp=item.get("TimeCreated") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                source_ip=source_ip,
                destination_host=hostname,
                user=current_user,
                event_type=f"WIN_EVENT_{event_code} ({provider})",
                raw_message=msg,
                failed_attempts=1 if event_code in (4625, 4771, 4776) else 0,
            )
        )

    return logs