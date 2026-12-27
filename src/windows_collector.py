import json
import logging
import os
import re
import shutil
import socket
import subprocess
from datetime import UTC, datetime

from src.ip_utils import parse_ip
from src.models import RawSecurityLog

logger = logging.getLogger(__name__)

IP_REGEX = re.compile(r"(?<![\d.A-Za-z])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
MAX_EVENTS_LIMIT = 500
MAX_OUTPUT_CHARS = 2_000_000


def _validate_max_events(max_events: int) -> int:
    if isinstance(max_events, bool) or not isinstance(max_events, int):
        raise ValueError("max_events must be an integer")
    if max_events < 1 or max_events > MAX_EVENTS_LIMIT:
        raise ValueError(f"max_events must be between 1 and {MAX_EVENTS_LIMIT}")
    return max_events


def _resolve_powershell() -> str:
    """Prefer the full SystemRoot PowerShell path to avoid PATH hijacking."""
    system_root = os.environ.get("SystemRoot")
    if system_root:
        candidate = os.path.join(
            system_root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"
        )
        if os.path.isfile(candidate):
            return candidate
    return shutil.which("powershell") or "powershell"


def extract_source_ip(message: str) -> str:
    """Return the first valid IPv4 address in message, else '127.0.0.1'.

    Rejects invalid octets (e.g. 999.999.999.999), version-like tokens
    (e.g. v1.2.3.4, 10.0.19045.4123), and avoids slicing substrings from
    longer dotted sequences (e.g. 1.2.3.4.5).
    """
    for match in IP_REGEX.finditer(message or ""):
        candidate = match.group(0)
        if parse_ip(candidate) is not None:
            return candidate
    return "127.0.0.1"


def collect_windows_events(max_events: int = 5) -> list[RawSecurityLog]:
    """
    Collects recent real Windows Event Logs via PowerShell and converts them
    into RawSecurityLog objects for AI SOC triage.
    Tries the Security log first (requires Admin); falls back to System/Application logs.
    """
    count = _validate_max_events(max_events)
    powershell_bin = _resolve_powershell()
    ps_script = f"""
    $events = @()
    try {{
        $events = Get-WinEvent -LogName Security -MaxEvents {count} -ErrorAction Stop
    }} catch {{
        $events = Get-WinEvent -FilterHashtable @{{LogName='System','Application'; Level=1,2,3}} -MaxEvents {count} -ErrorAction SilentlyContinue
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

    try:
        completed = subprocess.run(  # noqa: S603 - count is a validated int (1..500), shell=False
            [powershell_bin, "-NoProfile", "-Command", ps_script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
            shell=False,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        logger.error("PowerShell event collection timed out after 20s")
        raise RuntimeError("PowerShell event collection timed out after 20s") from exc
    except FileNotFoundError as exc:
        logger.error("PowerShell binary not found: %s", powershell_bin)
        raise RuntimeError(f"PowerShell binary not found: {powershell_bin}") from exc

    if completed.returncode != 0:
        logger.warning(
            "PowerShell event collection exited with code %s: %s",
            completed.returncode,
            (completed.stderr or "").strip()[:300],
        )

    raw_output = completed.stdout.strip()
    if not raw_output:
        if completed.returncode != 0:
            detail = (completed.stderr or "").strip()[:300]
            raise RuntimeError(
                f"PowerShell event collection failed with exit code {completed.returncode}"
                + (f": {detail}" if detail else "")
            )
        return []

    if len(raw_output) > MAX_OUTPUT_CHARS:
        raise RuntimeError(
            f"PowerShell event output was {len(raw_output)} characters, "
            f"above the {MAX_OUTPUT_CHARS} limit"
        )

    try:
        parsed = json.loads(raw_output)
    except json.JSONDecodeError as exc:
        logger.error(
            "PowerShell event output was not valid JSON (rc=%s): %s; stdout[:200]=%r",
            completed.returncode,
            exc,
            raw_output[:200],
        )
        raise RuntimeError(
            f"PowerShell event output was not valid JSON (rc={completed.returncode})"
        ) from exc
    if isinstance(parsed, dict):
        parsed = [parsed]
    if not isinstance(parsed, list):
        raise RuntimeError(
            f"PowerShell event output was not a JSON list but {type(parsed).__name__}"
        )
    if not parsed:
        return []

    hostname = socket.gethostname()
    current_user = os.getenv("USERNAME", "local_user")
    logs: list[RawSecurityLog] = []

    for index, item in enumerate(parsed):
        if not isinstance(item, dict):
            logger.warning("Skipping a non-object event in the PowerShell payload: %s", str(item)[:200])
            continue
        msg = str(item.get("Message") or "No message details")[:500]
        source_ip = extract_source_ip(msg)

        event_code = item.get("Id")
        if event_code is None:
            event_code = 0
        record_id = item.get("RecordId")
        if record_id is None:
            record_id = int(datetime.now(UTC).timestamp()) * 1000 + index
        log_name = str(item.get("LogName") or "Windows")
        provider = str(item.get("ProviderName") or "WinEvent")

        logs.append(
            RawSecurityLog(
                event_id=f"WIN-{log_name[:3].upper()}-{event_code}-{record_id}",
                timestamp=item.get("TimeCreated")
                or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                source_ip=source_ip,
                destination_host=hostname,
                user=current_user,
                event_type=f"WIN_EVENT_{event_code} ({provider})",
                raw_message=msg,
                failed_attempts=1 if event_code in (4625, 4771, 4776) else 0,
            )
        )

    return logs
