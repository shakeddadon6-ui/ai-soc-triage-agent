import json
import logging
import os
import re
import shutil
import signal
import socket
import subprocess
import time
import threading
from datetime import UTC, datetime

from src.ip_utils import parse_ip
from src.models import RawSecurityLog

logger = logging.getLogger(__name__)

IP_REGEX = re.compile(r"(?<![\d.A-Za-z])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
MAX_EVENTS_LIMIT = 500
MAX_OUTPUT_CHARS = 2_000_000
READ_CHUNK_CHARS = 65_536
STDERR_LIMIT_CHARS = 4_096
POWERSHELL_TIMEOUT_SECONDS = 20


def _validate_max_events(max_events: int) -> int:
    if isinstance(max_events, bool) or not isinstance(max_events, int):
        raise ValueError("max_events must be an integer")
    if max_events < 1 or max_events > MAX_EVENTS_LIMIT:
        raise ValueError(f"max_events must be between 1 and {MAX_EVENTS_LIMIT}")
    return max_events


def _resolve_powershell() -> str:
    """Return an absolute path to powershell.exe, or refuse to guess.

    Neither a bare name nor a plain PATH hit is safe on Windows: CreateProcess
    looks in the current working directory before PATH, and shutil.which() checks
    the current working directory first by default too, so it can hand back a
    relative ".\\powershell.exe" that a dropped binary answers to. Only the
    SystemRoot location, or a PATH hit that is absolute and ends in .exe, is
    accepted.
    """
    system_root = os.environ.get("SystemRoot")
    if system_root:
        candidate = os.path.join(
            system_root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"
        )
        if os.path.isfile(candidate):
            return candidate
    located = shutil.which("powershell")
    if (
        located
        and os.path.isabs(located)
        and located.lower().endswith(".exe")
        and os.path.isfile(located)
    ):
        return located
    raise RuntimeError(
        "PowerShell was not found: it is not under the SystemRoot directory and "
        "no absolute powershell.exe is on PATH"
    )


def _resolve_taskkill() -> str | None:
    """Return %SystemRoot%\\System32\\taskkill.exe, or None when it is not there.

    A bare "taskkill" would be resolved through the current directory first, the
    same hijack _resolve_powershell refuses, so only the System32 path is used.
    """
    system_root = os.environ.get("SystemRoot")
    if not system_root:
        return None
    candidate = os.path.join(system_root, "System32", "taskkill.exe")
    return candidate if os.path.isfile(candidate) else None


def _kill_process_tree(process: subprocess.Popen) -> None:
    """Terminate the child and its descendants, then reap the direct child.

    Killing only the direct child leaves anything it spawned running with the
    output pipes still open: the reader threads then block until their join
    timeout, the pipes and threads leak, and a timed-out Get-WinEvent call can
    leave a descendant behind on every scheduled run.
    """
    if os.name == "nt":
        taskkill = _resolve_taskkill()
        if taskkill:
            # Before process.kill(): the /T tree walk needs the parent link.
            try:
                subprocess.run(  # noqa: S603 - absolute System32 path, shell=False
                    [taskkill, "/F", "/T", "/PID", str(process.pid)],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                    shell=False,
                    check=False,
                )
            except (OSError, subprocess.TimeoutExpired):
                pass
    else:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except OSError:
            pass
    if process.poll() is None:
        try:
            process.kill()
        except OSError:
            pass
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass


def _run_powershell(command: list[str], timeout: int) -> tuple[int, str, str, bool]:
    """Run a PowerShell command and never buffer more than MAX_OUTPUT_CHARS of it.

    ``subprocess.run(capture_output=True)`` reads the child's whole output into
    memory before the caller can look at it, so one runaway Get-WinEvent dump or
    one huge event message can exhaust the collector's memory. Here stdout is
    read in chunks and the child is killed as soon as the ceiling is passed;
    stderr is drained to EOF while only its first STDERR_LIMIT_CHARS are kept, so
    a chatty child cannot fill the pipe and stall the read.

    Returns ``(returncode, stdout, stderr, truncated)``. Raises
    ``subprocess.TimeoutExpired`` when the child outlives ``timeout``; lets
    ``FileNotFoundError`` from ``Popen`` through unchanged.
    """
    # Own process group: on POSIX so a kill can reach descendants, on Windows
    # so the child is not joined to ours for Ctrl+C and /T has a tree to walk.
    popen_kwargs: dict[str, object] = {}
    if os.name == "nt":
        popen_kwargs["creationflags"] = getattr(
            subprocess, "CREATE_NEW_PROCESS_GROUP", 0
        )
    else:
        popen_kwargs["start_new_session"] = True

    process = subprocess.Popen(  # noqa: S603 - fixed argv, shell=False, validated count
        command,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=False,
        **popen_kwargs,
    )
    chunks: list[str] = []
    state = {"total": 0, "truncated": False, "stderr": ""}
    truncated_event = threading.Event()

    def _read_stdout() -> None:
        try:
            while True:
                chunk = process.stdout.read(READ_CHUNK_CHARS)
                if not chunk:
                    return
                room = MAX_OUTPUT_CHARS - state["total"]
                if len(chunk) > room:
                    if room > 0:
                        chunks.append(chunk[:room])
                    state["total"] = MAX_OUTPUT_CHARS + 1
                    state["truncated"] = True
                    # Only the main thread kills: a kill from a reader thread
                    # races process.wait() and would run taskkill off-thread.
                    truncated_event.set()
                    return
                chunks.append(chunk)
                state["total"] += len(chunk)
        except (OSError, ValueError):
            return

    def _read_stderr() -> None:
        kept: list[str] = []
        kept_len = 0
        try:
            while True:
                chunk = process.stderr.read(READ_CHUNK_CHARS)
                if not chunk:
                    break
                if kept_len < STDERR_LIMIT_CHARS:
                    kept.append(chunk[: STDERR_LIMIT_CHARS - kept_len])
                    kept_len += len(kept[-1])
        except (OSError, ValueError):
            pass
        state["stderr"] = "".join(kept)

    readers = (
        threading.Thread(target=_read_stdout, daemon=True),
        threading.Thread(target=_read_stderr, daemon=True),
    )
    for reader in readers:
        reader.start()

    timed_out = False
    deadline = time.monotonic() + timeout
    try:
        while True:
            if truncated_event.is_set():
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            try:
                process.wait(timeout=min(remaining, 0.1))
                break
            except subprocess.TimeoutExpired:
                continue
    finally:
        if process.poll() is None:
            _kill_process_tree(process)
        # One 5s budget for both readers, not 5s each: a surviving grandchild
        # must not turn every timeout into an extra ten seconds.
        join_deadline = time.monotonic() + 5.0
        for reader in readers:
            reader.join(timeout=max(0.0, join_deadline - time.monotonic()))
        if os.name != "nt" and any(reader.is_alive() for reader in readers):
            # The parent exited first and a descendant still holds the pipes.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except OSError:
                pass
            rejoin = time.monotonic() + 2.0
            for reader in readers:
                if reader.is_alive():
                    reader.join(timeout=max(0.0, rejoin - time.monotonic()))
        for stream, reader in ((process.stdout, readers[0]), (process.stderr, readers[1])):
            if stream is not None and not reader.is_alive():
                try:
                    stream.close()
                except OSError:
                    pass

    if truncated_event.is_set():
        # The child was killed for passing the ceiling; its exit status is not a
        # statement about the run, so report the cut and let the caller raise.
        return (process.returncode if process.returncode is not None else -1,
                "".join(chunks), state["stderr"], True)

    if timed_out:
        raise subprocess.TimeoutExpired(command, timeout)

    return (
        process.returncode if process.returncode is not None else -1,
        "".join(chunks),
        state["stderr"],
        False,
    )


def extract_source_ip(message: str) -> str:
    """Return the first valid IPv4 address in message, or "" when there is none.

    Rejects invalid octets (e.g. 999.999.999.999), version-like tokens
    (e.g. v1.2.3.4, 10.0.19045.4123), and avoids slicing substrings from
    longer dotted sequences (e.g. 1.2.3.4.5).

    An empty string means "no source address in this event". It used to return
    127.0.0.1, which reads as loopback traffic to every consumer and hides the
    fact that nothing was found.
    """
    for match in IP_REGEX.finditer(message or ""):
        candidate = match.group(0)
        if parse_ip(candidate) is not None:
            return candidate
    return ""


ACCOUNT_SENTINELS = frozenset({"-", "n/a"})


def _clean_account(raw: str) -> str:
    """Return a usable account name, or "" for a sentinel or an empty field."""
    account = raw.strip().strip(".,;")
    if not account:
        return ""
    if account.lower() in ACCOUNT_SENTINELS:
        return ""
    return account


def event_account(item: dict) -> str:
    """Return the account the event is about, from the event's own named fields.

    Get-WinEvent's XML names the accounts: TargetUserName is the account a logon
    event is about, SubjectUserName is the account that performed the action.
    Reading those names is exact and language-independent, unlike parsing the
    message text, which is localized and whose Subject block comes first.

    An event that has a target field but no usable name in it ("-" or blank) is
    an unknown actor, not the subject: the subject is who acted, not who the
    event is about, so it must not stand in for it.

    Only EventData is read. A provider that stores its fields under UserData
    instead leaves the account unknown, which is the honest outcome.
    """
    target = item.get("TargetUserName")
    if target is not None:
        # The event names a target: a blank or sentinel value is an unknown actor.
        return _clean_account(str(target))
    return _clean_account(str(item.get("SubjectUserName") or ""))


def event_source_ip(item: dict, message: str) -> str:
    """Return the event's own source address, falling back to the message text.

    A null IpAddress means the event does not carry the field at all, so the
    message is scanned. A "-" means Windows recorded that there is no address:
    that is unknown, and scanning the text would only pick up whatever other
    address the message happens to mention.
    """
    raw = item.get("IpAddress")
    if raw is None:
        return extract_source_ip(message)
    text = str(raw).strip()
    if text and parse_ip(text) is not None:
        return text
    return ""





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
        $data = @{{}}
        try {{
            $xml = [xml]$_.ToXml()
            $xml.Event.EventData.Data | ForEach-Object {{
                if ($_.Name) {{ $data[$_.Name] = $_.'#text' }}
            }}
        }} catch {{
            $data = @{{}}
        }}
        [PSCustomObject]@{{
            Id = $_.Id
            RecordId = $_.RecordId
            LogName = $_.LogName
            ProviderName = $_.ProviderName
            TimeCreated = $_.TimeCreated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
            Message = ($_.Message -replace "\\s+", " ").Trim()
            TargetUserName = if ($data.ContainsKey('TargetUserName')) {{ [string]$data['TargetUserName'] }} else {{ $null }}
            SubjectUserName = if ($data.ContainsKey('SubjectUserName')) {{ [string]$data['SubjectUserName'] }} else {{ $null }}
            IpAddress = if ($data.ContainsKey('IpAddress')) {{ [string]$data['IpAddress'] }} else {{ $null }}
        }}
    }} | ConvertTo-Json -Depth 3
    """

    try:
        returncode, stdout, stderr, truncated = _run_powershell(
            [powershell_bin, "-NoProfile", "-Command", ps_script],
            timeout=POWERSHELL_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired as exc:
        logger.error(
            "PowerShell event collection timed out after %ss", POWERSHELL_TIMEOUT_SECONDS
        )
        raise RuntimeError(
            f"PowerShell event collection timed out after {POWERSHELL_TIMEOUT_SECONDS}s"
        ) from exc
    except FileNotFoundError as exc:
        logger.error("PowerShell binary not found: %s", powershell_bin)
        raise RuntimeError(f"PowerShell binary not found: {powershell_bin}") from exc

    if truncated:
        logger.error(
            "PowerShell event output passed %s characters and was cut off", MAX_OUTPUT_CHARS
        )
        raise RuntimeError(
            f"PowerShell event output exceeded the {MAX_OUTPUT_CHARS}-character limit "
            "and was cut off"
        )

    if returncode != 0:
        logger.warning(
            "PowerShell event collection exited with code %s: %s",
            returncode,
            (stderr or "").strip()[:300],
        )

    raw_output = stdout.strip()
    if not raw_output:
        if returncode != 0:
            detail = (stderr or "").strip()[:300]
            raise RuntimeError(
                f"PowerShell event collection failed with exit code {returncode}"
                + (f": {detail}" if detail else "")
            )
        return []

    try:
        parsed = json.loads(raw_output)
    except json.JSONDecodeError as exc:
        logger.error(
            "PowerShell event output was not valid JSON (rc=%s): %s; stdout[:200]=%r",
            returncode,
            exc,
            raw_output[:200],
        )
        raise RuntimeError(
            f"PowerShell event output was not valid JSON (rc={returncode})"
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
    logs: list[RawSecurityLog] = []

    for index, item in enumerate(parsed):
        if not isinstance(item, dict):
            logger.warning("Skipping a non-object event in the PowerShell payload: %s", str(item)[:200])
            continue
        full_message = str(item.get("Message") or "No message details")
        msg = full_message[:500]
        # The account and the address are read from the whole message: on a
        # verbose event the fields that matter sit well past the 500 characters
        # kept for the record.
        source_ip = event_source_ip(item, full_message)
        event_user = event_account(item)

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
                user=event_user,
                event_type=f"WIN_EVENT_{event_code} ({provider})",
                raw_message=msg,
                failed_attempts=1 if event_code in (4625, 4771, 4776) else 0,
            )
        )

    return logs
