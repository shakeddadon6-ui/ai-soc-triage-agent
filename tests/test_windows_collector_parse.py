"""Tests for JSON parse failures in src.windows_collector.collect_windows_events.

The collector must refuse the batch rather than return an empty list: an
unparseable payload silently reported as "no events found" is the worst
failure mode for a SOC collector.

Raised by: Google AI Studio (gemini-4-hydrogen) review of
src/windows_collector.py.
"""

import json
import logging

import pytest

from src import windows_collector


class _Completed:
    def __init__(self, stdout="", returncode=0, stderr=""):
        self.stdout = stdout
        self.returncode = returncode
        self.stderr = stderr


def _patch_collector(monkeypatch, completed):
    monkeypatch.setattr(windows_collector, "_resolve_powershell", lambda: "powershell")
    monkeypatch.setattr(windows_collector.subprocess, "run", lambda *a, **k: completed)
    monkeypatch.setattr(windows_collector, "RawSecurityLog", lambda **kw: kw)


def test_prefixed_stdout_raises_and_logs_error(monkeypatch, caplog):
    """Write-Warning text before the JSON payload must not be parsed as JSON."""
    payload = 'WARNING: Get-WinEvent fell back to System log\n[{"Id": 4624}]'
    _patch_collector(monkeypatch, _Completed(stdout=payload))

    with caplog.at_level(logging.ERROR, logger=windows_collector.__name__):
        with pytest.raises(RuntimeError, match="not valid JSON"):
            windows_collector.collect_windows_events(1)

    assert "not valid JSON" in caplog.text
    assert "WARNING: Get-WinEvent" in caplog.text


def test_truncated_json_raises_and_logs_error(monkeypatch, caplog):
    """A cut-off payload is a broken collector, not an empty log."""
    _patch_collector(monkeypatch, _Completed(stdout='[{"Id": 4624, "Message": "tru'))

    with caplog.at_level(logging.ERROR, logger=windows_collector.__name__):
        with pytest.raises(RuntimeError, match="not valid JSON"):
            windows_collector.collect_windows_events(1)

    assert "not valid JSON" in caplog.text


def test_nonzero_exit_with_garbage_warns_then_raises(monkeypatch, caplog):
    """A failed PowerShell run with junk on stdout warns, then refuses the batch."""
    _patch_collector(
        monkeypatch,
        _Completed(stdout="not json at all", returncode=1, stderr="access denied"),
    )

    with caplog.at_level(logging.WARNING, logger=windows_collector.__name__):
        with pytest.raises(RuntimeError, match="not valid JSON"):
            windows_collector.collect_windows_events(1)

    assert "exited with code 1" in caplog.text
    assert "not valid JSON" in caplog.text


def test_single_dict_payload_is_normalised(monkeypatch, caplog):
    """ConvertTo-Json emits a bare object for one event; it must become a list."""
    one = {"Id": 4624, "RecordId": 10, "LogName": "Security", "ProviderName": "MS"}
    _patch_collector(monkeypatch, _Completed(stdout=json.dumps(one)))

    with caplog.at_level(logging.ERROR, logger=windows_collector.__name__):
        logs = windows_collector.collect_windows_events(1)

    assert len(logs) == 1
    assert logs[0]["event_id"] == "WIN-SEC-4624-10"
    assert caplog.text == ""


def test_empty_output_returns_empty_list_without_error(monkeypatch, caplog):
    """A clean run with no events is genuinely empty and must stay quiet."""
    _patch_collector(monkeypatch, _Completed(stdout="   \n"))

    with caplog.at_level(logging.ERROR, logger=windows_collector.__name__):
        logs = windows_collector.collect_windows_events(1)

    assert logs == []
    assert caplog.text == ""
