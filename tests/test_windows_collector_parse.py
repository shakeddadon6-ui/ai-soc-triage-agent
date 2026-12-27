"""Tests for JSON parse failures in src.windows_collector.collect_windows_events.

The collector must refuse the batch rather than return an empty list: an
unparseable payload silently reported as "no events found" is the worst
failure mode for a SOC collector.

Raised by: Google AI Studio (gemini-4-hydrogen) review of
src/windows_collector.py.
"""

import json
import unittest
from unittest import mock

from src import windows_collector


class _Completed:
    """Stand-in for one run of the bounded PowerShell reader.

    ``windows_collector._run_powershell`` returns
    ``(returncode, stdout, stderr, truncated)``.
    """

    def __init__(self, stdout="", returncode=0, stderr="", truncated=False):
        self.stdout = stdout
        self.returncode = returncode
        self.stderr = stderr
        self.truncated = truncated

    def as_tuple(self):
        return (self.returncode, self.stdout, self.stderr, self.truncated)


class WindowsCollectorParseTests(unittest.TestCase):
    """Parsing failures must raise, not be reported as an empty log."""

    def _run(self, completed):
        with mock.patch.object(windows_collector, "_resolve_powershell", return_value="powershell"), \
                mock.patch.object(windows_collector, "_run_powershell",
                                  return_value=completed.as_tuple()), \
                mock.patch.object(windows_collector, "RawSecurityLog", side_effect=lambda **kw: kw):
            return windows_collector.collect_windows_events(1)

    def test_prefixed_stdout_raises_and_logs_error(self):
        """Warning text ahead of the JSON payload must not be parsed as JSON."""
        payload = 'WARNING: Get-WinEvent fell back to System log\n[{"Id": 4624}]'
        with mock.patch.object(windows_collector.logger, "error") as log_error:
            with self.assertRaises(RuntimeError):
                self._run(_Completed(stdout=payload))
        self.assertTrue(log_error.called)
        message = log_error.call_args[0][0]
        self.assertIn("not valid JSON", message)

    def test_truncated_json_raises_and_logs_error(self):
        """A cut-off payload is a broken collector, not an empty log."""
        with mock.patch.object(windows_collector.logger, "error") as log_error:
            with self.assertRaises(RuntimeError):
                self._run(_Completed(stdout='[{"Id": 4624, "Message": "tru'))
        self.assertTrue(log_error.called)

    def test_nonzero_exit_with_garbage_warns_then_raises(self):
        """A failed run with junk on stdout warns, then refuses the batch."""
        with mock.patch.object(windows_collector.logger, "warning") as log_warning, \
                mock.patch.object(windows_collector.logger, "error") as log_error:
            with self.assertRaises(RuntimeError):
                self._run(
                    _Completed(stdout="not json at all", returncode=1, stderr="access denied")
                )
        self.assertTrue(log_warning.called)
        self.assertIn("exited with code", log_warning.call_args[0][0])
        self.assertTrue(log_error.called)

    def test_single_dict_payload_is_normalised(self):
        """ConvertTo-Json emits a bare object for one event; it becomes a list."""
        one = {"Id": 4624, "RecordId": 10, "LogName": "Security", "ProviderName": "MS"}
        with mock.patch.object(windows_collector.logger, "error") as log_error:
            logs = self._run(_Completed(stdout=json.dumps(one)))
        self.assertEqual(len(logs), 1)
        self.assertEqual(logs[0]["event_id"], "WIN-SEC-4624-10")
        self.assertFalse(log_error.called)

    def test_empty_output_returns_empty_list_without_error(self):
        """A clean run with no events is genuinely empty and stays quiet."""
        with mock.patch.object(windows_collector.logger, "error") as log_error:
            logs = self._run(_Completed(stdout="   \n"))
        self.assertEqual(logs, [])
        self.assertFalse(log_error.called)

    def test_nonzero_exit_with_empty_stdout_raises(self):
        """A failed run with nothing on stdout is a broken collector, not an empty log."""
        with self.assertRaises(RuntimeError) as caught:
            self._run(_Completed(stdout="", returncode=1, stderr="access denied"))
        self.assertIn("exit code 1", str(caught.exception))

    def test_the_json_error_names_the_return_code(self):
        with self.assertRaises(RuntimeError) as caught:
            self._run(_Completed(stdout="not json", returncode=2))
        self.assertIn("rc=2", str(caught.exception))

    def test_a_timeout_raises_a_clear_error(self):
        with mock.patch.object(windows_collector, "_resolve_powershell", return_value="powershell"), \
                mock.patch.object(windows_collector, "_run_powershell",
                                  side_effect=windows_collector.subprocess.TimeoutExpired("powershell", 20)):
            with self.assertRaises(RuntimeError) as caught:
                windows_collector.collect_windows_events(1)
        self.assertIn("timed out", str(caught.exception))

    def test_a_missing_powershell_binary_raises_a_clear_error(self):
        with mock.patch.object(windows_collector, "_resolve_powershell", return_value="powershell"), \
                mock.patch.object(windows_collector, "_run_powershell",
                                  side_effect=FileNotFoundError("powershell")):
            with self.assertRaises(RuntimeError) as caught:
                windows_collector.collect_windows_events(1)
        self.assertIn("not found", str(caught.exception))

    def test_a_json_root_that_is_not_a_list_raises(self):
        with self.assertRaises(RuntimeError):
            self._run(_Completed(stdout='"just a string"'))

    def test_a_non_object_event_is_skipped_with_a_warning(self):
        payload = json.dumps([None, {"Id": 4624, "RecordId": 7, "LogName": "Security", "ProviderName": "MS"}])
        with mock.patch.object(windows_collector.logger, "warning") as log_warning:
            logs = self._run(_Completed(stdout=payload))
        self.assertEqual(len(logs), 1)
        self.assertTrue(log_warning.called)

    def test_invented_record_ids_do_not_collide(self):
        events = [{"Id": 4625, "LogName": "Security", "ProviderName": "MS"} for _ in range(5)]
        logs = self._run(_Completed(stdout=json.dumps(events)))
        ids = [log["event_id"] for log in logs]
        self.assertEqual(len(set(ids)), 5)

    def test_a_cut_off_payload_raises_instead_of_parsing_a_partial_batch(self):
        """The bounded reader cutting the stream must fail loudly, not parse half of it."""
        with mock.patch.object(windows_collector.logger, "error") as log_error:
            with self.assertRaises(RuntimeError) as caught:
                self._run(_Completed(stdout='[{"Id": 4624', truncated=True))
        self.assertIn("cut off", str(caught.exception))
        self.assertTrue(log_error.called)

    def test_a_falsy_non_list_root_raises(self):
        """0, false and "" are JSON roots that are neither a list nor an object."""
        for payload in ("0", "false", '""'):
            with self.subTest(payload=payload):
                with self.assertRaises(RuntimeError):
                    self._run(_Completed(stdout=payload))


if __name__ == "__main__":
    unittest.main()
