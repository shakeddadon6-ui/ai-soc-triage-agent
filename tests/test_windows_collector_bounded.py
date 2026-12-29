"""Tests for the bounded PowerShell runner in src.windows_collector.

``subprocess.run(capture_output=True)`` buffers the child's entire output before
the caller can inspect it, so the collector used to trust a length check that
only ran once the whole payload was already in memory. ``_run_powershell`` reads
in chunks and kills the child as soon as the ceiling is passed; these tests use
real child processes so the kill and the ceiling are exercised, not mocked.

Raised by: Gemini (Helium at High) review of src/windows_collector.py.
"""

import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from src import windows_collector

WRITE_STDOUT = "import sys; sys.stdout.write('x' * %d)"
WRITE_STDERR = "import sys; sys.stderr.write('e' * %d)"
SLEEP = "import time; time.sleep(30)"


class BoundedPowerShellRunnerTests(unittest.TestCase):
    """The runner must cap memory, honour the timeout and keep the exit code."""

    def test_a_small_output_is_returned_intact_with_its_exit_code(self):
        returncode, stdout, stderr, truncated = windows_collector._run_powershell(
            [sys.executable, "-c", "print('hello')"], timeout=20
        )
        self.assertEqual(returncode, 0)
        self.assertEqual(stdout.strip(), "hello")
        self.assertEqual(stderr, "")
        self.assertFalse(truncated)

    def test_a_failing_child_keeps_its_exit_code_and_stderr(self):
        returncode, stdout, stderr, truncated = windows_collector._run_powershell(
            [sys.executable, "-c", "import sys; sys.stderr.write('denied'); sys.exit(3)"],
            timeout=20,
        )
        self.assertEqual(returncode, 3)
        self.assertEqual(stdout, "")
        self.assertIn("denied", stderr)
        self.assertFalse(truncated)

    def test_output_past_the_ceiling_is_cut_and_the_child_is_killed(self):
        with mock.patch.object(windows_collector, "MAX_OUTPUT_CHARS", 1_000):
            returncode, stdout, _stderr, truncated = windows_collector._run_powershell(
                [sys.executable, "-c", WRITE_STDOUT % 200_000], timeout=20
            )
        self.assertTrue(truncated)
        self.assertLessEqual(len(stdout), 1_000)
        self.assertNotEqual(returncode, 0, "a child cut off at the ceiling must not look successful")

    def test_a_hung_child_is_killed_at_the_timeout(self):
        started = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            windows_collector._run_powershell([sys.executable, "-c", SLEEP], timeout=0.5)
        self.assertLess(time.monotonic() - started, 15, "the timeout must not wait for the child")

    def test_stderr_is_capped_too(self):
        with mock.patch.object(windows_collector, "STDERR_LIMIT_CHARS", 100):
            _returncode, _stdout, stderr, _truncated = windows_collector._run_powershell(
                [sys.executable, "-c", WRITE_STDERR % 50_000], timeout=20
            )
        self.assertLessEqual(len(stderr), 100)

    def test_a_chatty_stderr_does_not_stall_the_run(self):
        """stderr is drained to EOF: a child filling the pipe must not look like a timeout."""
        started = time.monotonic()
        returncode, stdout, stderr, truncated = windows_collector._run_powershell(
            [sys.executable, "-c", WRITE_STDERR % 200_000], timeout=20
        )
        self.assertEqual(returncode, 0)
        self.assertEqual(stdout, "")
        self.assertLessEqual(len(stderr), windows_collector.STDERR_LIMIT_CHARS)
        self.assertFalse(truncated)
        self.assertLess(time.monotonic() - started, 15)

    def test_the_child_gets_a_closed_stdin(self):
        """A child that waits on stdin must not hang the collector until the timeout."""
        started = time.monotonic()
        returncode, _stdout, _stderr, _truncated = windows_collector._run_powershell(
            [sys.executable, "-c", "import sys; sys.stdin.read(); print('done')"], timeout=20
        )
        self.assertEqual(returncode, 0)
        self.assertLess(time.monotonic() - started, 15)

    def test_a_missing_binary_raises_file_not_found(self):
        with self.assertRaises(FileNotFoundError):
            windows_collector._run_powershell(["/nonexistent/powershell-binary"], timeout=5)


class EventAttributionTests(unittest.TestCase):
    """The actor comes from the event's own named fields, never from the message text."""

    def test_the_target_user_name_is_the_actor(self):
        item = {"TargetUserName": "alice", "SubjectUserName": "DC01$"}
        self.assertEqual(windows_collector.event_account(item), "alice")

    def test_a_blank_target_does_not_fall_back_to_the_subject(self):
        """TargetUserName "-" means an unknown target; the subject is who acted."""
        item = {"TargetUserName": "-", "SubjectUserName": "DC01$"}
        self.assertEqual(windows_collector.event_account(item), "")

    def test_the_subject_is_used_only_when_the_event_has_no_target_field(self):
        # PowerShell writes a JSON null when the event has no target field at all,
        # and "" when it has the field but the node is empty.
        self.assertEqual(windows_collector.event_account({"SubjectUserName": "bob"}), "bob")
        self.assertEqual(
            windows_collector.event_account({"TargetUserName": None, "SubjectUserName": "bob"}),
            "bob",
        )
        self.assertEqual(windows_collector.event_account({}), "")

    def test_an_empty_target_field_blocks_the_subject_fallback(self):
        self.assertEqual(
            windows_collector.event_account({"TargetUserName": "", "SubjectUserName": "DC01$"}),
            "",
        )

    def test_a_lowercase_sentinel_is_rejected(self):
        self.assertEqual(windows_collector.event_account({"TargetUserName": "n/a"}), "")
        self.assertEqual(windows_collector.event_account({"TargetUserName": " - "}), "")

    def test_the_message_text_is_not_parsed_for_an_account(self):
        """A localized message cannot be parsed reliably, so it is not parsed at all."""
        item = {"Message": "An account failed to log on. Account Name: alice"}
        self.assertEqual(windows_collector.event_account(item), "")

    def test_the_event_address_wins_over_the_message(self):
        item = {"IpAddress": "198.51.100.25"}
        self.assertEqual(
            windows_collector.event_source_ip(item, "noise 10.0.0.9"), "198.51.100.25"
        )

    def test_a_sentinel_address_is_unknown_and_does_not_borrow_from_the_message(self):
        """Windows writes "-" when it recorded no address; scanning the text would guess."""
        self.assertEqual(
            windows_collector.event_source_ip({"IpAddress": "-"}, "client 203.0.113.9"), ""
        )

    def test_an_invalid_address_is_unknown(self):
        self.assertEqual(
            windows_collector.event_source_ip(
                {"IpAddress": "999.999.999.999"}, "client 203.0.113.9"
            ),
            "",
        )

    def test_a_missing_address_field_falls_back_to_the_message(self):
        self.assertEqual(
            windows_collector.event_source_ip({"IpAddress": None}, "client 203.0.113.9"),
            "203.0.113.9",
        )
        self.assertEqual(
            windows_collector.event_source_ip({}, "client 203.0.113.9"), "203.0.113.9"
        )


class ResolvePowerShellTests(unittest.TestCase):
    """Resolution must never hand back a bare name that the OS resolves by CWD."""

    def test_it_prefers_the_systemroot_path_when_present(self):
        with mock.patch.object(windows_collector.os, "environ", {"SystemRoot": "C:/Windows"}), \
                mock.patch.object(windows_collector.os.path, "isfile", return_value=True):
            resolved = windows_collector._resolve_powershell()
        self.assertEqual(resolved, "C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe")

    def test_it_uses_an_absolute_exe_from_path(self):
        with mock.patch.object(windows_collector.os, "environ", {}), \
                mock.patch.object(windows_collector.shutil, "which", return_value="/opt/bin/powershell.exe"), \
                mock.patch.object(windows_collector.os.path, "isfile", return_value=True):
            self.assertEqual(windows_collector._resolve_powershell(), "/opt/bin/powershell.exe")

    def test_it_refuses_a_relative_path_from_which(self):
        """which() checks the CWD first on Windows, so a relative hit is a hijack."""
        with mock.patch.object(windows_collector.os, "environ", {}), \
                mock.patch.object(windows_collector.shutil, "which", return_value=".\\powershell.exe"), \
                mock.patch.object(windows_collector.os.path, "isfile", return_value=True):
            with self.assertRaises(RuntimeError):
                windows_collector._resolve_powershell()

    def test_it_refuses_a_path_that_is_not_an_exe(self):
        """A .cmd or .bat on PATH runs through cmd.exe, not the real PowerShell."""
        with mock.patch.object(windows_collector.os, "environ", {}), \
                mock.patch.object(windows_collector.shutil, "which", return_value="/opt/bin/powershell"), \
                mock.patch.object(windows_collector.os.path, "isfile", return_value=True):
            with self.assertRaises(RuntimeError):
                windows_collector._resolve_powershell()

    def test_it_refuses_to_guess_when_powershell_is_absent(self):
        with mock.patch.object(windows_collector.os, "environ", {}), \
                mock.patch.object(windows_collector.shutil, "which", return_value=None):
            with self.assertRaises(RuntimeError) as caught:
                windows_collector._resolve_powershell()
        self.assertIn("not found", str(caught.exception))



SPAWN_GRANDCHILD = (
    "import subprocess, sys, time\n"
    "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
    "open({pid_file!r}, 'w').write(str(child.pid))\n"
    "time.sleep(60)\n"
)


class ProcessTreeTests(unittest.TestCase):
    """A kill must reach what the child spawned, not just the child."""

    def _wait_for_pid_file(self, path):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if path.exists() and path.read_text().strip():
                return int(path.read_text().strip())
            time.sleep(0.02)
        self.fail("the child never reported its grandchild")

    def _assert_dead(self, pid):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return
            except PermissionError:
                self.fail(f"pid {pid} is alive but owned by someone else")
            time.sleep(0.05)
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
        self.fail(f"grandchild {pid} survived the kill")

    def test_a_grandchild_dies_with_the_tree_on_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            pid_file = Path(tmp) / "grandchild.pid"
            script = SPAWN_GRANDCHILD.format(pid_file=str(pid_file))
            started = time.monotonic()
            with self.assertRaises(subprocess.TimeoutExpired):
                windows_collector._run_powershell([sys.executable, "-c", script], timeout=0.6)
            self.assertLess(time.monotonic() - started, 20, "the kill must not hang")
            pid = self._wait_for_pid_file(pid_file)
            self._assert_dead(pid)

    def test_taskkill_is_never_guessed_without_a_system_root(self):
        with mock.patch.object(windows_collector.os, "environ", {}):
            self.assertIsNone(windows_collector._resolve_taskkill())


if __name__ == "__main__":
    unittest.main()
