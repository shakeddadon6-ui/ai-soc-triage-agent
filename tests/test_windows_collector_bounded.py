"""Tests for the bounded PowerShell runner in src.windows_collector.

``subprocess.run(capture_output=True)`` buffers the child's entire output before
the caller can inspect it, so the collector used to trust a length check that
only ran once the whole payload was already in memory. ``_run_powershell`` reads
in chunks and kills the child as soon as the ceiling is passed; these tests use
real child processes so the kill and the ceiling are exercised, not mocked.

Raised by: Gemini (Helium at High) review of src/windows_collector.py.
"""

import subprocess
import sys
import time
import unittest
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
    """An unparsed event must stay unknown instead of borrowing the collector's identity."""

    def test_it_reads_the_account_a_security_event_names(self):
        message = "Logon failure. Account Name: alice Subject: Security ID: S-1-5-18"
        self.assertEqual(windows_collector.extract_event_user(message), "alice")

    def test_it_reads_the_target_account_name_too(self):
        message = "Target Account Name: svc-backup Target Domain: CORP"
        self.assertEqual(windows_collector.extract_event_user(message), "svc-backup")

    def test_the_target_block_wins_over_the_subject_block(self):
        """A real 4625 opens with Subject (often "-" or SYSTEM); the target is later."""
        message = (
            "An account failed to log on. Subject: Security ID: S-1-5-18 "
            "Account Name: - Account Domain: NT AUTHORITY Logon ID: 0x3E7 "
            "Account For Which Logon Failed: Security ID: S-1-0-0 "
            "Account Name: alice Account Domain: CORP Failure Reason: Unknown user name"
        )
        self.assertEqual(windows_collector.extract_event_user(message), "alice")

    def test_a_system_subject_does_not_become_the_actor(self):
        message = (
            "Logon. Subject: Account Name: DC01$ Account Domain: CORP "
            "New Logon: Account Name: bob Account Domain: CORP"
        )
        self.assertEqual(windows_collector.extract_event_user(message), "bob")

    def test_an_empty_flattened_field_is_not_read_as_a_label(self):
        """PowerShell collapses whitespace, so an empty field runs into the next label."""
        self.assertEqual(
            windows_collector.extract_event_user("Account Name: Account Domain: CORP"), ""
        )

    def test_a_lowercase_sentinel_is_rejected(self):
        self.assertEqual(windows_collector.extract_event_user("Account Name: n/a"), "")
        self.assertEqual(windows_collector.extract_event_user("Account Name: -"), "")

    def test_a_blank_target_does_not_fall_back_to_the_subject(self):
        """If the target account is "-", the actor is unknown - not the subject."""
        message = (
            "An account failed to log on. Subject: Account Name: DC01$ Account Domain: CORP "
            "Account For Which Logon Failed: Security ID: S-1-0-0 "
            "Account Name: - Account Domain: CORP Failure Reason: Unknown user name"
        )
        self.assertEqual(windows_collector.extract_event_user(message), "")

    def test_it_returns_empty_when_no_account_is_named(self):
        self.assertEqual(windows_collector.extract_event_user("Service started"), "")
        self.assertEqual(windows_collector.extract_event_user(""), "")

    def test_it_does_not_fall_back_to_the_collectors_own_account(self):
        with mock.patch.object(windows_collector.os, "environ", {"USERNAME": "collector"}):
            self.assertEqual(windows_collector.extract_event_user("No account here"), "")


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


if __name__ == "__main__":
    unittest.main()
