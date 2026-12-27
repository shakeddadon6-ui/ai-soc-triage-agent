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

    def test_a_missing_binary_raises_file_not_found(self):
        with self.assertRaises(FileNotFoundError):
            windows_collector._run_powershell(["/nonexistent/powershell-binary"], timeout=5)


class ResolvePowerShellTests(unittest.TestCase):
    """Resolution must never hand back a bare name that the OS resolves by CWD."""

    def test_it_prefers_the_systemroot_path_when_present(self):
        with mock.patch.object(windows_collector.os, "environ", {"SystemRoot": "C:/Windows"}), \
                mock.patch.object(windows_collector.os.path, "isfile", return_value=True):
            resolved = windows_collector._resolve_powershell()
        self.assertEqual(resolved, "C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe")

    def test_it_uses_the_absolute_path_from_path(self):
        with mock.patch.object(windows_collector.os, "environ", {}), \
                mock.patch.object(windows_collector.shutil, "which", return_value="/opt/bin/powershell"):
            self.assertEqual(windows_collector._resolve_powershell(), "/opt/bin/powershell")

    def test_it_refuses_to_guess_when_powershell_is_absent(self):
        with mock.patch.object(windows_collector.os, "environ", {}), \
                mock.patch.object(windows_collector.shutil, "which", return_value=None):
            with self.assertRaises(RuntimeError) as caught:
                windows_collector._resolve_powershell()
        self.assertIn("not found", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
