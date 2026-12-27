"""Regression guards for the local Wazuh lab configuration.

The 2026-12-27 deep audit flagged the indexer's transport TLS hostname check as
disabled. Turning a control back on is only a fix if it stays on, so these tests
pin the properties the lab depends on and fail the build if a later change
re-opens them.
"""

from __future__ import annotations

import unittest
from pathlib import Path

LAB_CONFIG = Path(__file__).resolve().parents[1] / "lab" / "config"


def _read_config(relative_path: str) -> str:
    path = LAB_CONFIG / relative_path
    if not path.is_file():
        raise unittest.SkipTest(f"lab config not present in this checkout: {relative_path}")
    return path.read_text(encoding="utf-8")


class IndexerTlsHardeningTest(unittest.TestCase):
    def test_transport_hostname_verification_stays_enabled(self) -> None:
        config = _read_config("wazuh_indexer/wazuh.indexer.yml")
        self.assertIn(
            "plugins.security.ssl.transport.enforce_hostname_verification: true",
            config,
        )
        self.assertNotIn(
            "plugins.security.ssl.transport.enforce_hostname_verification: false",
            config,
        )

    def test_http_tls_stays_enabled(self) -> None:
        config = _read_config("wazuh_indexer/wazuh.indexer.yml")
        self.assertIn("plugins.security.ssl.http.enabled: true", config)


class DashboardCredentialTest(unittest.TestCase):
    """The dashboard credential is a documented lab-only value, not a secret.

    It is documented in ``lab/README.md``, bound to 127.0.0.1 only, and the same
    value already exists as bcrypt hashes in ``internal_users.yml``. The guard
    below exists so that a *different* (real) password can never be committed
    here by accident: the only accepted value is the documented one.
    """

    def test_only_the_documented_lab_password_is_committed(self) -> None:
        config = _read_config("wazuh_dashboard/wazuh.yml")
        self.assertIn('password: "LabPass123!"', config)


if __name__ == "__main__":
    unittest.main()
