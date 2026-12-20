"""Unit tests for the human approval gate + signed audit ledger.

No real secrets: the HMAC key below is a throwaway test value injected
through the environment, exactly like production configuration.

Run: python -m unittest tests.test_approval_gate -v
"""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from src.approval_gate import (
    ApprovalGate,
    ApprovalStateError,
    AuditLedger,
    MissingAuditKeyError,
)

TEST_KEY = "unit-test-only-hmac-key-0123456789abcdef"


class GateTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ledger_path = Path(self.tmp.name) / "audit_ledger.jsonl"
        self.executed = []
        self.rolled_back = []
        env = mock.patch.dict(os.environ, {"SOC_AUDIT_HMAC_KEY": TEST_KEY})
        env.start()
        self.addCleanup(env.stop)

    def make_gate(self):
        return ApprovalGate(
            AuditLedger(self.ledger_path),
            executor=lambda req: self.executed.append(req.target),
            rollback_executor=lambda req: self.rolled_back.append(req.target),
        )

    def request(self, gate):
        return gate.request_containment(
            "block_ip", "203.0.113.45", "Critical True Positive", event_id="EVT-1"
        )


class TestFailClosed(GateTestCase):
    def test_missing_key_refuses_to_open_ledger(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(MissingAuditKeyError):
                AuditLedger(self.ledger_path)

    def test_short_key_refuses_to_open_ledger(self):
        with mock.patch.dict(os.environ, {"SOC_AUDIT_HMAC_KEY": "short"}):
            with self.assertRaises(MissingAuditKeyError):
                AuditLedger(self.ledger_path)


class TestApprovalFlow(GateTestCase):
    def test_execute_without_approval_is_refused_and_audited(self):
        gate = self.make_gate()
        req = self.request(gate)
        with self.assertRaises(ApprovalStateError):
            gate.execute(req.action_id)
        self.assertEqual(self.executed, [])
        events = [r["event"] for r in gate.ledger.records()]
        self.assertIn("containment_execution_refused", events)

    def test_anonymous_approval_is_rejected(self):
        gate = self.make_gate()
        req = self.request(gate)
        with self.assertRaises(ApprovalStateError):
            gate.approve(req.action_id, "  ")
        self.assertEqual(gate.get(req.action_id).status, "pending")

    def test_approved_action_executes_once(self):
        gate = self.make_gate()
        req = self.request(gate)
        gate.approve(req.action_id, "analyst@example.com", note="confirmed C2")
        gate.execute(req.action_id)
        self.assertEqual(self.executed, ["203.0.113.45"])
        self.assertEqual(gate.get(req.action_id).status, "executed")
        with self.assertRaises(ApprovalStateError):
            gate.execute(req.action_id)  # no double execution

    def test_denied_action_cannot_execute(self):
        gate = self.make_gate()
        req = self.request(gate)
        gate.deny(req.action_id, "analyst@example.com", note="known scanner, expected")
        with self.assertRaises(ApprovalStateError):
            gate.execute(req.action_id)
        self.assertEqual(self.executed, [])

    def test_double_decision_is_rejected(self):
        gate = self.make_gate()
        req = self.request(gate)
        gate.approve(req.action_id, "analyst@example.com")
        with self.assertRaises(ApprovalStateError):
            gate.deny(req.action_id, "analyst@example.com")


class TestRollback(GateTestCase):
    def test_rollback_executed_action_is_recorded(self):
        gate = self.make_gate()
        req = self.request(gate)
        gate.approve(req.action_id, "analyst@example.com")
        gate.execute(req.action_id)
        gate.rollback(req.action_id, "analyst@example.com", "false positive, IP is a CDN")
        self.assertEqual(self.rolled_back, ["203.0.113.45"])
        self.assertEqual(gate.get(req.action_id).status, "rolled_back")
        events = [r["event"] for r in gate.ledger.records()]
        self.assertEqual(
            events,
            [
                "containment_requested",
                "containment_approved",
                "containment_executed",
                "containment_rolled_back",
            ],
        )

    def test_rollback_requires_executed_status_and_operator(self):
        gate = self.make_gate()
        req = self.request(gate)
        with self.assertRaises(ApprovalStateError):
            gate.rollback(req.action_id, "analyst@example.com", "too early")
        gate.approve(req.action_id, "analyst@example.com")
        gate.execute(req.action_id)
        with self.assertRaises(ApprovalStateError):
            gate.rollback(req.action_id, "", "anonymous rollback")


class TestLedgerIntegrity(GateTestCase):
    def _populated_gate(self):
        gate = self.make_gate()
        req = self.request(gate)
        gate.approve(req.action_id, "analyst@example.com")
        gate.execute(req.action_id)
        return gate

    def test_hash_chain_and_signatures_verify(self):
        gate = self._populated_gate()
        ok, errors = gate.ledger.verify()
        self.assertTrue(ok, errors)
        records = gate.ledger.records()
        self.assertEqual(records[0]["prev_hash"], "0" * 64)
        for prev, cur in zip(records, records[1:]):
            self.assertEqual(cur["prev_hash"], prev["hash"])

    def test_tampered_record_is_detected(self):
        gate = self._populated_gate()
        lines = self.ledger_path.read_text(encoding="utf-8").splitlines()
        record = json.loads(lines[1])
        record["payload"]["approver"] = "attacker@example.com"
        lines[1] = json.dumps(record, sort_keys=True)
        self.ledger_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        ok, errors = gate.ledger.verify()
        self.assertFalse(ok)
        self.assertTrue(any("hash mismatch" in e for e in errors), errors)

    def test_deleted_record_breaks_the_chain(self):
        gate = self._populated_gate()
        lines = self.ledger_path.read_text(encoding="utf-8").splitlines()
        del lines[1]
        self.ledger_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        ok, errors = gate.ledger.verify()
        self.assertFalse(ok)
        self.assertTrue(errors)

    def test_wrong_key_fails_verification(self):
        self._populated_gate()
        other = AuditLedger(self.ledger_path, key="a-different-key-0123456789abcdef")
        ok, errors = other.verify()
        self.assertFalse(ok)
        self.assertTrue(any("HMAC" in e for e in errors), errors)

    def test_key_never_written_to_ledger(self):
        self._populated_gate()
        self.assertNotIn(TEST_KEY, self.ledger_path.read_text(encoding="utf-8"))


class TestStateReplay(GateTestCase):
    def test_state_survives_restart_via_ledger_replay(self):
        gate = self.make_gate()
        req = self.request(gate)
        gate.approve(req.action_id, "analyst@example.com")

        restarted = self.make_gate()  # fresh process view: replay the ledger
        restored = restarted.get(req.action_id)
        self.assertEqual(restored.status, "approved")
        self.assertEqual(restored.decided_by, "analyst@example.com")
        restarted.execute(req.action_id)
        self.assertEqual(self.executed, ["203.0.113.45"])


if __name__ == "__main__":
    unittest.main()
