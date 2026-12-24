"""Human approval gate + tamper-evident audit ledger for SOAR containment.

Design rules (fail-closed):
- A containment action (e.g. blocking an IP) is never executed by the
  automation alone. It must be requested, then explicitly approved by a
  named human approver, then executed through this gate.
- Every state change is appended to an audit ledger (JSON Lines). Each
  record carries the SHA-256 hash of the previous record (hash chain)
  and an HMAC-SHA256 signature over its own hash, so edits, deletions
  or reordering of past records are detectable with ``verify()``.
- The HMAC key comes only from the ``SOC_AUDIT_HMAC_KEY`` environment
  variable. It is never hardcoded, logged, or written to the ledger.
  Without a key the ledger refuses to open (fail-closed): no key means
  no auditable containment, so no containment at all.
- Rollback of an executed action is a first-class, ledger-recorded
  operation, not an ad-hoc edit.

Generate a key (store it in your secret manager / local .env only):

    python -c "import secrets; print(secrets.token_hex(32))"

Stdlib only: no API keys, no network.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path

ENV_HMAC_KEY = "SOC_AUDIT_HMAC_KEY"
ENV_LEDGER_PATH = "SOC_AUDIT_LEDGER_PATH"
DEFAULT_LEDGER_PATH = "audit_ledger.jsonl"
GENESIS_HASH = "0" * 64
_MIN_KEY_LENGTH = 16

# Ledger event types.
EVENT_REQUESTED = "containment_requested"
EVENT_APPROVED = "containment_approved"
EVENT_DENIED = "containment_denied"
EVENT_EXECUTED = "containment_executed"
EVENT_EXECUTION_REFUSED = "containment_execution_refused"
EVENT_ROLLED_BACK = "containment_rolled_back"


class ApprovalError(Exception):
    """Base error for approval-gate failures."""


class MissingAuditKeyError(ApprovalError):
    """No HMAC key configured: the gate fails closed."""


class ApprovalStateError(ApprovalError):
    """Illegal state transition (e.g. executing without approval)."""


def _utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _load_key(key: str | None = None) -> bytes:
    raw = key if key is not None else os.environ.get(ENV_HMAC_KEY, "")
    raw = (raw or "").strip()
    if len(raw) < _MIN_KEY_LENGTH:
        raise MissingAuditKeyError(
            f"{ENV_HMAC_KEY} is not set (or too short). Refusing to open the "
            "audit ledger: containment without a signed audit trail is not "
            "allowed (fail-closed). Set a long random key in the environment "
            "only, e.g. generated with secrets.token_hex(32)."
        )
    return raw.encode("utf-8")


def _canonical(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


class AuditLedger:
    """Append-only JSONL ledger with a hash chain + HMAC-SHA256 signatures."""

    def __init__(self, path: str | Path | None = None, key: str | None = None):
        self.path = Path(path or os.environ.get(ENV_LEDGER_PATH) or DEFAULT_LEDGER_PATH)
        self._key = _load_key(key)  # raises MissingAuditKeyError -> fail-closed
        self._lock = threading.Lock()

    # -- writing ---------------------------------------------------------
    def append(self, event: str, payload: dict) -> dict:
        with self._lock:
            records = self.records()
            prev_hash = records[-1]["hash"] if records else GENESIS_HASH
            body = {
                "seq": len(records) + 1,
                "ts": _utc_now(),
                "event": event,
                "payload": payload,
                "prev_hash": prev_hash,
            }
            record_hash = hashlib.sha256(_canonical(body)).hexdigest()
            signature = hmac.new(
                self._key, record_hash.encode("ascii"), hashlib.sha256
            ).hexdigest()
            record = {**body, "hash": record_hash, "hmac": signature}
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, sort_keys=True) + "\n")
                fh.flush()
            return record

    # -- reading / verification ------------------------------------------
    def records(self) -> list[dict]:
        if not self.path.exists():
            return []
        out = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line:
                out.append(json.loads(line))
        return out

    def verify(self) -> tuple[bool, list[str]]:
        """Recompute the hash chain and every HMAC. Returns (ok, errors)."""
        errors: list[str] = []
        prev_hash = GENESIS_HASH
        try:
            records = self.records()
        except (OSError, json.JSONDecodeError) as exc:
            return False, [f"ledger unreadable: {exc}"]
        for index, record in enumerate(records, start=1):
            where = f"record #{index}"
            if not isinstance(record, dict):
                errors.append(f"{where}: record is not a JSON object")
                prev_hash = ""
                continue
            seq = record.get("seq")
            if isinstance(seq, bool) or seq != index:
                errors.append(f"{where}: seq {seq!r} != {index}")
            if record.get("prev_hash") != prev_hash:
                errors.append(f"{where}: prev_hash does not match previous record")
            body = {
                k: record.get(k) for k in ("seq", "ts", "event", "payload", "prev_hash")
            }
            expected_hash = hashlib.sha256(_canonical(body)).hexdigest()
            stored_hash = str(record.get("hash", ""))
            if not hmac.compare_digest(
                stored_hash.encode("utf-8"), expected_hash.encode("ascii")
            ):
                errors.append(f"{where}: hash mismatch (record was modified)")
            expected_sig = hmac.new(
                self._key, expected_hash.encode("ascii"), hashlib.sha256
            ).hexdigest()
            stored_sig = str(record.get("hmac", ""))
            if not hmac.compare_digest(
                stored_sig.encode("utf-8"), expected_sig.encode("ascii")
            ):
                errors.append(f"{where}: HMAC signature mismatch (wrong key or forgery)")
            prev_hash = stored_hash
        return (not errors), errors


@dataclass
class ContainmentRequest:
    action_id: str
    action_type: str  # e.g. "block_ip"
    target: str  # e.g. the IP address to block
    reason: str
    event_id: str = ""
    requested_by: str = "soc-triage"
    requested_at: str = field(default_factory=_utc_now)
    status: str = "pending"  # pending | approved | denied | executed | rolled_back
    decided_by: str = ""
    decided_at: str = ""
    decision_note: str = ""
    executed_at: str = ""
    rolled_back_by: str = ""
    rolled_back_at: str = ""
    rollback_reason: str = ""


class ApprovalGate:
    """Request -> explicit human approval -> execute -> (optional) rollback.

    ``executor`` performs the real containment for an approved request;
    ``rollback_executor`` undoes it. Both receive the ContainmentRequest.
    Gate state is rebuilt by replaying the ledger, so pending/executed
    actions survive process restarts.
    """

    def __init__(
        self,
        ledger: AuditLedger,
        executor: Callable[[ContainmentRequest], None],
        rollback_executor: Callable[[ContainmentRequest], None] | None = None,
    ):
        self.ledger = ledger
        self._executor = executor
        self._rollback_executor = rollback_executor
        self._requests: dict[str, ContainmentRequest] = {}
        self._replay()

    # -- state reconstruction ---------------------------------------------
    def _replay(self) -> None:
        for record in self.ledger.records():
            if not isinstance(record, dict):
                continue
            payload = record.get("payload") or {}
            if not isinstance(payload, dict):
                continue
            action_id = payload.get("action_id", "")
            if not action_id:
                continue
            event = record.get("event")
            if event == EVENT_REQUESTED:
                self._requests[action_id] = ContainmentRequest(
                    action_id=action_id,
                    action_type=payload.get("action_type", ""),
                    target=payload.get("target", ""),
                    reason=payload.get("reason", ""),
                    event_id=payload.get("event_id", ""),
                    requested_by=payload.get("requested_by", ""),
                    requested_at=payload.get("requested_at", ""),
                )
                continue
            req = self._requests.get(action_id)
            if req is None:
                continue
            if event == EVENT_APPROVED:
                req.status = "approved"
                req.decided_by = payload.get("approver", "")
                req.decided_at = payload.get("decided_at", "")
                req.decision_note = payload.get("note", "")
            elif event == EVENT_DENIED:
                req.status = "denied"
                req.decided_by = payload.get("approver", "")
                req.decided_at = payload.get("decided_at", "")
                req.decision_note = payload.get("note", "")
            elif event == EVENT_EXECUTED:
                req.status = "executed"
                req.executed_at = payload.get("executed_at", "")
            elif event == EVENT_ROLLED_BACK:
                req.status = "rolled_back"
                req.rolled_back_by = payload.get("operator", "")
                req.rolled_back_at = payload.get("rolled_back_at", "")
                req.rollback_reason = payload.get("reason", "")

    def get(self, action_id: str) -> ContainmentRequest:
        try:
            return self._requests[action_id]
        except KeyError:
            raise ApprovalStateError(f"unknown action_id: {action_id}") from None

    def pending(self) -> list[ContainmentRequest]:
        return [r for r in self._requests.values() if r.status == "pending"]

    # -- workflow -----------------------------------------------------------
    def request_containment(
        self,
        action_type: str,
        target: str,
        reason: str,
        event_id: str = "",
        requested_by: str = "soc-triage",
    ) -> ContainmentRequest:
        if not action_type.strip() or not target.strip():
            raise ApprovalStateError("action_type and target are required")
        req = ContainmentRequest(
            action_id="act-" + secrets.token_hex(8),
            action_type=action_type.strip(),
            target=target.strip(),
            reason=reason,
            event_id=event_id,
            requested_by=requested_by,
        )
        self.ledger.append(EVENT_REQUESTED, asdict(req))
        self._requests[req.action_id] = req
        return req

    def _decide(
        self, action_id: str, approver: str, note: str, approve: bool
    ) -> ContainmentRequest:
        req = self.get(action_id)
        approver = (approver or "").strip()
        if not approver:
            raise ApprovalStateError(
                "an explicit named human approver is required; "
                "anonymous/auto approval is not accepted"
            )
        if req.status != "pending":
            raise ApprovalStateError(
                f"cannot decide action {action_id}: status is {req.status!r}, not 'pending'"
            )
        decided_at = _utc_now()
        self.ledger.append(
            EVENT_APPROVED if approve else EVENT_DENIED,
            {
                "action_id": action_id,
                "approver": approver,
                "decided_at": decided_at,
                "note": note,
            },
        )
        req.status = "approved" if approve else "denied"
        req.decided_by = approver
        req.decided_at = decided_at
        req.decision_note = note
        return req

    def approve(
        self, action_id: str, approver: str, note: str = ""
    ) -> ContainmentRequest:
        return self._decide(action_id, approver, note, approve=True)

    def deny(self, action_id: str, approver: str, note: str = "") -> ContainmentRequest:
        return self._decide(action_id, approver, note, approve=False)

    def execute(self, action_id: str) -> ContainmentRequest:
        """Execute only an explicitly approved action. Anything else is
        refused, recorded in the ledger, and raised as an error."""
        req = self.get(action_id)
        if req.status != "approved":
            self.ledger.append(
                EVENT_EXECUTION_REFUSED,
                {
                    "action_id": action_id,
                    "status_at_attempt": req.status,
                    "target": req.target,
                    "reason": "execution attempted without explicit human approval",
                },
            )
            raise ApprovalStateError(
                f"refusing to execute {action_id}: status is {req.status!r}; "
                "explicit human approval is required first"
            )
        self._executor(req)
        executed_at = _utc_now()
        self.ledger.append(
            EVENT_EXECUTED,
            {
                "action_id": action_id,
                "action_type": req.action_type,
                "target": req.target,
                "approved_by": req.decided_by,
                "executed_at": executed_at,
            },
        )
        req.status = "executed"
        req.executed_at = executed_at
        return req

    def rollback(self, action_id: str, operator: str, reason: str) -> ContainmentRequest:
        req = self.get(action_id)
        operator = (operator or "").strip()
        if not operator:
            raise ApprovalStateError("rollback requires a named operator")
        if req.status != "executed":
            raise ApprovalStateError(
                f"cannot roll back {action_id}: status is {req.status!r}, not 'executed'"
            )
        if self._rollback_executor is None:
            raise ApprovalStateError("no rollback executor configured for this gate")
        self._rollback_executor(req)
        rolled_back_at = _utc_now()
        self.ledger.append(
            EVENT_ROLLED_BACK,
            {
                "action_id": action_id,
                "action_type": req.action_type,
                "target": req.target,
                "operator": operator,
                "reason": reason,
                "rolled_back_at": rolled_back_at,
            },
        )
        req.status = "rolled_back"
        req.rolled_back_by = operator
        req.rolled_back_at = rolled_back_at
        req.rollback_reason = reason
        return req
