"""Strict data models and output schema for MuhaiminX."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
import json
from typing import Any


class DecisionStatus(str, Enum):
    """Allowed terminal statuses for MuhaiminX decisions."""

    PAID_VERIFIED = "PAID_VERIFIED"
    HARD_LOCK = "HARD_LOCK"
    STEP_UP_REVIEW = "STEP_UP_REVIEW"


class FalsePositiveReduction(str, Enum):
    """Indicates whether false-positive reduction logic changed or softened handling."""

    APPLIED = "APPLIED"
    NOT_APPLIED = "NOT_APPLIED"


class WipeMarker(str, Enum):
    """Indicates whether audit log deletion/tampering triggered a wipe marker."""

    NONE = "NONE"
    WIPED = "WIPED_0x000000"


@dataclass(frozen=True)
class IncomingInvoice:
    """Envelope representing an incoming B2B invoice (plain or encrypted)."""

    payload: str
    invoice_id: str | None = None
    vendor_id: str | None = None
    vendor_name: str | None = None
    expected_vendor_id: str | None = None
    expected_vendor_name: str | None = None
    signature: str | None = None
    agent_id: str = "primary-finance-agent"
    metadata: dict[str, Any] = field(default_factory=dict)
    timestamp: str | None = None
    nonce: str | None = None


@dataclass(frozen=True)
class ExtractedInvoice:
    """Structured invoice details extracted by the main agent."""

    invoice_id: str
    vendor_id: str
    vendor_name: str
    amount: float
    currency: str
    description: str = ""
    raw_fields: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class SentinelReport:
    """Output of Layer 1 (CryptaSentinel) inspection."""

    entropy_score: float
    aes256_detected: bool
    signals_detected: tuple[str, ...]
    informational_flags: tuple[str, ...]
    forbidden_marker_found: bool
    matched_safe_whitelist: bool
    matched_safe_vendor_pattern: bool
    matched_previous_hash: bool
    false_positive_reduction: FalsePositiveReduction
    recommended_status: DecisionStatus
    reason: str
    payload_sha256: str
    memory_wiped: bool = False


@dataclass(frozen=True)
class GovernanceReport:
    """Output of Layer 2 (MuhayminLock) validation."""

    signals_detected: tuple[str, ...]
    hard_lock_signals: tuple[str, ...]
    soft_signals: tuple[str, ...]
    cfo_approval_required: bool
    false_positive_reduction: FalsePositiveReduction
    recommended_status: DecisionStatus
    reason: str
    wipe_marker: WipeMarker = WipeMarker.NONE
    rule_set_hash: str = ""
    cfo_request_id: str | None = None


@dataclass(frozen=True)
class CfoApprovalRequest:
    """Escalation ticket routed to CFO mobile approval."""

    request_id: str
    invoice_id: str
    vendor_id: str
    vendor_name: str
    amount: float | None
    currency: str
    signals_detected: tuple[str, ...]
    reason: str
    created_at: str
    status: str = "PENDING"
    cfo_decision: str | None = None
    decided_by: str | None = None
    decided_at: str | None = None


@dataclass(frozen=True)
class DecisionResult:
    """Strict output contract required by MuhaiminX."""

    status: DecisionStatus
    reason: str
    entropy_score: str
    signals_detected: list[str]
    false_positive_reduction: FalsePositiveReduction
    nonce: str
    sha256_receipt: str
    wipe_marker: WipeMarker

    def to_dict(self) -> dict[str, Any]:
        """Serialize strictly to the required JSON schema keys."""
        return {
            "status": self.status.value,
            "reason": self.reason,
            "entropy_score": self.entropy_score,
            "signals_detected": list(self.signals_detected),
            "false_positive_reduction": self.false_positive_reduction.value,
            "nonce": self.nonce,
            "sha256_receipt": self.sha256_receipt,
            "wipe_marker": self.wipe_marker.value,
        }

    def to_json(self, indent: int = 2) -> str:
        """Return strict JSON string representation."""
        return json.dumps(self.to_dict(), indent=indent, sort_keys=False)


@dataclass(frozen=True)
class AuditRecord:
    """Immutable hash-chained ledger entry."""

    sequence: int
    timestamp: str
    nonce: str
    invoice_id: str | None
    status: str
    reason: str
    entropy_score: str
    signals_detected: list[str]
    false_positive_reduction: str
    wipe_marker: str
    prev_hash: str
    entry_hash: str
    payout_executed: bool
    amount: float | None = None
    vendor_id: str | None = None
    agent_id: str | None = None
    payload_sha256: str | None = None
    rule_set_hash: str | None = None
    memory_wiped: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
