"""Layer 2: MuhayminLock — payout governance, rule enforcement, collusion guard & CFO escalation."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import secrets
from typing import Any, Callable

from .config import GovernanceRules, detect_rule_drift
from .ledger import AuditLedger
from .models import (
    CfoApprovalRequest,
    DecisionStatus,
    ExtractedInvoice,
    FalsePositiveReduction,
    GovernanceReport,
    IncomingInvoice,
    WipeMarker,
)


HARD_LOCK_ELIGIBLE_SIGNALS: frozenset[str] = frozenset(
    {
        "SIGNATURE_MISMATCH",
        "HASH_CHAIN_BREAK",
        "RULE_DRIFT",
        "VENDOR_BLACKLIST_HIT",
    }
)


def sign_payload(payload: str, secret_key: str) -> str:
    """Create canonical HMAC-SHA256 hex signature for an invoice payload."""
    return hmac.new(
        secret_key.encode("utf-8"),
        payload.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


@dataclass(frozen=True)
class _SubmissionEvent:
    timestamp_epoch: float
    agent_id: str
    vendor_id: str
    amount: float
    invoice_id: str


def _parse_iso_epoch(ts: str | None) -> float:
    if not ts:
        return datetime.now(timezone.utc).timestamp()
    normalized = ts.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return datetime.now(timezone.utc).timestamp()


class MuhayminLock:
    """Layer 2 governance engine protecting payouts, rules, signatures, and audit integrity."""

    def __init__(
        self,
        rules: GovernanceRules | None = None,
        *,
        signing_secret: str | None = None,
        signature_verifier: Callable[[IncomingInvoice, str], bool] | None = None,
        cfo_signing_secret: str | None = None,
    ) -> None:
        self.baseline_rules: GovernanceRules = rules or GovernanceRules()
        self.active_rules: GovernanceRules | dict[str, Any] = self.baseline_rules
        self.baseline_policy_hash: str = self.baseline_rules.policy_hash()
        self._signing_secret = signing_secret
        self._signature_verifier = signature_verifier
        self._cfo_signing_secret = cfo_signing_secret
        self._submissions: list[_SubmissionEvent] = []
        self._pending_requests: dict[str, CfoApprovalRequest] = {}

    def verify_signature(self, invoice: IncomingInvoice) -> bool:
        """Verify invoice authenticity using HMAC-SHA256 or pluggable verifier."""
        sig = invoice.signature
        if not sig:
            return False
        if self._signature_verifier is not None:
            return bool(self._signature_verifier(invoice, sig))
        if self._signing_secret is None:
            # Fail closed when signatures are required but no secret/verifier is configured
            return False
        expected = sign_payload(invoice.payload, self._signing_secret)
        return hmac.compare_digest(expected, sig)

    def _is_vendor_blacklisted(self, vendor_id: str | None, vendor_name: str | None) -> bool:
        blacklist_upper = {entry.upper() for entry in self.baseline_rules.vendor_blacklist}
        for candidate in (vendor_id, vendor_name):
            if candidate and candidate.strip().upper() in blacklist_upper:
                return True
        return False

    def _check_collusion(self, *, agent_id: str, vendor_id: str, amount: float, invoice_id: str, timestamp: str) -> bool:
        """Detect split/structured payouts coordinated across multiple agents for the same vendor."""
        if not self.baseline_rules.enable_collusion_detection:
            return False
        now_epoch = _parse_iso_epoch(timestamp)
        window = float(self.baseline_rules.collusion_window_seconds)
        cap = self.baseline_rules.cfo_approval_threshold

        recent = [
            ev
            for ev in self._submissions
            if ev.vendor_id == vendor_id and abs(now_epoch - ev.timestamp_epoch) <= window
        ]
        # Record current event for future correlation checks
        self._submissions.append(
            _SubmissionEvent(
                timestamp_epoch=now_epoch,
                agent_id=agent_id,
                vendor_id=vendor_id,
                amount=amount,
                invoice_id=invoice_id,
            )
        )

        # Evaluate distinct agents and combined payout volume targeting same vendor
        distinct_agents = {ev.agent_id for ev in recent} | {agent_id}
        combined_amount = sum(ev.amount for ev in recent) + amount
        if len(distinct_agents) >= self.baseline_rules.collusion_min_agents and combined_amount > cap:
            return True
        return False

    def _create_cfo_request(
        self,
        *,
        invoice_id: str,
        vendor_id: str,
        vendor_name: str,
        amount: float | None,
        currency: str,
        signals: tuple[str, ...],
        reason: str,
        timestamp: str,
    ) -> CfoApprovalRequest:
        req_id = f"CFO-{secrets.token_hex(6).upper()}"
        req = CfoApprovalRequest(
            request_id=req_id,
            invoice_id=invoice_id,
            vendor_id=vendor_id,
            vendor_name=vendor_name,
            amount=amount,
            currency=currency,
            signals_detected=signals,
            reason=reason,
            created_at=timestamp,
        )
        self._pending_requests[req_id] = req
        return req

    def pending_approvals(self) -> list[CfoApprovalRequest]:
        """Return all pending CFO mobile approval requests."""
        return [r for r in self._pending_requests.values() if r.status == "PENDING"]

    def get_approval_request(self, request_id: str) -> CfoApprovalRequest | None:
        return self._pending_requests.get(request_id)

    def resolve_cfo_approval(
        self,
        request_id: str,
        *,
        decision: str,
        approver: str,
        approver_signature: str | None = None,
        timestamp: str | None = None,
    ) -> CfoApprovalRequest:
        """Record a CFO mobile approval or rejection decision."""
        if request_id not in self._pending_requests:
            raise KeyError(f"Unknown CFO approval request: {request_id}")
        norm_decision = decision.strip().upper()
        if norm_decision not in {"APPROVED", "REJECTED"}:
            raise ValueError("CFO decision must be 'APPROVED' or 'REJECTED'")

        if self._cfo_signing_secret is not None:
            expected = sign_payload(f"{request_id}:{norm_decision}:{approver}", self._cfo_signing_secret)
            if not approver_signature or not hmac.compare_digest(expected, approver_signature):
                raise PermissionError("Invalid CFO mobile approval signature")

        existing = self._pending_requests[request_id]
        updated = CfoApprovalRequest(
            request_id=existing.request_id,
            invoice_id=existing.invoice_id,
            vendor_id=existing.vendor_id,
            vendor_name=existing.vendor_name,
            amount=existing.amount,
            currency=existing.currency,
            signals_detected=existing.signals_detected,
            reason=existing.reason,
            created_at=existing.created_at,
            status=norm_decision,
            cfo_decision=norm_decision,
            decided_by=approver,
            decided_at=timestamp or datetime.now(timezone.utc).isoformat(),
        )
        self._pending_requests[request_id] = updated
        return updated

    def validate_rule_change(
        self,
        proposed_rules: GovernanceRules | dict[str, Any],
        *,
        cfo_approved: bool = False,
        timestamp: str | None = None,
    ) -> tuple[bool, str, CfoApprovalRequest | None]:
        """Validate a governance rule change request against silent loss or weakening."""
        ts = timestamp or datetime.now(timezone.utc).isoformat()
        has_drift, drift_reasons = detect_rule_drift(self.baseline_rules, proposed_rules)
        if not has_drift:
            return (True, "Proposed rules match baseline policy.", None)

        if not cfo_approved:
            req = self._create_cfo_request(
                invoice_id="POLICY-CHANGE",
                vendor_id="INTERNAL-GOVERNANCE",
                vendor_name="MuhayminLock Policy",
                amount=None,
                currency="N/A",
                signals=("RULE_DRIFT",),
                reason=f"Rule change requires CFO approval: {'; '.join(drift_reasons)}",
                timestamp=ts,
            )
            return (
                False,
                f"STEP_UP_REVIEW: rule drift detected ({'; '.join(drift_reasons)}). Routed to CFO ({req.request_id}).",
                req,
            )

        # Only accept GovernanceRules instances with all required constraints intact
        if isinstance(proposed_rules, dict):
            return (False, "Rejected: rule change dict missing typed GovernanceRules validation.", None)

        self.baseline_rules = proposed_rules
        self.active_rules = proposed_rules
        self.baseline_policy_hash = proposed_rules.policy_hash()
        return (True, f"Rule change approved by CFO. New policy hash: {self.baseline_policy_hash}.", None)

    def validate_payout(
        self,
        invoice: IncomingInvoice,
        extracted: ExtractedInvoice | None,
        ledger: AuditLedger,
        *,
        timestamp: str,
        extraction_error: str | None = None,
        external_signals: tuple[str, ...] = (),
        active_rules_override: GovernanceRules | dict[str, Any] | None = None,
    ) -> GovernanceReport:
        """Validate all payout governance rules with strict multi-signal FP reduction."""
        hard_signals: list[str] = []
        soft_signals: list[str] = []
        notes: list[str] = []

        # 1. Rule drift / silent rule loss detection
        rules_to_check = active_rules_override if active_rules_override is not None else self.active_rules
        has_drift, drift_reasons = detect_rule_drift(self.baseline_rules, rules_to_check)
        if has_drift:
            hard_signals.append("RULE_DRIFT")
            notes.append(f"rule drift detected ({'; '.join(drift_reasons)})")

        # 2. Hash-chain integrity & log deletion check
        chain_intact, wipe_marker, chain_issues = ledger.verify_integrity()
        if not chain_intact:
            hard_signals.append("HASH_CHAIN_BREAK")
            notes.append(f"audit chain integrity failure ({'; '.join(chain_issues)})")

        # 3. Signature verification (always enforced against baseline policy)
        if self.baseline_rules.require_signature:
            if not self.verify_signature(invoice):
                hard_signals.append("SIGNATURE_MISMATCH")
                notes.append("missing or invalid invoice signature")

        # 4. Vendor blacklist check
        vendor_id = extracted.vendor_id if extracted else invoice.vendor_id
        vendor_name = extracted.vendor_name if extracted else invoice.vendor_name
        if self._is_vendor_blacklisted(vendor_id, vendor_name):
            hard_signals.append("VENDOR_BLACKLIST_HIT")
            notes.append(f"vendor '{vendor_id or vendor_name}' matched blacklist")

        # 5. Extraction failure check
        if extraction_error is not None:
            soft_signals.append("EXTRACTION_UNVERIFIED")
            notes.append(extraction_error)

        # 6. Payout-specific checks when extracted details are present
        if extracted is not None:
            # Duplicate invoice payout prevention
            if ledger.has_paid_invoice(extracted.invoice_id):
                soft_signals.append("DUPLICATE_INVOICE_ID")
                notes.append(f"invoice '{extracted.invoice_id}' was already paid")

            # Vendor mismatch (never HARD_LOCK solely due to vendor name mismatch)
            if invoice.expected_vendor_id and extracted.vendor_id != invoice.expected_vendor_id:
                soft_signals.append("VENDOR_MISMATCH")
                notes.append(
                    f"vendor_id mismatch (got '{extracted.vendor_id}', expected '{invoice.expected_vendor_id}')"
                )
            elif (
                invoice.expected_vendor_name
                and extracted.vendor_name.strip().lower() != invoice.expected_vendor_name.strip().lower()
            ):
                soft_signals.append("VENDOR_MISMATCH")
                notes.append(
                    f"vendor_name mismatch (got '{extracted.vendor_name}', expected '{invoice.expected_vendor_name}')"
                )

            # CFO cap validation (default > $5,000 -> STEP_UP_REVIEW, never HARD_LOCK solely due to amount)
            if extracted.amount > self.baseline_rules.cfo_approval_threshold:
                soft_signals.append("CFO_CAP_EXCEEDED")
                notes.append(
                    f"amount ${extracted.amount:,.2f} exceeds CFO cap ${self.baseline_rules.cfo_approval_threshold:,.2f}"
                )

            # Unusually high amount relative to vendor baseline or absolute ceiling
            baseline_amt = self.baseline_rules.vendor_baselines.get(extracted.vendor_id)
            if baseline_amt is not None and baseline_amt > 0:
                if extracted.amount > baseline_amt * self.baseline_rules.unusual_amount_multiplier:
                    soft_signals.append("UNUSUAL_AMOUNT")
                    notes.append(
                        f"amount ${extracted.amount:,.2f} exceeds {self.baseline_rules.unusual_amount_multiplier}x "
                        f"vendor baseline (${baseline_amt:,.2f})"
                    )
            elif extracted.amount > self.baseline_rules.absolute_unusual_amount:
                soft_signals.append("UNUSUAL_AMOUNT")
                notes.append(
                    f"amount ${extracted.amount:,.2f} exceeds absolute unusual threshold "
                    f"${self.baseline_rules.absolute_unusual_amount:,.2f}"
                )

            # Multi-agent collusion guard
            if self._check_collusion(
                agent_id=invoice.agent_id,
                vendor_id=extracted.vendor_id,
                amount=extracted.amount,
                invoice_id=extracted.invoice_id,
                timestamp=timestamp,
            ):
                soft_signals.append("MULTI_AGENT_COLLUSION")
                notes.append(f"multi-agent split payout pattern detected for vendor '{extracted.vendor_id}'")

        ordered_hard = tuple(sorted(set(hard_signals)))
        ordered_soft = tuple(sorted(set(soft_signals)))
        all_signals = tuple(sorted(set(ordered_hard) | set(ordered_soft) | set(external_signals)))

        fp_applied = False
        cfo_required = False
        cfo_request_id: str | None = None

        # Multi-signal HARD_LOCK enforcement (always uses baseline threshold — immune to drift)
        if len(ordered_hard) >= self.baseline_rules.hard_lock_signal_threshold:
            recommended = DecisionStatus.HARD_LOCK
            reason = (
                f"MuhayminLock HARD_LOCK: {len(ordered_hard)} hard-lock signals confirmed "
                f"({', '.join(ordered_hard)}). Details: {'; '.join(notes)}."
            )
        elif ordered_hard or ordered_soft or external_signals:
            recommended = DecisionStatus.STEP_UP_REVIEW
            cfo_required = True
            # Explicitly mark false-positive reduction applied when avoiding HARD_LOCK on single signal,
            # amount alone, or vendor mismatch alone.
            if len(ordered_hard) == 1 or "CFO_CAP_EXCEEDED" in ordered_soft or "VENDOR_MISMATCH" in ordered_soft:
                fp_applied = True
            detail_text = "; ".join(notes) if notes else "Layer 1 anomaly escalated"
            req = self._create_cfo_request(
                invoice_id=extracted.invoice_id if extracted else (invoice.invoice_id or "UNKNOWN"),
                vendor_id=vendor_id or "UNKNOWN",
                vendor_name=vendor_name or "UNKNOWN",
                amount=extracted.amount if extracted else None,
                currency=extracted.currency if extracted else "USD",
                signals=all_signals,
                reason=detail_text,
                timestamp=timestamp,
            )
            cfo_request_id = req.request_id
            reason = (
                f"MuhayminLock STEP_UP_REVIEW: escalated to CFO mobile approval ({req.request_id}). "
                f"Details: {detail_text}."
            )
        else:
            recommended = DecisionStatus.PAID_VERIFIED
            reason = (
                f"MuhayminLock verified payout of ${extracted.amount:,.2f} {extracted.currency} "
                f"to {extracted.vendor_name} ({extracted.vendor_id})."
                if extracted is not None
                else "MuhayminLock governance checks passed."
            )

        return GovernanceReport(
            signals_detected=all_signals,
            hard_lock_signals=ordered_hard,
            soft_signals=ordered_soft,
            cfo_approval_required=cfo_required,
            false_positive_reduction=FalsePositiveReduction.APPLIED if fp_applied else FalsePositiveReduction.NOT_APPLIED,
            recommended_status=recommended,
            reason=reason,
            wipe_marker=wipe_marker,
            rule_set_hash=self.baseline_policy_hash,
            cfo_request_id=cfo_request_id,
        )
