"""Tests for Layer 2: MuhayminLock governance, CFO approval, rule drift, and collusion."""

from __future__ import annotations

import pytest

from muhaiminx import (
    AuditLedger,
    DecisionStatus,
    ExtractedInvoice,
    FalsePositiveReduction,
    GovernanceRules,
    IncomingInvoice,
    MuhayminLock,
    WipeMarker,
    sign_payload,
)


SECRET = "test-muhayminlock-secret"
CFO_SECRET = "test-cfo-mobile-secret"
TS = "2026-12-28T12:00:00+00:00"


def _make_invoice(payload: str, *, vendor_id: str = "VENDOR-AWS-001", sig: str | None = None, **kwargs: object) -> IncomingInvoice:
    return IncomingInvoice(
        payload=payload,
        vendor_id=vendor_id,
        signature=sig if sig is not None else sign_payload(payload, SECRET),
        timestamp=TS,
        **kwargs,  # type: ignore[arg-type]
    )


def _make_extracted(invoice_id: str = "INV-1", vendor_id: str = "VENDOR-AWS-001", vendor_name: str = "AWS", amount: float = 1000.0) -> ExtractedInvoice:
    return ExtractedInvoice(invoice_id=invoice_id, vendor_id=vendor_id, vendor_name=vendor_name, amount=amount, currency="USD")


def test_amount_over_cfo_cap_is_step_up_not_hard_lock() -> None:
    lock = MuhayminLock(signing_secret=SECRET)
    ledger = AuditLedger()
    report = lock.validate_payout(
        _make_invoice("inv"),
        _make_extracted(amount=7500.0),
        ledger,
        timestamp=TS,
    )
    assert report.recommended_status == DecisionStatus.STEP_UP_REVIEW
    assert "CFO_CAP_EXCEEDED" in report.signals_detected
    assert report.false_positive_reduction == FalsePositiveReduction.APPLIED
    assert report.cfo_approval_required is True
    assert report.cfo_request_id is not None
    assert len(lock.pending_approvals()) == 1


def test_vendor_mismatch_alone_is_step_up_not_hard_lock() -> None:
    lock = MuhayminLock(signing_secret=SECRET)
    ledger = AuditLedger()
    report = lock.validate_payout(
        _make_invoice("inv", expected_vendor_name="Amazon Web Services"),
        _make_extracted(vendor_name="AWS Cloud LLC"),
        ledger,
        timestamp=TS,
    )
    assert report.recommended_status == DecisionStatus.STEP_UP_REVIEW
    assert "VENDOR_MISMATCH" in report.signals_detected
    assert report.false_positive_reduction == FalsePositiveReduction.APPLIED


def test_single_hard_lock_signal_downgraded_to_step_up_review() -> None:
    lock = MuhayminLock(signing_secret=SECRET)
    ledger = AuditLedger()
    report = lock.validate_payout(
        _make_invoice("inv", sig="bad-signature"),
        _make_extracted(),
        ledger,
        timestamp=TS,
    )
    assert report.hard_lock_signals == ("SIGNATURE_MISMATCH",)
    assert report.recommended_status == DecisionStatus.STEP_UP_REVIEW
    assert report.false_positive_reduction == FalsePositiveReduction.APPLIED


def test_two_hard_lock_signals_trigger_hard_lock() -> None:
    lock = MuhayminLock(signing_secret=SECRET)
    ledger = AuditLedger()
    drifted = GovernanceRules(cfo_approval_threshold=50000.0)
    report = lock.validate_payout(
        _make_invoice("inv", sig="bad-signature"),
        _make_extracted(),
        ledger,
        timestamp=TS,
        active_rules_override=drifted,
    )
    assert set(report.hard_lock_signals) == {"RULE_DRIFT", "SIGNATURE_MISMATCH"}
    assert report.recommended_status == DecisionStatus.HARD_LOCK


def test_missing_rule_constraint_detected_as_rule_drift() -> None:
    lock = MuhayminLock(signing_secret=SECRET)
    ledger = AuditLedger()
    incomplete_rules = {"cfo_approval_threshold": 5000.0}  # missing required constraints
    report = lock.validate_payout(
        _make_invoice("inv"),
        _make_extracted(),
        ledger,
        timestamp=TS,
        active_rules_override=incomplete_rules,
    )
    assert "RULE_DRIFT" in report.hard_lock_signals
    assert report.recommended_status == DecisionStatus.STEP_UP_REVIEW


def test_blacklist_plus_log_deletion_triggers_hard_lock_with_wipe_marker() -> None:
    lock = MuhayminLock(signing_secret=SECRET)
    ledger = AuditLedger()
    ledger.append(
        timestamp=TS,
        nonce="n1",
        invoice_id="INV-0",
        status="PAID_VERIFIED",
        reason="seed",
        entropy_score="3.0000",
        signals_detected=[],
        false_positive_reduction="NOT_APPLIED",
        wipe_marker=WipeMarker.NONE,
        payout_executed=True,
    )
    ledger.simulate_log_deletion()
    report = lock.validate_payout(
        _make_invoice("inv", vendor_id="VENDOR-SHADOW-999"),
        _make_extracted(vendor_id="VENDOR-SHADOW-999", vendor_name="Shadow"),
        ledger,
        timestamp=TS,
    )
    assert report.recommended_status == DecisionStatus.HARD_LOCK
    assert report.wipe_marker == WipeMarker.WIPED
    assert "VENDOR_BLACKLIST_HIT" in report.hard_lock_signals
    assert "HASH_CHAIN_BREAK" in report.hard_lock_signals


def test_multi_agent_collusion_detected() -> None:
    lock = MuhayminLock(signing_secret=SECRET)
    ledger = AuditLedger()
    r1 = lock.validate_payout(
        _make_invoice("inv1", agent_id="agent-alpha"),
        _make_extracted(invoice_id="INV-101", amount=3500.0),
        ledger,
        timestamp="2026-12-28T12:00:00+00:00",
    )
    assert r1.recommended_status == DecisionStatus.PAID_VERIFIED

    # Second distinct agent submits split payout pushing combined total > $5,000
    r2 = lock.validate_payout(
        _make_invoice("inv2", agent_id="agent-beta"),
        _make_extracted(invoice_id="INV-102", amount=2500.0),
        ledger,
        timestamp="2026-12-28T12:10:00+00:00",
    )
    assert r2.recommended_status == DecisionStatus.STEP_UP_REVIEW
    assert "MULTI_AGENT_COLLUSION" in r2.signals_detected


def test_cfo_mobile_approval_signature_verification() -> None:
    lock = MuhayminLock(signing_secret=SECRET, cfo_signing_secret=CFO_SECRET)
    ledger = AuditLedger()
    report = lock.validate_payout(
        _make_invoice("inv"),
        _make_extracted(amount=9000.0),
        ledger,
        timestamp=TS,
    )
    assert report.cfo_request_id is not None
    req_id = report.cfo_request_id

    with pytest.raises(PermissionError):
        lock.resolve_cfo_approval(req_id, decision="APPROVED", approver="cfo@corp", approver_signature="forged")

    valid_sig = sign_payload(f"{req_id}:APPROVED:cfo@corp", CFO_SECRET)
    resolved = lock.resolve_cfo_approval(req_id, decision="APPROVED", approver="cfo@corp", approver_signature=valid_sig)
    assert resolved.status == "APPROVED"
    assert lock.pending_approvals() == []


def test_rule_change_requires_cfo_approval() -> None:
    lock = MuhayminLock(signing_secret=SECRET)
    relaxed = GovernanceRules(cfo_approval_threshold=20000.0)
    ok, msg, req = lock.validate_rule_change(relaxed, cfo_approved=False, timestamp=TS)
    assert ok is False
    assert req is not None
    assert "STEP_UP_REVIEW" in msg
    assert lock.baseline_rules.cfo_approval_threshold == 5000.0

    ok2, _, _ = lock.validate_rule_change(relaxed, cfo_approved=True, timestamp=TS)
    assert ok2 is True
    assert lock.baseline_rules.cfo_approval_threshold == 20000.0
