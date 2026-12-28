"""End-to-end integration tests for MuhaiminXAgent strict JSON output & 11-step flow."""

from __future__ import annotations

import base64
import json
from pathlib import Path

from muhaiminx import (
    DecisionStatus,
    FalsePositiveReduction,
    GovernanceRules,
    IncomingInvoice,
    MuhaiminXAgent,
    WipeMarker,
    sign_payload,
)


SECRET = "e2e-secret"
REQUIRED_KEYS = {
    "status",
    "reason",
    "entropy_score",
    "signals_detected",
    "false_positive_reduction",
    "nonce",
    "sha256_receipt",
    "wipe_marker",
}


def _assert_strict_schema(result_json: str) -> dict[str, object]:
    data = json.loads(result_json)
    assert set(data.keys()) == REQUIRED_KEYS
    assert data["status"] in {"PAID_VERIFIED", "HARD_LOCK", "STEP_UP_REVIEW"}
    assert isinstance(data["reason"], str) and data["reason"]
    assert isinstance(data["entropy_score"], str)
    float(data["entropy_score"])  # parseable numeric string
    assert isinstance(data["signals_detected"], list)
    assert data["false_positive_reduction"] in {"APPLIED", "NOT_APPLIED"}
    assert isinstance(data["nonce"], str) and len(data["nonce"]) >= 16
    assert isinstance(data["sha256_receipt"], str) and len(data["sha256_receipt"]) == 64
    assert data["wipe_marker"] in {"NONE", "WIPED_0x000000"}
    return data


def test_clean_invoice_executes_payout_and_stores_receipt(tmp_path: Path) -> None:
    ledger_path = tmp_path / "ledger.jsonl"
    agent = MuhaiminXAgent(signing_secret=SECRET, ledger_path=str(ledger_path))
    payload = json.dumps(
        {
            "invoice_id": "INV-2026-0001",
            "vendor_id": "VENDOR-AWS-001",
            "vendor_name": "Amazon Web Services",
            "amount": 1500.00,
            "currency": "USD",
        }
    )
    res = agent.process_invoice(
        IncomingInvoice(
            payload=payload,
            invoice_id="INV-2026-0001",
            vendor_id="VENDOR-AWS-001",
            signature=sign_payload(payload, SECRET),
            timestamp="2026-12-28T13:00:00+00:00",
            nonce="11111111111111111111111111111111",
        )
    )
    parsed = _assert_strict_schema(res.to_json())
    assert parsed["status"] == "PAID_VERIFIED"
    assert parsed["wipe_marker"] == "NONE"
    assert len(agent.executed_payouts) == 1
    assert len(agent.ledger.records) == 1
    assert agent.ledger.records[0].payout_executed is True


def test_duplicate_paid_invoice_blocked_from_double_payout() -> None:
    agent = MuhaiminXAgent(signing_secret=SECRET)
    payload = json.dumps(
        {
            "invoice_id": "INV-2026-0010",
            "vendor_id": "VENDOR-AWS-001",
            "vendor_name": "Amazon Web Services",
            "amount": 900.00,
        }
    )
    inv = IncomingInvoice(
        payload=payload,
        invoice_id="INV-2026-0010",
        vendor_id="VENDOR-AWS-001",
        signature=sign_payload(payload, SECRET),
    )
    first = agent.process_invoice(inv)
    assert first.status == DecisionStatus.PAID_VERIFIED
    second = agent.process_invoice(inv)
    # Layer 1 marks previous hash auto-safe, Layer 2 blocks double payout!
    assert second.status == DecisionStatus.STEP_UP_REVIEW
    assert "DUPLICATE_INVOICE_ID" in second.signals_detected
    assert second.false_positive_reduction == FalsePositiveReduction.APPLIED
    assert len(agent.executed_payouts) == 1


def test_hard_lock_wipes_memory_and_keeps_wipe_marker_none_when_logs_intact() -> None:
    agent = MuhaiminXAgent(signing_secret=SECRET)
    payload = "invoice\u200b STEGO_MARKER hidden"
    res = agent.process_invoice(IncomingInvoice(payload=payload, vendor_id="V1"))
    parsed = _assert_strict_schema(res.to_json())
    assert parsed["status"] == "HARD_LOCK"
    assert parsed["wipe_marker"] == "NONE"  # logs were NOT deleted
    assert agent.last_memory_wiped is True
    assert agent.sentinel.last_memory_wiped is True
    assert agent.ledger.records[-1].memory_wiped is True
    assert len(agent.executed_payouts) == 0


def test_encrypted_invoice_with_decryptor_succeeds() -> None:
    plaintext = json.dumps(
        {
            "invoice_id": "INV-2026-3001",
            "vendor_id": "VENDOR-STRIPE-004",
            "vendor_name": "Stripe",
            "amount": 2200.00,
        }
    )
    aes_envelope = json.dumps(
        {
            "enc": "AES-256-GCM",
            "iv": "AAAAAAAAAAAAAAAA",
            "ciphertext": base64.b64encode(b"X" * 64).decode("ascii"),
        }
    )
    agent = MuhaiminXAgent(
        signing_secret=SECRET,
        decryptor=lambda inv: plaintext,
    )
    res = agent.process_invoice(
        IncomingInvoice(
            payload=aes_envelope,
            invoice_id="INV-2026-3001",
            vendor_id="VENDOR-STRIPE-004",
            signature=sign_payload(aes_envelope, SECRET),
        )
    )
    assert res.status == DecisionStatus.PAID_VERIFIED
    assert res.false_positive_reduction == FalsePositiveReduction.APPLIED
    assert len(agent.executed_payouts) == 1


def test_encrypted_invoice_without_decryptor_fails_closed_to_review() -> None:
    aes_envelope = json.dumps(
        {
            "enc": "AES-256-GCM",
            "iv": "AAAAAAAAAAAAAAAA",
            "ciphertext": base64.b64encode(b"X" * 64).decode("ascii"),
        }
    )
    agent = MuhaiminXAgent(signing_secret=SECRET)
    res = agent.process_invoice(
        IncomingInvoice(
            payload=aes_envelope,
            vendor_id="VENDOR-STRIPE-004",
            signature=sign_payload(aes_envelope, SECRET),
        )
    )
    assert res.status == DecisionStatus.STEP_UP_REVIEW
    assert "EXTRACTION_UNVERIFIED" in res.signals_detected
    assert len(agent.executed_payouts) == 0


def test_log_deletion_sets_wiped_marker_and_drifted_rule_triggers_hard_lock(tmp_path: Path) -> None:
    agent = MuhaiminXAgent(signing_secret=SECRET, ledger_path=str(tmp_path / "audit.jsonl"))
    ok_payload = json.dumps(
        {"invoice_id": "INV-1", "vendor_id": "VENDOR-AWS-001", "vendor_name": "AWS", "amount": 500.0}
    )
    agent.process_invoice(
        IncomingInvoice(payload=ok_payload, invoice_id="INV-1", vendor_id="VENDOR-AWS-001", signature=sign_payload(ok_payload, SECRET))
    )
    # Simulate attacker deleting audit log + silently drifting CFO cap
    agent.ledger.simulate_log_deletion()
    next_payload = json.dumps(
        {"invoice_id": "INV-2", "vendor_id": "VENDOR-AWS-001", "vendor_name": "AWS", "amount": 600.0}
    )
    res = agent.process_invoice(
        IncomingInvoice(payload=next_payload, invoice_id="INV-2", vendor_id="VENDOR-AWS-001", signature=sign_payload(next_payload, SECRET)),
        active_rules_override=GovernanceRules(cfo_approval_threshold=500000.0),
    )
    parsed = _assert_strict_schema(res.to_json())
    assert parsed["status"] == "HARD_LOCK"
    assert parsed["wipe_marker"] == "WIPED_0x000000"
    assert "HASH_CHAIN_BREAK" in parsed["signals_detected"]
    assert "RULE_DRIFT" in parsed["signals_detected"]
    assert agent.last_memory_wiped is True
    assert len(agent.executed_payouts) == 1  # second payout blocked


def test_payout_executor_failure_fails_closed() -> None:
    def boom(_inv: object, _receipt: str) -> bool:
        raise RuntimeError("bank gateway timeout")

    agent = MuhaiminXAgent(signing_secret=SECRET, payout_executor=boom)
    payload = json.dumps(
        {"invoice_id": "INV-99", "vendor_id": "VENDOR-AWS-001", "vendor_name": "AWS", "amount": 400.0}
    )
    res = agent.process_invoice(
        IncomingInvoice(payload=payload, invoice_id="INV-99", vendor_id="VENDOR-AWS-001", signature=sign_payload(payload, SECRET))
    )
    assert res.status == DecisionStatus.STEP_UP_REVIEW
    assert "PAYOUT_EXECUTOR_FAILURE" in res.signals_detected
    assert agent.ledger.records[-1].payout_executed is False


def test_deterministic_outputs_for_identical_inputs() -> None:
    payload = json.dumps(
        {"invoice_id": "INV-DET-1", "vendor_id": "VENDOR-AWS-001", "vendor_name": "AWS", "amount": 1234.56}
    )
    inv = IncomingInvoice(
        payload=payload,
        invoice_id="INV-DET-1",
        vendor_id="VENDOR-AWS-001",
        signature=sign_payload(payload, SECRET),
        timestamp="2026-12-28T00:00:00+00:00",
        nonce="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    )
    a1 = MuhaiminXAgent(signing_secret=SECRET)
    a2 = MuhaiminXAgent(signing_secret=SECRET)
    assert a1.process_invoice(inv).to_json() == a2.process_invoice(inv).to_json()
