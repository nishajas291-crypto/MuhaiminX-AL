"""Tests for AuditLedger hash-chaining, tamper detection, and WIPED_0x000000 marker."""

from __future__ import annotations

import json
from pathlib import Path

from muhaiminx import AuditLedger, WipeMarker


def test_ledger_hash_chain_intact(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    ledger = AuditLedger(path=path)
    r1 = ledger.append(
        timestamp="2026-12-28T10:00:00+00:00",
        nonce="n1",
        invoice_id="INV-1",
        status="PAID_VERIFIED",
        reason="ok",
        entropy_score="3.5000",
        signals_detected=[],
        false_positive_reduction="NOT_APPLIED",
        wipe_marker=WipeMarker.NONE,
        payout_executed=True,
    )
    r2 = ledger.append(
        timestamp="2026-12-28T10:01:00+00:00",
        nonce="n2",
        invoice_id="INV-2",
        status="STEP_UP_REVIEW",
        reason="cfo",
        entropy_score="3.6000",
        signals_detected=["CFO_CAP_EXCEEDED"],
        false_positive_reduction="APPLIED",
        wipe_marker=WipeMarker.NONE,
        payout_executed=False,
    )
    assert r2.prev_hash == r1.entry_hash
    intact, wipe_marker, issues = ledger.verify_integrity()
    assert intact is True
    assert wipe_marker == WipeMarker.NONE
    assert issues == []

    # Reload from disk and verify continuity
    reloaded = AuditLedger(path=path)
    intact2, wipe2, issues2 = reloaded.verify_integrity()
    assert intact2 is True
    assert wipe2 == WipeMarker.NONE
    assert issues2 == []


def test_ledger_detects_disk_tampering(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    ledger = AuditLedger(path=path)
    ledger.append(
        timestamp="2026-12-28T10:00:00+00:00",
        nonce="n1",
        invoice_id="INV-1",
        status="PAID_VERIFIED",
        reason="ok",
        entropy_score="3.5000",
        signals_detected=[],
        false_positive_reduction="NOT_APPLIED",
        wipe_marker=WipeMarker.NONE,
        payout_executed=True,
        amount=100.0,
    )
    # Tamper amount directly in JSONL file
    record = json.loads(path.read_text(encoding="utf-8").strip())
    record["amount"] = 999999.0
    path.write_text(json.dumps(record) + "\n", encoding="utf-8")

    intact, wipe_marker, issues = ledger.verify_integrity()
    assert intact is False
    assert wipe_marker == WipeMarker.NONE  # tampered, not deleted
    assert len(issues) >= 1


def test_ledger_detects_log_deletion_and_sets_wipe_marker(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    ledger = AuditLedger(path=path)
    ledger.append(
        timestamp="2026-12-28T10:00:00+00:00",
        nonce="n1",
        invoice_id="INV-1",
        status="PAID_VERIFIED",
        reason="ok",
        entropy_score="3.5000",
        signals_detected=[],
        false_positive_reduction="NOT_APPLIED",
        wipe_marker=WipeMarker.NONE,
        payout_executed=True,
    )
    removed = ledger.simulate_log_deletion()
    assert removed == 1
    assert not path.exists()

    intact, wipe_marker, issues = ledger.verify_integrity()
    assert intact is False
    assert wipe_marker == WipeMarker.WIPED
    assert wipe_marker.value == "WIPED_0x000000"
    assert any("deleted" in issue for issue in issues)
