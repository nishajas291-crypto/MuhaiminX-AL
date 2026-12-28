"""Tests for Part 4: Database Schema, Immutability Triggers, Hash Chains & WIPED_0x000000."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from backend.db import MuhaiminXDatabase, hash_password, verify_password


def test_required_tables_exist(tmp_path: Path) -> None:
    db = MuhaiminXDatabase(tmp_path / "test.db")
    conn = sqlite3.connect(tmp_path / "test.db")
    tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert {"INVOICES", "ANOMALY_LOGS", "APPROVALS", "USERS", "RECEIPTS"}.issubset(tables)
    conn.close()
    db.close()


def test_scrypt_password_hashing() -> None:
    hashed = hash_password("StrongP@ss2026")
    assert hashed.startswith("scrypt$")
    assert verify_password("StrongP@ss2026", hashed) is True
    assert verify_password("WrongP@ss", hashed) is False


def test_immutable_triggers_block_update_and_delete(tmp_path: Path) -> None:
    db_file = tmp_path / "immut.db"
    db = MuhaiminXDatabase(db_file)
    db.upsert_invoice(
        invoice_id="INV-IMM-1",
        vendor="AWS",
        vendor_id="VENDOR-AWS-001",
        amount=500.0,
        file_url=None,
        status="PAID_VERIFIED",
        payload_hash="a" * 64,
    )
    db.append_anomaly_log(invoice_id="INV-IMM-1", entropy="4.1000", signals=[])
    db.append_approval(invoice_id="INV-IMM-1", cfo_id="USR-CFO-01", decision="APPROVED", signature="sig-" + "1" * 32)
    db.append_receipt(invoice_id="INV-IMM-1", sha256="b" * 64, nonce="nonce-1")

    conn = sqlite3.connect(db_file)
    for table, update_sql in (
        ("ANOMALY_LOGS", "UPDATE ANOMALY_LOGS SET entropy = '0.0'"),
        ("APPROVALS", "UPDATE APPROVALS SET decision = 'REJECTED'"),
        ("RECEIPTS", "UPDATE RECEIPTS SET sha256 = '0'"),
    ):
        with pytest.raises(sqlite3.IntegrityError, match="IMMUTABLE_LOG_VIOLATION"):
            conn.execute(update_sql)
        with pytest.raises(sqlite3.IntegrityError, match="IMMUTABLE_LOG_VIOLATION"):
            conn.execute(f"DELETE FROM {table}")
    conn.close()
    db.close()


def test_tamper_detection_records_wiped_marker(tmp_path: Path) -> None:
    db_file = tmp_path / "tamper.db"
    db = MuhaiminXDatabase(db_file)
    db.upsert_invoice(
        invoice_id="INV-T-1",
        vendor="AWS",
        vendor_id="VENDOR-AWS-001",
        amount=100.0,
        file_url=None,
        status="PAID_VERIFIED",
        payload_hash="c" * 64,
    )
    db.append_anomaly_log(invoice_id="INV-T-1", entropy="3.5000", signals=[])
    assert db.verify_hash_chains()["intact"] is True

    # Simulate privileged attacker dropping trigger to tamper row directly
    conn = sqlite3.connect(db_file)
    conn.execute("DROP TRIGGER trg_anomaly_logs_no_update")
    conn.execute("UPDATE ANOMALY_LOGS SET entropy = '9.9999'")
    conn.commit()
    conn.close()

    check = db.verify_hash_chains(record_tamper=True)
    assert check["intact"] is False
    assert check["wipe_marker"] == "WIPED_0x000000"
    assert len(check["issues"]) >= 1
    events = db.get_tamper_events()
    assert len(events) >= 1
    assert events[0]["wipe_marker"] == "WIPED_0x000000"
    db.close()
