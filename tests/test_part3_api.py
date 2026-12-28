"""Tests for Part 3: Backend API endpoints, MFA auth, RBAC, CFO approval & notifications."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from backend.server import create_app
from muhaiminx import sign_payload


def _make_client(tmp_path: Path) -> TestClient:
    app = create_app(
        db_path=tmp_path / "api.db",
        uploads_dir=tmp_path / "uploads",
        signing_secret="test-api-hmac",
        cfo_signing_secret="test-cfo-hmac",
        seed_demo_data=True,
    )
    return TestClient(app)


def _login_with_mfa(client: TestClient, email: str, password: str) -> str:
    r1 = client.post("/auth/login", json={"email": email, "password": password})
    assert r1.status_code == 200
    body1 = r1.json()
    assert body1["mfa_required"] is True
    r2 = client.post("/auth/mfa/verify", json={"challenge_token": body1["challenge_token"], "code": body1["demo_mfa_code"]})
    assert r2.status_code == 200
    return r2.json()["access_token"]


def test_health_and_prometheus_metrics(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    h = client.get("/health")
    assert h.status_code == 200
    assert h.json()["chain_intact"] is True
    assert h.json()["wipe_marker"] == "NONE"

    m = client.get("/metrics")
    assert m.status_code == 200
    assert "muhaiminx_invoices_total 5" in m.text
    assert "muhaiminx_chain_intact 1" in m.text


def test_upload_analyze_get_invoice_and_vendor_risk(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    payload_obj = {
        "invoice_id": "INV-API-9001",
        "vendor_id": "VENDOR-AWS-001",
        "vendor_name": "Amazon Web Services",
        "amount": 1800.00,
        "currency": "USD",
    }
    up = client.post("/invoice/upload", json=payload_obj)
    assert up.status_code == 200
    assert up.json()["invoice"]["id"] == "INV-API-9001"
    assert up.json()["invoice"]["status"] == "PENDING"

    an = client.post("/agent/analyze", json={"invoice_id": "INV-API-9001", "auto_sign_if_trusted": True})
    assert an.status_code == 200
    dec = an.json()["decision"]
    assert set(dec.keys()) == {
        "status",
        "reason",
        "entropy_score",
        "signals_detected",
        "false_positive_reduction",
        "nonce",
        "sha256_receipt",
        "wipe_marker",
    }
    assert dec["status"] == "PAID_VERIFIED"
    assert dec["wipe_marker"] == "NONE"

    detail = client.get("/invoice/INV-API-9001")
    assert detail.status_code == 200
    assert len(detail.json()["anomaly_logs"]) == 1
    assert len(detail.json()["receipts"]) == 1

    # Also test multipart file upload
    file_content = json.dumps(
        {"invoice_id": "INV-API-9002", "vendor_id": "VENDOR-SHADOW-999", "amount": 500, "note": "STEGO_MARKER"}
    ).encode("utf-8")
    mup = client.post(
        "/invoice/upload",
        files={"file": ("attack.json", file_content, "application/json")},
        data={"auto_analyze": "true"},
    )
    assert mup.status_code == 200
    assert mup.json()["analysis"]["decision"]["status"] == "HARD_LOCK"

    risk = client.get("/vendor/VENDOR-SHADOW-999/risk")
    assert risk.status_code == 200
    assert risk.json()["blacklisted"] is True
    assert risk.json()["risk_tier"] == "CRITICAL"


def test_cfo_approve_rbac_and_hard_lock_guard(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    finance_token = _login_with_mfa(client, "finance@muhaiminx.io", "FinPass!2026")
    cfo_token = _login_with_mfa(client, "cfo@muhaiminx.io", "CfoPass!2026")

    # Finance role cannot approve payouts
    denied = client.post(
        "/cfo/approve",
        headers={"Authorization": f"Bearer {finance_token}"},
        json={"invoice_id": "INV-2026-1002", "decision": "APPROVED", "signature": "a" * 32},
    )
    assert denied.status_code == 403

    # Unauthenticated with forged signature is rejected
    unauth = client.post(
        "/cfo/approve",
        json={"invoice_id": "INV-2026-1002", "decision": "APPROVED", "signature": "forged-signature-1234"},
    )
    assert unauth.status_code == 401

    # HARD_LOCK invoice cannot be APPROVED
    locked_attempt = client.post(
        "/cfo/approve",
        headers={"Authorization": f"Bearer {cfo_token}"},
        json={"invoice_id": "INV-2026-1005", "decision": "APPROVED", "signature": sign_payload("INV-2026-1005:APPROVED:USR-CFO-01", "test-cfo-hmac")},
    )
    assert locked_attempt.status_code == 409

    # Valid CFO approval on STEP_UP_REVIEW invoice succeeds and records immutable receipt
    sig = sign_payload("INV-2026-1002:APPROVED:USR-CFO-01", "test-cfo-hmac")
    ok = client.post(
        "/cfo/approve",
        headers={"Authorization": f"Bearer {cfo_token}"},
        json={"invoice_id": "INV-2026-1002", "decision": "APPROVED", "signature": sig},
    )
    assert ok.status_code == 200
    assert ok.json()["hmac_verified"] is True
    assert ok.json()["decision"] == "APPROVED"

    detail = client.get("/invoice/INV-2026-1002").json()
    assert detail["invoice"]["status"] == "APPROVED"
    assert len(detail["approvals"]) == 1


def test_analytics_and_notifications_populated(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    analytics = client.get("/analytics").json()
    assert analytics["totals"]["invoices"] == 5
    assert analytics["by_status"]["HARD_LOCK"]["count"] >= 1
    assert analytics["by_status"]["STEP_UP_REVIEW"]["count"] >= 1
    assert analytics["chain_integrity"]["intact"] is True

    notifs = client.get("/notifications").json()["notifications"]
    assert len(notifs) >= 2  # alerts generated for review & hard-lock seeded invoices
