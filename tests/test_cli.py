"""Tests for the MuhaiminX CLI."""

from __future__ import annotations

import json
from pathlib import Path

from muhaiminx.cli import main
from muhaiminx.muhaymin_lock import sign_payload


def test_cli_demo_runs_and_emits_strict_json(capsys: object, tmp_path: Path) -> None:
    ledger = tmp_path / "demo.jsonl"
    code = main(["demo", "--ledger", str(ledger)])
    assert code == 0
    captured = capsys.readouterr()  # type: ignore[attr-defined]
    results = json.loads(captured.out)
    assert len(results) == 6
    statuses = [item["decision"]["status"] for item in results]
    assert statuses == [
        "PAID_VERIFIED",
        "STEP_UP_REVIEW",
        "STEP_UP_REVIEW",
        "PAID_VERIFIED",
        "HARD_LOCK",
        "HARD_LOCK",
    ]
    assert ledger.exists()

    verify_code = main(["verify-ledger", str(ledger)])
    assert verify_code == 0


def test_cli_process_and_sign(capsys: object, tmp_path: Path) -> None:
    secret = "cli-secret"
    payload = json.dumps(
        {"invoice_id": "INV-CLI-1", "vendor_id": "VENDOR-AWS-001", "vendor_name": "AWS", "amount": 500.0}
    )
    payload_file = tmp_path / "payload.json"
    payload_file.write_text(payload, encoding="utf-8")

    assert main(["sign", str(payload_file), "--secret", secret]) == 0
    sig = capsys.readouterr().out.strip()  # type: ignore[attr-defined]

    envelope_file = tmp_path / "envelope.json"
    envelope_file.write_text(
        json.dumps(
            {
                "payload": payload,
                "invoice_id": "INV-CLI-1",
                "vendor_id": "VENDOR-AWS-001",
                "signature": sig,
                "timestamp": "2026-12-28T14:00:00+00:00",
                "nonce": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            }
        ),
        encoding="utf-8",
    )
    assert main(["process", str(envelope_file), "--secret", secret]) == 0
    decision = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert decision["status"] == "PAID_VERIFIED"
    assert decision["wipe_marker"] == "NONE"
