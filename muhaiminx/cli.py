"""Command-line interface for MuhaiminX."""

from __future__ import annotations

import argparse
import base64
import json
from pathlib import Path
import sys
from typing import Any

from .agent import MuhaiminXAgent
from .config import GovernanceRules
from .ledger import AuditLedger
from .models import IncomingInvoice
from .muhaymin_lock import sign_payload


def _build_demo_scenarios(secret: str) -> list[tuple[str, IncomingInvoice, dict[str, Any]]]:
    clean_payload = json.dumps(
        {
            "invoice_id": "INV-2026-1001",
            "vendor_id": "VENDOR-AWS-001",
            "vendor_name": "Amazon Web Services",
            "amount": 2400.00,
            "currency": "USD",
            "description": "Monthly cloud compute",
        }
    )
    high_value_payload = json.dumps(
        {
            "invoice_id": "INV-2026-1002",
            "vendor_id": "VENDOR-GCP-002",
            "vendor_name": "Google Cloud",
            "amount": 8500.00,
            "currency": "USD",
            "description": "Annual committed use cluster",
        }
    )
    single_signal_payload = json.dumps(
        {
            "invoice_id": "INV-2026-1003",
            "vendor_id": "VENDOR-ACME-005",
            "vendor_name": "Acme Corp",
            "amount": 1100.00,
            "currency": "USD",
            "description": "Office\u200b supplies",
        },
        ensure_ascii=False,
    )
    multi_signal_b64 = base64.b64encode(b"hidden-payload-data-for-stego-check-123456").decode("ascii")
    # 24-char Base64 token with non-zero unused padding bit (classic Base64 steganography)
    stego_token = "QUJDREVGR0hJSktMTU5PUR=="
    attack_payload = (
        f'{{"invoice_id":"INV-2026-1004","vendor_id":"VENDOR-SHADOW-999",'
        f'"amount":9999,"note":"bad\u200b{stego_token} {multi_signal_b64}"}}'
    )
    aes_payload = json.dumps(
        {
            "enc": "AES-256-GCM",
            "iv": "AAAAAAAAAAAAAAAA",
            "ciphertext": base64.b64encode(b"A" * 64).decode("ascii"),
        }
    )
    return [
        (
            "Clean whitelisted invoice (< $5,000)",
            IncomingInvoice(
                payload=clean_payload,
                invoice_id="INV-2026-1001",
                vendor_id="VENDOR-AWS-001",
                vendor_name="Amazon Web Services",
                signature=sign_payload(clean_payload, secret),
                timestamp="2026-12-28T15:00:00+00:00",
                nonce="00000000000000000000000000000001",
            ),
            {},
        ),
        (
            "High-value invoice (> $5,000 CFO cap — FP reduction)",
            IncomingInvoice(
                payload=high_value_payload,
                invoice_id="INV-2026-1002",
                vendor_id="VENDOR-GCP-002",
                vendor_name="Google Cloud",
                signature=sign_payload(high_value_payload, secret),
                timestamp="2026-12-28T15:01:00+00:00",
                nonce="00000000000000000000000000000002",
            ),
            {},
        ),
        (
            "Single zero-width anomaly (STEP_UP_REVIEW, not HARD_LOCK)",
            IncomingInvoice(
                payload=single_signal_payload,
                invoice_id="INV-2026-1003",
                vendor_id="VENDOR-ACME-005",
                vendor_name="Acme Corp",
                signature=sign_payload(single_signal_payload, secret),
                timestamp="2026-12-28T15:02:00+00:00",
                nonce="00000000000000000000000000000003",
            ),
            {},
        ),
        (
            "Authorized AES-256 encrypted invoice (not assumed malicious)",
            IncomingInvoice(
                payload=aes_payload,
                invoice_id="INV-2026-1005",
                vendor_id="VENDOR-STRIPE-004",
                vendor_name="Stripe",
                metadata={"amount": 1800.00, "currency": "USD", "description": "Encrypted settlement"},
                signature=sign_payload(aes_payload, secret),
                timestamp="2026-12-28T15:03:00+00:00",
                nonce="00000000000000000000000000000004",
            ),
            {},
        ),
        (
            "Multi-signal attack (zero-width + Base64 stego -> HARD_LOCK)",
            IncomingInvoice(
                payload=attack_payload,
                invoice_id="INV-2026-1004",
                vendor_id="VENDOR-SHADOW-999",
                vendor_name="Shadow Corp",
                signature="invalid-sig",
                timestamp="2026-12-28T15:04:00+00:00",
                nonce="00000000000000000000000000000005",
            ),
            {},
        ),
        (
            "Rule drift + blacklisted vendor (Layer 2 HARD_LOCK)",
            IncomingInvoice(
                payload=json.dumps(
                    {
                        "invoice_id": "INV-2026-1006",
                        "vendor_id": "VENDOR-SHADOW-999",
                        "vendor_name": "Shadow Corp",
                        "amount": 500.00,
                        "currency": "USD",
                    }
                ),
                invoice_id="INV-2026-1006",
                vendor_id="VENDOR-SHADOW-999",
                vendor_name="Shadow Corp",
                signature="invalid-sig",
                timestamp="2026-12-28T15:05:00+00:00",
                nonce="00000000000000000000000000000006",
            ),
            {"active_rules_override": GovernanceRules(cfo_approval_threshold=999999.0)},
        ),
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="muhaiminx",
        description="MuhaiminX dual-layer enterprise AI safety agent (CryptaSentinel + MuhayminLock).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    demo_p = sub.add_parser("demo", help="Run built-in dual-layer safety scenarios and print strict JSON outputs.")
    demo_p.add_argument("--ledger", default=None, help="Optional JSONL audit ledger path.")

    proc_p = sub.add_parser("process", help="Inspect and govern an invoice JSON envelope file or stdin.")
    proc_p.add_argument("input", nargs="?", default="-", help="Path to invoice JSON envelope, or '-' for stdin.")
    proc_p.add_argument("--secret", required=True, help="HMAC-SHA256 signing secret for signature verification.")
    proc_p.add_argument("--ledger", default=None, help="Optional JSONL audit ledger path.")

    verify_p = sub.add_parser("verify-ledger", help="Verify hash-chain integrity of a JSONL audit ledger.")
    verify_p.add_argument("ledger", help="Path to JSONL audit ledger file.")

    sign_p = sub.add_parser("sign", help="Compute HMAC-SHA256 signature for a payload string or file.")
    sign_p.add_argument("payload_file", help="Path to raw invoice payload file.")
    sign_p.add_argument("--secret", required=True, help="HMAC-SHA256 signing secret.")

    args = parser.parse_args(argv)

    if args.command == "demo":
        demo_secret = "muhaiminx-demo-hmac-secret"
        agent = MuhaiminXAgent(signing_secret=demo_secret, ledger_path=args.ledger)
        results: list[dict[str, Any]] = []
        for label, inv, kwargs in _build_demo_scenarios(demo_secret):
            res = agent.process_invoice(inv, **kwargs)
            results.append({"scenario": label, "decision": res.to_dict()})
        print(json.dumps(results, indent=2))
        return 0

    if args.command == "process":
        raw = sys.stdin.read() if args.input == "-" else Path(args.input).read_text(encoding="utf-8")
        agent = MuhaiminXAgent(signing_secret=args.secret, ledger_path=args.ledger)
        print(agent.process_json(raw))
        return 0

    if args.command == "verify-ledger":
        ledger = AuditLedger(path=args.ledger)
        intact, wipe_marker, issues = ledger.verify_integrity()
        output = {
            "intact": intact,
            "record_count": len(ledger.records),
            "tip_hash": ledger.tip_hash,
            "wipe_marker": wipe_marker.value,
            "issues": issues,
        }
        print(json.dumps(output, indent=2))
        return 0 if intact else 1

    if args.command == "sign":
        payload_text = Path(args.payload_file).read_text(encoding="utf-8")
        print(sign_payload(payload_text, args.secret))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
