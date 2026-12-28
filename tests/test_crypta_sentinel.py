"""Tests for Layer 1: CryptaSentinel."""

from __future__ import annotations

import base64
import json

from muhaiminx import (
    CryptaSentinel,
    DecisionStatus,
    FalsePositiveReduction,
    IncomingInvoice,
    SentinelConfig,
    shannon_entropy,
)


def test_clean_plain_invoice_passes() -> None:
    sentinel = CryptaSentinel()
    payload = json.dumps(
        {
            "invoice_id": "INV-2026-1001",
            "vendor_id": "VENDOR-AWS-001",
            "vendor_name": "Amazon Web Services",
            "amount": 1200.0,
        }
    )
    report = sentinel.inspect(IncomingInvoice(payload=payload, invoice_id="INV-2026-1001", vendor_id="VENDOR-AWS-001"))
    assert report.recommended_status == DecisionStatus.PAID_VERIFIED
    assert report.signals_detected == ()
    assert report.matched_safe_whitelist is True
    assert report.matched_safe_vendor_pattern is True
    assert report.false_positive_reduction == FalsePositiveReduction.APPLIED
    assert report.memory_wiped is False


def test_aes256_ciphertext_not_assumed_malicious() -> None:
    sentinel = CryptaSentinel()
    envelope = json.dumps(
        {
            "enc": "AES-256-GCM",
            "iv": "AAAAAAAAAAAAAAAA",
            "ciphertext": base64.b64encode(bytes(range(64))).decode("ascii"),
        }
    )
    report = sentinel.inspect(IncomingInvoice(payload=envelope, vendor_id="VENDOR-STRIPE-004"))
    assert report.aes256_detected is True
    assert report.recommended_status == DecisionStatus.PAID_VERIFIED
    assert report.signals_detected == ()
    assert report.false_positive_reduction == FalsePositiveReduction.APPLIED


def test_openssl_aes_prefix_detected() -> None:
    sentinel = CryptaSentinel()
    # "Salted__" + 24 bytes -> valid AES-256 OpenSSL format
    raw = b"Salted__" + bytes(range(24))
    payload = base64.b64encode(raw).decode("ascii")
    report = sentinel.inspect(IncomingInvoice(payload=payload, vendor_id="VENDOR-AWS-001"))
    assert report.aes256_detected is True
    assert "AES_256_OPENSSL_SALTED" in report.informational_flags
    assert report.recommended_status == DecisionStatus.PAID_VERIFIED


def test_never_block_on_entropy_alone() -> None:
    config = SentinelConfig(entropy_threshold=3.0, safe_vendor_entropy_threshold=3.5)
    sentinel = CryptaSentinel(config)
    payload = "The quick brown fox jumps over 1234567890 lazy dogs! @#$%^&*()"
    assert shannon_entropy(payload.encode("utf-8")) >= 3.0
    report = sentinel.inspect(IncomingInvoice(payload=payload, vendor_id="VENDOR-NEW-888"))
    assert report.signals_detected == ("HIGH_ENTROPY",)
    assert report.recommended_status == DecisionStatus.STEP_UP_REVIEW
    assert report.false_positive_reduction == FalsePositiveReduction.APPLIED
    assert report.memory_wiped is False


def test_never_block_on_single_encoding_anomaly_alone() -> None:
    sentinel = CryptaSentinel()
    payload = "invoice: INV-100\nvendor: Acme\namount: 500\nnote: %252e%252e"
    report = sentinel.inspect(IncomingInvoice(payload=payload))
    assert report.signals_detected == ("ANOMALOUS_ENCODING",)
    assert report.recommended_status == DecisionStatus.STEP_UP_REVIEW
    assert report.false_positive_reduction == FalsePositiveReduction.APPLIED


def test_single_zero_width_char_is_step_up_review() -> None:
    sentinel = CryptaSentinel()
    payload = '{"invoice_id":"INV-1","vendor_id":"V1","amount":100,"note":"pay\u200bnow"}'
    report = sentinel.inspect(IncomingInvoice(payload=payload))
    assert report.signals_detected == ("ZERO_WIDTH_CHARS",)
    assert report.recommended_status == DecisionStatus.STEP_UP_REVIEW
    assert report.false_positive_reduction == FalsePositiveReduction.APPLIED


def test_base64_stego_nonzero_padding_bits_detected() -> None:
    sentinel = CryptaSentinel()
    # 'R' is index 17 (010001); for single '=' padding, lower 2 bits must be 0
    bad_b64 = "QUJDREVGR0hJSktMTU5P" + "UR=="
    # Use a 20-char token ending in '==' where 3rd-from-last char has non-zero lower 4 bits
    payload = f"note: {bad_b64}"
    report = sentinel.inspect(IncomingInvoice(payload=payload))
    assert "BASE64_STEGANOGRAPHY" in report.signals_detected
    assert report.recommended_status == DecisionStatus.STEP_UP_REVIEW


def test_two_signals_trigger_hard_lock_and_wipe_memory() -> None:
    sentinel = CryptaSentinel()
    stego_b64 = "YWJjZGVmZ2hpamtsbW5vR=="
    # Zero-width + Base64 steganography (2 agreeing signals)
    payload = f"invoice\u200b id: 99\nblob: {stego_b64}"
    report = sentinel.inspect(IncomingInvoice(payload=payload))
    assert len(report.signals_detected) >= 2
    assert report.recommended_status == DecisionStatus.HARD_LOCK
    assert report.memory_wiped is True
    assert sentinel.last_memory_wiped is True


def test_forbidden_stego_marker_triggers_hard_lock_even_if_whitelisted() -> None:
    sentinel = CryptaSentinel()
    payload = '{"invoice_id":"INV-2026-1001","vendor_id":"VENDOR-AWS-001","note":"STEGO_MARKER"}'
    report = sentinel.inspect(IncomingInvoice(payload=payload, vendor_id="VENDOR-AWS-001", invoice_id="INV-2026-1001"))
    assert report.forbidden_marker_found is True
    assert "FORBIDDEN_STEGO_MARKER" in report.signals_detected
    assert report.recommended_status == DecisionStatus.HARD_LOCK
    assert report.memory_wiped is True


def test_safe_vendor_pattern_lowers_entropy_sensitivity() -> None:
    config = SentinelConfig(entropy_threshold=4.2, safe_vendor_entropy_threshold=5.8)
    sentinel = CryptaSentinel(config)
    payload = json.dumps(
        {
            "invoice_id": "INV-2026-2001",
            "vendor_id": "VENDOR-AZURE-003",
            "vendor_name": "Microsoft Azure Cloud Services",
            "amount": 3250.75,
            "memo": "Q4 Compute, Storage, Networking, AI Inference",
        }
    )
    ent = shannon_entropy(payload.encode("utf-8"))
    assert 4.2 <= ent < 5.8
    report = sentinel.inspect(IncomingInvoice(payload=payload, vendor_id="VENDOR-AZURE-003", invoice_id="INV-2026-2001"))
    assert report.recommended_status == DecisionStatus.PAID_VERIFIED
    assert report.signals_detected == ()
    assert report.false_positive_reduction == FalsePositiveReduction.APPLIED


def test_previous_hash_match_is_auto_safe() -> None:
    sentinel = CryptaSentinel()
    payload = "invoice: INV-9\nnote: pay\u200bnow"
    first = sentinel.inspect(IncomingInvoice(payload=payload))
    assert first.recommended_status == DecisionStatus.STEP_UP_REVIEW
    second = sentinel.inspect(
        IncomingInvoice(payload=payload),
        previous_safe_hashes=frozenset({first.payload_sha256}),
    )
    assert second.matched_previous_hash is True
    assert second.recommended_status == DecisionStatus.PAID_VERIFIED
    assert second.signals_detected == ()
    assert second.false_positive_reduction == FalsePositiveReduction.APPLIED


def test_homoglyph_mixed_script_detected() -> None:
    sentinel = CryptaSentinel()
    # Cyrillic 'а' (\u0430) inside Latin vendor name
    payload = '{"invoice_id":"INV-55","vendor_id":"V1","vendor_name":"Аcme Corp","amount":100}'
    report = sentinel.inspect(IncomingInvoice(payload=payload, vendor_name="Аcme Corp"))
    assert "ANOMALOUS_ENCODING" in report.signals_detected
    assert report.recommended_status == DecisionStatus.STEP_UP_REVIEW
