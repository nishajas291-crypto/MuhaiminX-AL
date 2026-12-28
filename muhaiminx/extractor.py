"""Deterministic invoice detail extraction with optional decryption hook."""

from __future__ import annotations

import json
import math
import re
from typing import Callable

from .models import ExtractedInvoice, IncomingInvoice


class ExtractionError(ValueError):
    """Raised when invoice details cannot be safely extracted."""


_KV_AMOUNT_RE = re.compile(r"^\s*\$?\s*([0-9][0-9,]*(?:\.[0-9]+)?)\s*([A-Za-z]{3})?\s*$")


def _parse_amount(raw: object) -> tuple[float, str]:
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        val = float(raw)
        if not math.isfinite(val) or val < 0:
            raise ExtractionError(f"Invalid invoice amount: {raw!r}")
        return (val, "USD")
    if isinstance(raw, str):
        match = _KV_AMOUNT_RE.match(raw)
        if match:
            val = float(match.group(1).replace(",", ""))
            cur = (match.group(2) or "USD").upper()
            if not math.isfinite(val) or val < 0:
                raise ExtractionError(f"Invalid invoice amount: {raw!r}")
            return (val, cur)
    raise ExtractionError(f"Unable to parse invoice amount: {raw!r}")


def _extract_from_dict(data: dict[str, object], envelope: IncomingInvoice) -> ExtractedInvoice:
    raw_amount = data.get("amount", data.get("total", data.get("payout_amount")))
    if raw_amount is None:
        raise ExtractionError("Missing required 'amount' field in invoice payload")

    amount, parsed_currency = _parse_amount(raw_amount)
    currency = str(data.get("currency") or parsed_currency or "USD").upper()
    invoice_id = str(data.get("invoice_id") or envelope.invoice_id or "").strip()
    vendor_id = str(data.get("vendor_id") or envelope.vendor_id or "").strip()
    vendor_name = str(data.get("vendor_name") or data.get("vendor") or envelope.vendor_name or "").strip()
    description = str(data.get("description") or data.get("memo") or "").strip()

    if not invoice_id:
        raise ExtractionError("Missing required 'invoice_id' field in invoice payload")
    if not vendor_id:
        raise ExtractionError("Missing required 'vendor_id' field in invoice payload")
    if not vendor_name:
        vendor_name = vendor_id

    return ExtractedInvoice(
        invoice_id=invoice_id,
        vendor_id=vendor_id,
        vendor_name=vendor_name,
        amount=amount,
        currency=currency,
        description=description,
        raw_fields={k: v for k, v in data.items()},
    )


def _extract_from_kv_text(text: str, envelope: IncomingInvoice) -> ExtractedInvoice:
    fields: dict[str, object] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        norm_key = key.strip().lower().replace(" ", "_").replace("-", "_")
        fields[norm_key] = value.strip()

    mapping = {
        "invoice": "invoice_id",
        "inv_id": "invoice_id",
        "vendor": "vendor_name",
        "supplier": "vendor_name",
        "supplier_id": "vendor_id",
        "total": "amount",
        "payout": "amount",
        "memo": "description",
    }
    normalized: dict[str, object] = {}
    for k, v in fields.items():
        normalized[mapping.get(k, k)] = v

    if "amount" not in normalized:
        raise ExtractionError("Could not extract structured invoice fields from text payload")

    return _extract_from_dict(normalized, envelope)


class InvoiceExtractor:
    """Extracts structured invoice fields safely, with optional authorized AES decryptor."""

    def __init__(self, decryptor: Callable[[IncomingInvoice], str] | None = None) -> None:
        self.decryptor = decryptor

    def extract(self, invoice: IncomingInvoice, *, aes256_detected: bool) -> ExtractedInvoice:
        """Extract invoice fields from plaintext or authorized decrypted payload."""
        raw_text = invoice.payload

        if aes256_detected:
            if self.decryptor is not None:
                raw_text = self.decryptor(invoice)
            else:
                # Never fabricate plaintext from ciphertext; allow metadata only if explicitly complete
                if (
                    invoice.invoice_id
                    and invoice.vendor_id
                    and "amount" in invoice.metadata
                ):
                    return _extract_from_dict(
                        {
                            "invoice_id": invoice.invoice_id,
                            "vendor_id": invoice.vendor_id,
                            "vendor_name": invoice.vendor_name or invoice.vendor_id,
                            "amount": invoice.metadata["amount"],
                            "currency": invoice.metadata.get("currency", "USD"),
                            "description": invoice.metadata.get("description", "encrypted-envelope"),
                        },
                        invoice,
                    )
                raise ExtractionError("AES-256 encrypted payload requires an authorized decryptor")

        stripped = raw_text.strip()
        if stripped.startswith("{") and stripped.endswith("}"):
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ExtractionError(f"Malformed JSON invoice payload: {exc}") from exc
            if not isinstance(parsed, dict):
                raise ExtractionError("JSON invoice payload must be an object")
            return _extract_from_dict(parsed, invoice)

        return _extract_from_kv_text(raw_text, invoice)
