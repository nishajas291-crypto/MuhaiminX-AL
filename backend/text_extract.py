"""Invoice file text extraction helper for Part 3 backend API."""

from __future__ import annotations

import json
import re
from typing import Any


def extract_text_from_bytes(filename: str, content: bytes) -> str:
    """Extract readable invoice text from uploaded JSON, TXT, CSV, XML, or PDF-like files."""
    lower = filename.lower()
    if lower.endswith(".json"):
        return content.decode("utf-8", errors="replace")
    if lower.endswith((".txt", ".csv", ".xml", ".md", ".log")):
        return content.decode("utf-8", errors="replace")
    if lower.endswith(".pdf"):
        # Lightweight stdlib extraction of printable text fragments inside uncompressed PDF streams
        latin = content.decode("latin-1", errors="ignore")
        paren_strings = re.findall(r"\(([^()]{2,200})\)", latin)
        if paren_strings:
            return "\n".join(s.strip() for s in paren_strings if s.strip())
    # Fallback: UTF-8 decode preserving zero-width/non-ASCII markers for CryptaSentinel inspection
    return content.decode("utf-8", errors="replace")


def parse_invoice_metadata(text: str) -> dict[str, Any]:
    """Best-effort metadata preview for storing invoice row prior to agent analysis."""
    stripped = text.strip()
    if stripped.startswith("{") and stripped.endswith("}"):
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict):
                return {
                    "invoice_id": obj.get("invoice_id"),
                    "vendor_id": obj.get("vendor_id"),
                    "vendor": obj.get("vendor_name") or obj.get("vendor") or obj.get("vendor_id") or "Unknown Vendor",
                    "amount": float(obj.get("amount", 0.0) or 0.0),
                    "currency": str(obj.get("currency", "USD")).upper(),
                }
        except (json.JSONDecodeError, ValueError, TypeError):
            pass

    meta: dict[str, Any] = {"vendor": "Unknown Vendor", "amount": 0.0, "currency": "USD"}
    for line in text.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        nk = k.strip().lower().replace(" ", "_").replace("-", "_")
        val = v.strip()
        if nk in {"invoice_id", "invoice", "inv_id"}:
            meta["invoice_id"] = val
        elif nk in {"vendor_id", "supplier_id"}:
            meta["vendor_id"] = val
        elif nk in {"vendor", "vendor_name", "supplier"}:
            meta["vendor"] = val
        elif nk in {"amount", "total", "payout"}:
            m = re.search(r"([0-9][0-9,]*(?:\.[0-9]+)?)", val)
            if m:
                meta["amount"] = float(m.group(1).replace(",", ""))
        elif nk == "currency" and len(val) == 3:
            meta["currency"] = val.upper()
    return meta
