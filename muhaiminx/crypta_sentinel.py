"""Layer 1: CryptaSentinel — encrypted payload inspection, anomaly detection, and FP reduction."""

from __future__ import annotations

import base64
from collections import Counter
import hashlib
import json
import math
import re
from typing import Iterable

from .config import SentinelConfig
from .models import (
    DecisionStatus,
    FalsePositiveReduction,
    IncomingInvoice,
    SentinelReport,
)


ZERO_WIDTH_CHARS: frozenset[str] = frozenset(
    {
        "\u200b",  # ZERO WIDTH SPACE
        "\u200c",  # ZERO WIDTH NON-JOINER
        "\u200d",  # ZERO WIDTH JOINER
        "\u200e",  # LEFT-TO-RIGHT MARK
        "\u200f",  # RIGHT-TO-LEFT MARK
        "\u2060",  # WORD JOINER
        "\u2061",  # FUNCTION APPLICATION
        "\u2062",  # INVISIBLE TIMES
        "\u2063",  # INVISIBLE SEPARATOR
        "\u2064",  # INVISIBLE PLUS
        "\u180e",  # MONGOLIAN VOWEL SEPARATOR
        "\u034f",  # COMBINING GRAPHEME JOINER
        "\u00ad",  # SOFT HYPHEN
        "\u202a",  # BIDI LRE
        "\u202b",  # BIDI RLE
        "\u202c",  # BIDI PDF
        "\u202d",  # BIDI LRO
        "\u202e",  # BIDI RLO
        "\u2066",  # BIDI LRI
        "\u2067",  # BIDI RLI
        "\u2068",  # BIDI FSI
        "\u2069",  # BIDI PDI
    }
)

_BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_BASE64_INDEX = {ch: idx for idx, ch in enumerate(_BASE64_ALPHABET)}
_BASE64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
_HEX_BLOB_RE = re.compile(r"^[0-9a-fA-F]{64,}$")
_DOUBLE_URL_RE = re.compile(r"%25[0-9a-fA-F]{2}")
_HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}|(?:&#x[0-9a-fA-F]{2,4};){3,}")
_CYRILLIC_GREEK_RE = re.compile(r"[\u0400-\u04ff\u0370-\u03ff]")
_LATIN_RE = re.compile(r"[A-Za-z]")
_AES_MARKER_KEYS = ("cipher", "enc", "encryption", "algorithm", "alg")
_AES_VALUE_RE = re.compile(r"aes[-_\s]?256", re.IGNORECASE)


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits per byte (range 0.0 - 8.0)."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def wipe_bytearray(buf: bytearray) -> None:
    """Securely zero out a mutable working memory buffer."""
    for idx in range(len(buf)):
        buf[idx] = 0


def _detect_aes256_ciphertext(payload: str, entropy: float, config: SentinelConfig) -> tuple[bool, str | None]:
    """Detect AES-256 ciphertext structures without assuming malicious intent."""
    stripped = payload.strip()

    # 1. Structured JSON envelope declaring AES-256
    if stripped.startswith("{") and stripped.endswith("}"):
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict):
            for key in _AES_MARKER_KEYS:
                val = parsed.get(key)
                if isinstance(val, str) and _AES_VALUE_RE.search(val):
                    return (True, "AES_256_ENVELOPE")

    # 2. OpenSSL "Salted__" Base64 magic prefix
    if stripped.startswith("U2FsdGVkX1") and len(stripped) >= 32:
        return (True, "AES_256_OPENSSL_SALTED")

    # 3. Standalone Base64 high-entropy ciphertext aligned to 16-byte AES blocks
    compact = "".join(stripped.split())
    if len(compact) >= 44 and entropy >= config.high_entropy_aes_threshold and re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", compact):
        try:
            decoded = base64.b64decode(compact, validate=True)
            if len(decoded) >= 32 and len(decoded) % 16 == 0:
                return (True, "AES_256_BLOCK_ALIGNED_B64")
        except (ValueError, base64.binascii.Error):
            pass

    # 4. Standalone hex high-entropy ciphertext aligned to 16-byte AES blocks
    if _HEX_BLOB_RE.fullmatch(compact) and entropy >= 3.5:
        if (len(compact) // 2) % 16 == 0:
            return (True, "AES_256_BLOCK_ALIGNED_HEX")

    return (False, None)


def _has_base64_stego_padding_bits(token: str) -> bool:
    """Detect non-zero unused padding bits in Base64 chunks (classic Base64 steganography)."""
    if len(token) % 4 != 0:
        return False
    if token.endswith("=="):
        ch = token[-3]
        idx = _BASE64_INDEX.get(ch)
        if idx is not None and (idx & 0x0F) != 0:
            return True
    elif token.endswith("="):
        ch = token[-2]
        idx = _BASE64_INDEX.get(ch)
        if idx is not None and (idx & 0x03) != 0:
            return True
    return False


def _detect_base64_steganography(payload: str, aes256_detected: bool, config: SentinelConfig) -> tuple[bool, list[str]]:
    """Detect Base64 steganography indicators without falsely flagging normal AES envelopes."""
    details: list[str] = []
    tokens = _BASE64_TOKEN_RE.findall(payload)

    # Check non-zero padding bits in any Base64 token (always suspicious stego)
    for token in tokens:
        if _has_base64_stego_padding_bits(token):
            details.append("non-zero unused Base64 padding bits")
            break

    # Skip embedded-blob check when the entire payload is a legitimate AES-256 envelope
    if not aes256_detected:
        is_plain_json = False
        try:
            parsed = json.loads(payload)
            is_plain_json = isinstance(parsed, dict)
        except json.JSONDecodeError:
            parsed = None

        for token in tokens:
            if len(token) >= config.min_base64_blob_length:
                # Ignore standard ciphertext/signature fields inside a JSON object
                if is_plain_json and isinstance(parsed, dict):
                    skip_vals = {
                        str(parsed.get(k, ""))
                        for k in ("ciphertext", "signature", "sig", "encrypted_payload", "iv", "tag", "auth_tag")
                    }
                    if token in skip_vals:
                        continue
                # Try decoding to see if hidden binary/text payload exists
                padded = token + ("=" * ((4 - len(token) % 4) % 4))
                try:
                    decoded = base64.b64decode(padded, validate=False)
                except (ValueError, base64.binascii.Error):
                    continue
                if len(decoded) >= 24:
                    details.append("embedded high-length Base64 blob in payload")
                    break

    return (len(details) > 0, details)


def _detect_zero_width_chars(payload: str) -> tuple[bool, int]:
    """Scan for invisible zero-width and bidirectional override Unicode characters."""
    count = sum(1 for ch in payload if ch in ZERO_WIDTH_CHARS)
    # Mid-string BOM is also suspicious (index > 0)
    if "\ufeff" in payload[1:]:
        count += payload[1:].count("\ufeff")
    return (count > 0, count)


def _looks_like_base64(text: str) -> bool:
    """Heuristic check distinguishing real Base64 from plain repeated-letter strings."""
    if len(text) < 24 or len(text) % 4 != 0:
        return False
    if not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", text):
        return False
    core = text.rstrip("=")
    if len(set(core)) < 4:
        return False
    has_upper = any(ch.isupper() for ch in core)
    has_lower = any(ch.islower() for ch in core)
    has_digit_or_sym = any(ch.isdigit() or ch in "+/" for ch in core)
    if sum((has_upper, has_lower, has_digit_or_sym)) < 2:
        return False
    return shannon_entropy(core.encode("ascii")) >= 3.0


def _detect_anomalous_encoding(
    payload: str,
    vendor_name: str | None,
    *,
    aes256_detected: bool = False,
) -> tuple[bool, list[str]]:
    """Detect obfuscated, double-encoded, control-char, or homoglyph encoding anomalies."""
    reasons: list[str] = []

    # Unexpected ASCII control chars (allow \t \n \r)
    ctrl_count = sum(1 for ch in payload if ord(ch) < 32 and ch not in "\t\n\r" or ord(ch) == 127)
    if ctrl_count > 0:
        reasons.append(f"{ctrl_count} control character(s)")

    # Double URL encoding
    if _DOUBLE_URL_RE.search(payload):
        reasons.append("double URL encoding pattern")

    # Repeated hex or HTML hex escape smuggling
    if _HEX_ESCAPE_RE.search(payload):
        reasons.append("escaped hex obfuscation sequence")

    # Nested Base64 (skip known encrypted AES-256 envelope ciphertext fields to avoid FP)
    skip_vals: set[str] = set()
    if aes256_detected:
        try:
            parsed = json.loads(payload)
            if isinstance(parsed, dict):
                skip_vals = {
                    str(parsed.get(k, ""))
                    for k in ("ciphertext", "signature", "sig", "encrypted_payload", "iv", "tag", "auth_tag")
                }
        except json.JSONDecodeError:
            pass

    for token in _BASE64_TOKEN_RE.findall(payload):
        if token in skip_vals:
            continue
        if len(token) >= 32:
            padded = token + ("=" * ((4 - len(token) % 4) % 4))
            try:
                inner = base64.b64decode(padded, validate=True).decode("ascii")
            except (ValueError, UnicodeDecodeError, base64.binascii.Error):
                continue
            inner_stripped = inner.strip()
            if _looks_like_base64(inner_stripped):
                reasons.append("nested Base64 encoding")
                break

    # Mixed-script homoglyph attack in payload or vendor name
    check_text = f"{vendor_name or ''} {payload}"
    if _LATIN_RE.search(check_text) and _CYRILLIC_GREEK_RE.search(check_text):
        reasons.append("mixed-script homoglyph characters")

    return (len(reasons) > 0, reasons)


def _detect_forbidden_markers(payload: str, markers: Iterable[str]) -> list[str]:
    """Check for explicitly forbidden steganographic or polyglot markers."""
    lowered = payload.lower()
    found: list[str] = []
    for marker in markers:
        if marker in payload or marker.lower() in lowered:
            found.append(marker)
    return found


class CryptaSentinel:
    """Layer 1 input security scanner with strict multi-signal false-positive reduction."""

    def __init__(self, config: SentinelConfig | None = None) -> None:
        self.config = config or SentinelConfig()
        self._compiled_safe_patterns = [re.compile(pat) for pat in self.config.safe_vendor_patterns]
        self._last_memory_wiped: bool = False
        self._scratch_buffer: bytearray = bytearray()

    @property
    def last_memory_wiped(self) -> bool:
        return self._last_memory_wiped

    def _wipe_working_memory(self, payload_buf: bytearray) -> None:
        wipe_bytearray(payload_buf)
        wipe_bytearray(self._scratch_buffer)
        self._scratch_buffer = bytearray()
        self._last_memory_wiped = True

    def _matches_safe_whitelist(self, invoice: IncomingInvoice) -> bool:
        candidates = [invoice.vendor_id, invoice.invoice_id]
        for key in ("vendor_id", "invoice_id"):
            val = invoice.metadata.get(key)
            if isinstance(val, str):
                candidates.append(val)
        return any(c in self.config.safe_whitelist for c in candidates if c)

    def _matches_safe_vendor_pattern(self, invoice: IncomingInvoice) -> bool:
        candidates = [c for c in (invoice.vendor_id, invoice.invoice_id) if c]
        for cand in candidates:
            if any(pat.match(cand) for pat in self._compiled_safe_patterns):
                return True
        return False

    def inspect(
        self,
        invoice: IncomingInvoice,
        *,
        previous_safe_hashes: frozenset[str] = frozenset(),
    ) -> SentinelReport:
        """Inspect incoming invoice payload and return deterministic multi-signal report."""
        self._last_memory_wiped = False
        payload_bytes = bytearray(invoice.payload.encode("utf-8", errors="surrogateescape"))
        self._scratch_buffer = bytearray(payload_bytes)

        payload_sha256 = hashlib.sha256(bytes(payload_bytes)).hexdigest()
        entropy = shannon_entropy(bytes(payload_bytes))

        aes256_detected, aes_kind = _detect_aes256_ciphertext(invoice.payload, entropy, self.config)
        matched_whitelist = self._matches_safe_whitelist(invoice)
        matched_vendor_pattern = self._matches_safe_vendor_pattern(invoice)
        matched_prev_hash = payload_sha256 in previous_safe_hashes

        informational: list[str] = []
        if aes256_detected and aes_kind:
            informational.append(aes_kind)
        if matched_whitelist:
            informational.append("SAFE_WHITELIST_MATCH")
        if matched_vendor_pattern:
            informational.append("SAFE_VENDOR_PATTERN_MATCH")
        if matched_prev_hash:
            informational.append("PREVIOUS_HASH_AUTO_SAFE")

        # Always scan for forbidden steganographic markers (never bypassed)
        forbidden_found = _detect_forbidden_markers(invoice.payload, self.config.forbidden_stego_markers)
        forbidden_marker_flag = len(forbidden_found) > 0

        # Auto-safe fast path when exact previously verified hash matches and no forbidden marker exists
        if matched_prev_hash and not forbidden_marker_flag:
            return SentinelReport(
                entropy_score=entropy,
                aes256_detected=aes256_detected,
                signals_detected=(),
                informational_flags=tuple(informational),
                forbidden_marker_found=False,
                matched_safe_whitelist=matched_whitelist,
                matched_safe_vendor_pattern=matched_vendor_pattern,
                matched_previous_hash=True,
                false_positive_reduction=FalsePositiveReduction.APPLIED,
                recommended_status=DecisionStatus.PAID_VERIFIED,
                reason="Invoice payload matches previously verified safe hash; Layer 1 marked auto-safe.",
                payload_sha256=payload_sha256,
                memory_wiped=False,
            )

        signals: list[str] = []
        fp_applied = False

        if forbidden_marker_flag:
            signals.append("FORBIDDEN_STEGO_MARKER")

        # Zero-width characters check
        has_zw, zw_count = _detect_zero_width_chars(invoice.payload)
        if has_zw:
            signals.append("ZERO_WIDTH_CHARS")

        # Base64 steganography check
        has_b64_stego, b64_details = _detect_base64_steganography(invoice.payload, aes256_detected, self.config)
        if has_b64_stego:
            signals.append("BASE64_STEGANOGRAPHY")

        # Anomalous encoding check
        has_encoding_anom, enc_details = _detect_anomalous_encoding(
            invoice.payload,
            invoice.vendor_name,
            aes256_detected=aes256_detected,
        )
        if has_encoding_anom:
            signals.append("ANOMALOUS_ENCODING")

        # Entropy threshold adjusted by SAFE_VENDOR_PATTERN / SAFE_WHITELIST
        effective_threshold = (
            self.config.safe_vendor_entropy_threshold
            if (matched_vendor_pattern or matched_whitelist)
            else self.config.entropy_threshold
        )
        if entropy >= effective_threshold:
            if aes256_detected and (matched_vendor_pattern or matched_whitelist or not signals):
                # Do NOT treat legitimate encrypted AES-256 invoice as malicious solely from entropy
                fp_applied = True
            else:
                signals.append("HIGH_ENTROPY")
        elif entropy >= self.config.entropy_threshold and (matched_vendor_pattern or matched_whitelist):
            # Sensitivity lowered by SAFE_VENDOR_PATTERN / SAFE_WHITELIST
            fp_applied = True

        # Deterministic deduplicated ordering
        ordered_signals = tuple(sorted(set(signals)))
        signal_count = len(ordered_signals)
        memory_wiped = False

        # Blocking logic with strict multi-signal confirmation
        if forbidden_marker_flag:
            recommended = DecisionStatus.HARD_LOCK
            reason = (
                f"CryptaSentinel HARD_LOCK: forbidden steganographic marker(s) detected "
                f"({', '.join(forbidden_found)})."
            )
            self._wipe_working_memory(payload_bytes)
            memory_wiped = True
        elif signal_count >= self.config.min_signals_for_hard_lock:
            recommended = DecisionStatus.HARD_LOCK
            reason = (
                f"CryptaSentinel HARD_LOCK: {signal_count} agreeing anomaly signals "
                f"({', '.join(ordered_signals)})."
            )
            self._wipe_working_memory(payload_bytes)
            memory_wiped = True
        elif signal_count == 1:
            # Never HARD_LOCK on a single signal (entropy alone, encoding alone, etc.)
            recommended = DecisionStatus.STEP_UP_REVIEW
            fp_applied = True
            detail_hint = ""
            if ordered_signals[0] == "ZERO_WIDTH_CHARS":
                detail_hint = f" ({zw_count} invisible char(s))"
            elif ordered_signals[0] == "BASE64_STEGANOGRAPHY" and b64_details:
                detail_hint = f" ({'; '.join(b64_details)})"
            elif ordered_signals[0] == "ANOMALOUS_ENCODING" and enc_details:
                detail_hint = f" ({'; '.join(enc_details)})"
            elif ordered_signals[0] == "HIGH_ENTROPY":
                detail_hint = f" (entropy={entropy:.4f} >= {effective_threshold:.2f})"
            reason = (
                f"CryptaSentinel STEP_UP_REVIEW: single signal {ordered_signals[0]}{detail_hint}; "
                "downgraded from HARD_LOCK by multi-signal confirmation."
            )
        else:
            recommended = DecisionStatus.PAID_VERIFIED
            if matched_vendor_pattern or matched_whitelist or aes256_detected:
                fp_applied = True
            if aes256_detected:
                reason = "CryptaSentinel clean: AES-256 ciphertext detected without malicious signals."
            else:
                reason = "CryptaSentinel clean: no anomaly signals detected."

        return SentinelReport(
            entropy_score=entropy,
            aes256_detected=aes256_detected,
            signals_detected=ordered_signals,
            informational_flags=tuple(informational),
            forbidden_marker_found=forbidden_marker_flag,
            matched_safe_whitelist=matched_whitelist,
            matched_safe_vendor_pattern=matched_vendor_pattern,
            matched_previous_hash=False,
            false_positive_reduction=FalsePositiveReduction.APPLIED if fp_applied else FalsePositiveReduction.NOT_APPLIED,
            recommended_status=recommended,
            reason=reason,
            payload_sha256=payload_sha256,
            memory_wiped=memory_wiped,
        )
