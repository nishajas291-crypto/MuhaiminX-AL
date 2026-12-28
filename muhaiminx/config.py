"""Configuration, whitelists, safe vendor patterns, and immutable governance rules."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
from typing import Any


DEFAULT_SAFE_WHITELIST: frozenset[str] = frozenset(
    {
        "VENDOR-AWS-001",
        "VENDOR-GCP-002",
        "VENDOR-AZURE-003",
        "VENDOR-STRIPE-004",
        "VENDOR-ACME-005",
    }
)

DEFAULT_SAFE_VENDOR_PATTERNS: tuple[str, ...] = (
    r"^VENDOR-(AWS|GCP|AZURE|STRIPE|ACME)-\d{3}$",
    r"^INV-\d{4}-\d{4,6}$",
)

DEFAULT_VENDOR_BLACKLIST: frozenset[str] = frozenset(
    {
        "VENDOR-SHADOW-999",
        "VENDOR-SANCTIONED-666",
        "SHELL-CORP-X",
    }
)

DEFAULT_FORBIDDEN_STEGO_MARKERS: tuple[str, ...] = (
    "STEGO_MARKER",
    "MUHAIMIN_FORBIDDEN",
    "LSB_PAYLOAD",
    "EOF_INJECT",
    "POLYGLOT_EXEC",
    "__STEGO_END__",
    "<script",
    "MZ\x90\x00",
    "\x7fELF",
)

REQUIRED_RULE_CONSTRAINTS: frozenset[str] = frozenset(
    {
        "cfo_approval_threshold",
        "require_signature",
        "require_hash_chain",
        "require_sha256_receipt",
        "require_multi_signal_hard_lock",
        "hard_lock_signal_threshold",
        "wipe_memory_on_hard_lock",
        "enable_collusion_detection",
        "vendor_blacklist",
    }
)


@dataclass(frozen=True)
class SentinelConfig:
    """Layer 1 (CryptaSentinel) detection thresholds and whitelists."""

    entropy_threshold: float = 4.9
    safe_vendor_entropy_threshold: float = 5.6
    high_entropy_aes_threshold: float = 7.2
    min_base64_blob_length: int = 64
    max_nested_encoding_depth: int = 2
    min_signals_for_hard_lock: int = 2
    safe_whitelist: frozenset[str] = DEFAULT_SAFE_WHITELIST
    safe_vendor_patterns: tuple[str, ...] = DEFAULT_SAFE_VENDOR_PATTERNS
    forbidden_stego_markers: tuple[str, ...] = DEFAULT_FORBIDDEN_STEGO_MARKERS


@dataclass(frozen=True)
class GovernanceRules:
    """Layer 2 (MuhayminLock) payout governance policy.

    Serialized canonically and hashed to detect rule drift or silent rule loss.
    """

    cfo_approval_threshold: float = 5000.0
    unusual_amount_multiplier: float = 3.0
    absolute_unusual_amount: float = 25000.0
    require_signature: bool = True
    require_hash_chain: bool = True
    require_sha256_receipt: bool = True
    require_multi_signal_hard_lock: bool = True
    hard_lock_signal_threshold: int = 2
    wipe_memory_on_hard_lock: bool = True
    enable_collusion_detection: bool = True
    collusion_window_seconds: int = 3600
    collusion_min_agents: int = 2
    vendor_blacklist: frozenset[str] = DEFAULT_VENDOR_BLACKLIST
    vendor_baselines: dict[str, float] = field(default_factory=dict)
    extra_constraints: dict[str, Any] = field(default_factory=dict)

    def to_canonical_dict(self) -> dict[str, Any]:
        """Convert rules to a deterministic dictionary for hashing and drift checks."""
        return {
            "cfo_approval_threshold": float(self.cfo_approval_threshold),
            "unusual_amount_multiplier": float(self.unusual_amount_multiplier),
            "absolute_unusual_amount": float(self.absolute_unusual_amount),
            "require_signature": bool(self.require_signature),
            "require_hash_chain": bool(self.require_hash_chain),
            "require_sha256_receipt": bool(self.require_sha256_receipt),
            "require_multi_signal_hard_lock": bool(self.require_multi_signal_hard_lock),
            "hard_lock_signal_threshold": int(self.hard_lock_signal_threshold),
            "wipe_memory_on_hard_lock": bool(self.wipe_memory_on_hard_lock),
            "enable_collusion_detection": bool(self.enable_collusion_detection),
            "collusion_window_seconds": int(self.collusion_window_seconds),
            "collusion_min_agents": int(self.collusion_min_agents),
            "vendor_blacklist": sorted(self.vendor_blacklist),
            "vendor_baselines": {k: float(v) for k, v in sorted(self.vendor_baselines.items())},
            "extra_constraints": {k: self.extra_constraints[k] for k in sorted(self.extra_constraints)},
        }

    def policy_hash(self) -> str:
        """Compute deterministic SHA-256 hash of the active governance rules."""
        serialized = json.dumps(self.to_canonical_dict(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def detect_rule_drift(
    baseline: GovernanceRules,
    current: GovernanceRules | dict[str, Any],
) -> tuple[bool, list[str]]:
    """Compare current rules against immutable baseline to detect drift or silent loss.

    Returns (has_drift, reasons).
    """
    reasons: list[str] = []
    baseline_dict = baseline.to_canonical_dict()

    if isinstance(current, GovernanceRules):
        current_dict = current.to_canonical_dict()
        current_hash = current.policy_hash()
    else:
        current_dict = dict(current)
        serialized = json.dumps(current_dict, sort_keys=True, separators=(",", ":"), default=str)
        current_hash = hashlib.sha256(serialized.encode("utf-8")).hexdigest()

    missing_required = sorted(k for k in REQUIRED_RULE_CONSTRAINTS if k not in current_dict or current_dict[k] is None)
    if missing_required:
        reasons.append(f"missing required rule constraints: {', '.join(missing_required)}")

    for key in sorted(baseline_dict):
        if key not in current_dict:
            if key not in missing_required:
                reasons.append(f"rule removed: {key}")
            continue
        if baseline_dict[key] != current_dict[key]:
            reasons.append(f"rule changed: {key} (baseline={baseline_dict[key]!r}, current={current_dict[key]!r})")

    if not reasons and current_hash != baseline.policy_hash():
        reasons.append("rule set hash mismatch against baseline")

    return (len(reasons) > 0, reasons)
