"""Append-only SHA-256 hash-chained audit ledger with tamper and deletion detection."""

from __future__ import annotations

from dataclasses import asdict
import hashlib
import json
from pathlib import Path
from typing import Any

from .models import AuditRecord, WipeMarker


GENESIS_PREV_HASH = "0" * 64


def compute_entry_hash(payload: dict[str, Any]) -> str:
    """Compute canonical SHA-256 hash over a ledger record excluding entry_hash."""
    hashable = {k: v for k, v in payload.items() if k != "entry_hash"}
    canonical = json.dumps(hashable, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_receipt_hash(
    *,
    nonce: str,
    status: str,
    entropy_score: str,
    signals_detected: list[str],
    prev_hash: str,
    payload_sha256: str,
    wipe_marker: str,
    timestamp: str,
) -> str:
    """Compute tamper-proof SHA-256 receipt bound to ledger chain state."""
    material = {
        "nonce": nonce,
        "status": status,
        "entropy_score": entropy_score,
        "signals_detected": sorted(signals_detected),
        "prev_hash": prev_hash,
        "payload_sha256": payload_sha256,
        "wipe_marker": wipe_marker,
        "timestamp": timestamp,
    }
    canonical = json.dumps(material, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class AuditLedger:
    """Immutable hash-chained audit log supporting optional JSONL persistence.

    Tracks high-water sequence count and last hash independently so silent log
    deletion or truncation is detected and flagged with WIPED_0x000000.
    """

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path is not None else None
        self._records: list[AuditRecord] = []
        self._expected_count: int = 0
        self._expected_tip_hash: str = GENESIS_PREV_HASH
        self._known_safe_hashes: set[str] = set()
        self._paid_invoice_ids: set[str] = set()
        self._log_deleted_detected: bool = False

        if self.path is not None and self.path.exists():
            self._load_from_disk()

    def _load_from_disk(self) -> None:
        assert self.path is not None
        lines = [ln for ln in self.path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        loaded: list[AuditRecord] = []
        for line in lines:
            try:
                raw = json.loads(line)
                rec = AuditRecord(**raw)
            except (json.JSONDecodeError, TypeError):
                # Corrupt line will be caught by verify_integrity()
                self._log_deleted_detected = True
                break
            loaded.append(rec)
            if rec.payout_executed and rec.invoice_id:
                self._paid_invoice_ids.add(rec.invoice_id)
            if rec.status == "PAID_VERIFIED" and rec.payload_sha256:
                self._known_safe_hashes.add(rec.payload_sha256)
        self._records = loaded
        self._expected_count = len(loaded)
        self._expected_tip_hash = loaded[-1].entry_hash if loaded else GENESIS_PREV_HASH

    @property
    def records(self) -> tuple[AuditRecord, ...]:
        return tuple(self._records)

    @property
    def tip_hash(self) -> str:
        return self._records[-1].entry_hash if self._records else GENESIS_PREV_HASH

    @property
    def known_safe_hashes(self) -> frozenset[str]:
        return frozenset(self._known_safe_hashes)

    def has_paid_invoice(self, invoice_id: str | None) -> bool:
        return bool(invoice_id and invoice_id in self._paid_invoice_ids)

    def register_safe_hash(self, payload_sha256: str) -> None:
        """Seed or register a previously verified safe invoice hash."""
        self._known_safe_hashes.add(payload_sha256)

    def _read_disk_lines_if_persisted(self) -> list[str] | None:
        if self.path is None:
            return None
        if not self.path.exists():
            return None
        return [ln for ln in self.path.read_text(encoding="utf-8").splitlines() if ln.strip()]

    def verify_integrity(self) -> tuple[bool, WipeMarker, list[str]]:
        """Verify chain links, record hashes, and detect log deletion/truncation.

        Returns (chain_intact, wipe_marker, issues).
        """
        issues: list[str] = []
        wipe_marker = WipeMarker.NONE

        # Check disk deletion or truncation when persistence is enabled
        if self.path is not None and self._expected_count > 0:
            if not self.path.exists():
                issues.append("audit log file deleted")
                wipe_marker = WipeMarker.WIPED
                self._log_deleted_detected = True
            else:
                disk_lines = self._read_disk_lines_if_persisted() or []
                if len(disk_lines) < self._expected_count:
                    issues.append(
                        f"audit log truncated on disk (expected {self._expected_count}, found {len(disk_lines)})"
                    )
                    wipe_marker = WipeMarker.WIPED
                    self._log_deleted_detected = True
                else:
                    # Verify disk lines match in-memory chain hash expectations
                    for idx, raw_line in enumerate(disk_lines):
                        try:
                            parsed = json.loads(raw_line)
                        except json.JSONDecodeError:
                            issues.append(f"corrupt JSON line at index {idx}")
                            break
                        recomputed = compute_entry_hash(parsed)
                        if parsed.get("entry_hash") != recomputed:
                            issues.append(f"disk hash mismatch at sequence {parsed.get('sequence', idx)}")
                            break
                        if idx < len(self._records) and parsed.get("entry_hash") != self._records[idx].entry_hash:
                            issues.append(f"disk record tampered at sequence {idx + 1}")
                            break

        # Check in-memory deletion/truncation
        if len(self._records) < self._expected_count:
            issues.append(
                f"in-memory audit logs deleted/truncated (expected {self._expected_count}, found {len(self._records)})"
            )
            wipe_marker = WipeMarker.WIPED
            self._log_deleted_detected = True

        # Check hash-chain continuity across in-memory records
        prev = GENESIS_PREV_HASH
        for idx, rec in enumerate(self._records):
            expected_seq = idx + 1
            if rec.sequence != expected_seq:
                issues.append(f"sequence gap detected (expected {expected_seq}, found {rec.sequence})")
            if rec.prev_hash != prev:
                issues.append(f"hash-chain break at sequence {rec.sequence}")
            expected_hash = compute_entry_hash(asdict(rec))
            if rec.entry_hash != expected_hash:
                issues.append(f"entry hash tamper detected at sequence {rec.sequence}")
            prev = rec.entry_hash

        if self._records and self._records[-1].entry_hash != self._expected_tip_hash:
            issues.append("tip hash mismatch against expected high-water anchor")

        if self._log_deleted_detected:
            wipe_marker = WipeMarker.WIPED

        return (len(issues) == 0, wipe_marker, issues)

    def append(
        self,
        *,
        timestamp: str,
        nonce: str,
        invoice_id: str | None,
        status: str,
        reason: str,
        entropy_score: str,
        signals_detected: list[str],
        false_positive_reduction: str,
        wipe_marker: WipeMarker,
        payout_executed: bool,
        amount: float | None = None,
        vendor_id: str | None = None,
        agent_id: str | None = None,
        payload_sha256: str | None = None,
        rule_set_hash: str | None = None,
        memory_wiped: bool = False,
    ) -> AuditRecord:
        """Append a signed/chained record to the ledger."""
        seq = len(self._records) + 1
        prev_hash = self._records[-1].entry_hash if self._records else GENESIS_PREV_HASH
        draft: dict[str, Any] = {
            "sequence": seq,
            "timestamp": timestamp,
            "nonce": nonce,
            "invoice_id": invoice_id,
            "status": status,
            "reason": reason,
            "entropy_score": entropy_score,
            "signals_detected": list(signals_detected),
            "false_positive_reduction": false_positive_reduction,
            "wipe_marker": wipe_marker.value,
            "prev_hash": prev_hash,
            "payout_executed": payout_executed,
            "amount": amount,
            "vendor_id": vendor_id,
            "agent_id": agent_id,
            "payload_sha256": payload_sha256,
            "rule_set_hash": rule_set_hash,
            "memory_wiped": memory_wiped,
        }
        entry_hash = compute_entry_hash(draft)
        record = AuditRecord(entry_hash=entry_hash, **draft)
        self._records.append(record)
        self._expected_count = len(self._records)
        self._expected_tip_hash = record.entry_hash

        if payout_executed and invoice_id:
            self._paid_invoice_ids.add(invoice_id)
        if status == "PAID_VERIFIED" and payload_sha256:
            self._known_safe_hashes.add(payload_sha256)

        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record.to_dict(), sort_keys=True) + "\n")

        return record

    def simulate_log_deletion(self, count: int | None = None) -> int:
        """Test/audit helper simulating deletion of log entries to verify wipe marker behavior.

        NOTE: Intentionally does NOT lower _expected_count so integrity detection catches it.
        """
        if not self._records:
            self._log_deleted_detected = True
            return 0
        if count is None or count >= len(self._records):
            removed = len(self._records)
            self._records.clear()
        else:
            removed = count
            del self._records[-count:]
        if self.path is not None and self.path.exists():
            if not self._records:
                self.path.unlink()
            else:
                self.path.write_text(
                    "\n".join(json.dumps(r.to_dict(), sort_keys=True) for r in self._records) + "\n",
                    encoding="utf-8",
                )
        self._log_deleted_detected = True
        return removed
