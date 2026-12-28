"""Part 4: SQLite database layer with immutable hash-chained logs and WIPED_0x000000 detection."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import secrets
import sqlite3
import threading
from typing import Any, Iterator

from muhaiminx import GENESIS_PREV_HASH, WipeMarker


SCHEMA_PATH = Path(__file__).with_name("schema.sql")


def hash_password(password: str, *, salt_hex: str | None = None) -> str:
    """Hash a password with scrypt and a random per-user salt."""
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"scrypt${salt.hex()}${derived.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against a stored scrypt hash in constant time."""
    parts = stored_hash.split("$")
    if len(parts) != 3 or parts[0] != "scrypt":
        return False
    _, salt_hex, expected_hex = parts
    candidate = hash_password(password, salt_hex=salt_hex)
    return hmac.compare_digest(candidate, stored_hash)


def _chain_hash(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class MuhaiminXDatabase:
    """Thread-safe SQLite repository enforcing immutability, hash chains, and wipe markers."""

    def __init__(self, db_path: str | Path = "data/muhaiminx.db") -> None:
        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()
        self._seed_default_users()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            try:
                yield self._conn
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def _init_schema(self) -> None:
        schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")
        with self._lock:
            self._conn.executescript(schema_sql)
            self._conn.commit()

    def _seed_default_users(self) -> None:
        """Seed demo enterprise RBAC accounts if USERS table is empty."""
        with self._tx() as conn:
            count = conn.execute("SELECT COUNT(*) FROM USERS").fetchone()[0]
            if count > 0:
                return
            now = _utc_now()
            defaults = [
                ("USR-CFO-01", "CFO", "cfo@muhaiminx.io", "CfoPass!2026", "Amina Rahman (CFO)", "MX-CFO-MFA-2026"),
                ("USR-FIN-01", "Finance", "finance@muhaiminx.io", "FinPass!2026", "David Chen (Finance)", "MX-FIN-MFA-2026"),
                ("USR-CMP-01", "Compliance", "compliance@muhaiminx.io", "CmpPass!2026", "Sara Al-Mansoor (Compliance)", "MX-CMP-MFA-2026"),
                ("USR-ADM-01", "Admin", "admin@muhaiminx.io", "AdmPass!2026", "Raj Patel (Admin)", "MX-ADM-MFA-2026"),
            ]
            for uid, role, email, pw, display_name, mfa_secret in defaults:
                conn.execute(
                    """
                    INSERT INTO USERS (id, role, email, password_hash, display_name, mfa_secret, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (uid, role, email, hash_password(pw), display_name, mfa_secret, now),
                )

    def _latest_chain_hash(self, conn: sqlite3.Connection, table: str) -> str:
        row = conn.execute(f"SELECT entry_hash FROM {table} ORDER BY seq DESC LIMIT 1").fetchone()
        return row["entry_hash"] if row else GENESIS_PREV_HASH

    # ── USERS ─────────────────────────────────────────────────────────────
    def get_user_by_email(self, email: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM USERS WHERE lower(email) = lower(?)", (email,)).fetchone()
            return dict(row) if row else None

    def get_user_by_id(self, user_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM USERS WHERE id = ?", (user_id,)).fetchone()
            return dict(row) if row else None

    def list_users(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, role, email, display_name, created_at FROM USERS ORDER BY role, id"
            ).fetchall()
            return [dict(r) for r in rows]

    # ── INVOICES ──────────────────────────────────────────────────────────
    def upsert_invoice(
        self,
        *,
        invoice_id: str,
        vendor: str,
        vendor_id: str | None,
        amount: float,
        currency: str = "USD",
        file_url: str | None,
        status: str,
        payload_hash: str,
        extracted_text: str | None = None,
        submitted_by_agent: str = "web-portal",
        created_at: str | None = None,
    ) -> dict[str, Any]:
        ts = created_at or _utc_now()
        with self._tx() as conn:
            existing = conn.execute("SELECT id FROM INVOICES WHERE id = ?", (invoice_id,)).fetchone()
            if existing:
                conn.execute(
                    """
                    UPDATE INVOICES
                    SET vendor = ?, vendor_id = ?, amount = ?, currency = ?, file_url = COALESCE(?, file_url),
                        status = ?, hash = ?, extracted_text = COALESCE(?, extracted_text)
                    WHERE id = ?
                    """,
                    (vendor, vendor_id, float(amount), currency, file_url, status, payload_hash, extracted_text, invoice_id),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO INVOICES (id, vendor, amount, file_url, status, hash, vendor_id, currency, extracted_text, submitted_by_agent, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (invoice_id, vendor, float(amount), file_url, status, payload_hash, vendor_id, currency, extracted_text, submitted_by_agent, ts),
                )
            row = conn.execute("SELECT * FROM INVOICES WHERE id = ?", (invoice_id,)).fetchone()
            return dict(row)

    def update_invoice_status(self, invoice_id: str, status: str) -> None:
        with self._tx() as conn:
            conn.execute("UPDATE INVOICES SET status = ? WHERE id = ?", (status, invoice_id))

    def get_invoice(self, invoice_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM INVOICES WHERE id = ?", (invoice_id,)).fetchone()
            return dict(row) if row else None

    def list_invoices(self, *, status: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        with self._lock:
            if status:
                rows = self._conn.execute(
                    "SELECT * FROM INVOICES WHERE status = ? ORDER BY created_at DESC LIMIT ?",
                    (status, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM INVOICES ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [dict(r) for r in rows]

    # ── ANOMALY_LOGS (immutable hash-chained) ─────────────────────────────
    def append_anomaly_log(
        self,
        *,
        invoice_id: str,
        entropy: str,
        signals: list[str],
        wipe_marker: str = WipeMarker.NONE.value,
        timestamp: str | None = None,
    ) -> dict[str, Any]:
        ts = timestamp or _utc_now()
        signals_json = json.dumps(sorted(signals))
        with self._tx() as conn:
            prev_hash = self._latest_chain_hash(conn, "ANOMALY_LOGS")
            entry_hash = _chain_hash(
                {
                    "table": "ANOMALY_LOGS",
                    "invoice_id": invoice_id,
                    "entropy": str(entropy),
                    "signals": signals_json,
                    "timestamp": ts,
                    "wipe_marker": wipe_marker,
                    "prev_hash": prev_hash,
                }
            )
            cur = conn.execute(
                """
                INSERT INTO ANOMALY_LOGS (invoice_id, entropy, signals, timestamp, wipe_marker, prev_hash, entry_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (invoice_id, str(entropy), signals_json, ts, wipe_marker, prev_hash, entry_hash),
            )
            row = conn.execute("SELECT * FROM ANOMALY_LOGS WHERE seq = ?", (cur.lastrowid,)).fetchone()
            return dict(row)

    def get_anomaly_logs(self, invoice_id: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        with self._lock:
            if invoice_id:
                rows = self._conn.execute(
                    "SELECT * FROM ANOMALY_LOGS WHERE invoice_id = ? ORDER BY seq ASC",
                    (invoice_id,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM ANOMALY_LOGS ORDER BY seq DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            result = []
            for r in rows:
                d = dict(r)
                d["signals"] = json.loads(d["signals"])
                result.append(d)
            return result

    # ── APPROVALS (immutable hash-chained) ────────────────────────────────
    def append_approval(
        self,
        *,
        invoice_id: str,
        cfo_id: str,
        decision: str,
        signature: str,
        timestamp: str | None = None,
    ) -> dict[str, Any]:
        ts = timestamp or _utc_now()
        norm_decision = decision.strip().upper()
        with self._tx() as conn:
            prev_hash = self._latest_chain_hash(conn, "APPROVALS")
            entry_hash = _chain_hash(
                {
                    "table": "APPROVALS",
                    "invoice_id": invoice_id,
                    "cfo_id": cfo_id,
                    "decision": norm_decision,
                    "signature": signature,
                    "timestamp": ts,
                    "prev_hash": prev_hash,
                }
            )
            cur = conn.execute(
                """
                INSERT INTO APPROVALS (invoice_id, cfo_id, decision, signature, timestamp, prev_hash, entry_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (invoice_id, cfo_id, norm_decision, signature, ts, prev_hash, entry_hash),
            )
            row = conn.execute("SELECT * FROM APPROVALS WHERE seq = ?", (cur.lastrowid,)).fetchone()
            return dict(row)

    def get_approvals(self, invoice_id: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        with self._lock:
            if invoice_id:
                rows = self._conn.execute(
                    "SELECT * FROM APPROVALS WHERE invoice_id = ? ORDER BY seq ASC",
                    (invoice_id,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM APPROVALS ORDER BY seq DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [dict(r) for r in rows]

    # ── RECEIPTS (immutable hash-chained) ─────────────────────────────────
    def append_receipt(
        self,
        *,
        invoice_id: str,
        sha256: str,
        nonce: str,
        wipe_marker: str = WipeMarker.NONE.value,
        timestamp: str | None = None,
    ) -> dict[str, Any]:
        ts = timestamp or _utc_now()
        with self._tx() as conn:
            prev_hash = self._latest_chain_hash(conn, "RECEIPTS")
            entry_hash = _chain_hash(
                {
                    "table": "RECEIPTS",
                    "invoice_id": invoice_id,
                    "sha256": sha256,
                    "nonce": nonce,
                    "timestamp": ts,
                    "wipe_marker": wipe_marker,
                    "prev_hash": prev_hash,
                }
            )
            cur = conn.execute(
                """
                INSERT INTO RECEIPTS (invoice_id, sha256, nonce, timestamp, wipe_marker, prev_hash, entry_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (invoice_id, sha256, nonce, ts, wipe_marker, prev_hash, entry_hash),
            )
            row = conn.execute("SELECT * FROM RECEIPTS WHERE seq = ?", (cur.lastrowid,)).fetchone()
            return dict(row)

    def get_receipts(self, invoice_id: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        with self._lock:
            if invoice_id:
                rows = self._conn.execute(
                    "SELECT * FROM RECEIPTS WHERE invoice_id = ? ORDER BY seq ASC",
                    (invoice_id,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM RECEIPTS ORDER BY seq DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [dict(r) for r in rows]

    # ── TAMPER_EVENTS & NOTIFICATIONS ─────────────────────────────────────
    def record_tamper_event(self, table_name: str, reason: str) -> dict[str, Any]:
        ts = _utc_now()
        with self._tx() as conn:
            prev_hash = self._latest_chain_hash(conn, "TAMPER_EVENTS")
            entry_hash = _chain_hash(
                {
                    "table": "TAMPER_EVENTS",
                    "table_name": table_name,
                    "reason": reason,
                    "wipe_marker": WipeMarker.WIPED.value,
                    "timestamp": ts,
                    "prev_hash": prev_hash,
                }
            )
            cur = conn.execute(
                """
                INSERT INTO TAMPER_EVENTS (table_name, reason, wipe_marker, timestamp, prev_hash, entry_hash)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (table_name, reason, WipeMarker.WIPED.value, ts, prev_hash, entry_hash),
            )
            row = conn.execute("SELECT * FROM TAMPER_EVENTS WHERE seq = ?", (cur.lastrowid,)).fetchone()
            return dict(row)

    def get_tamper_events(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM TAMPER_EVENTS ORDER BY seq DESC").fetchall()
            return [dict(r) for r in rows]

    def add_notification(
        self,
        *,
        invoice_id: str | None,
        severity: str,
        title: str,
        message: str,
        target_role: str = "CFO",
    ) -> dict[str, Any]:
        notif_id = f"NTF-{secrets.token_hex(6).upper()}"
        ts = _utc_now()
        with self._tx() as conn:
            conn.execute(
                """
                INSERT INTO NOTIFICATIONS (id, invoice_id, severity, title, message, target_role, read_flag, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (notif_id, invoice_id, severity, title, message, target_role, ts),
            )
            row = conn.execute("SELECT * FROM NOTIFICATIONS WHERE id = ?", (notif_id,)).fetchone()
            return dict(row)

    def list_notifications(self, *, unread_only: bool = False, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            if unread_only:
                rows = self._conn.execute(
                    "SELECT * FROM NOTIFICATIONS WHERE read_flag = 0 ORDER BY timestamp DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM NOTIFICATIONS ORDER BY timestamp DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [dict(r) for r in rows]

    # ── HASH-CHAIN INTEGRITY VERIFICATION ─────────────────────────────────
    def verify_hash_chains(self, *, record_tamper: bool = True) -> dict[str, Any]:
        """Verify SHA-256 hash chains across ANOMALY_LOGS, APPROVALS, and RECEIPTS.

        If any tampering or deletion is detected, stores a WIPED_0x000000 marker in TAMPER_EVENTS.
        """
        issues: list[str] = []
        tables_checked: dict[str, dict[str, Any]] = {}

        with self._lock:
            for table, fields in (
                ("ANOMALY_LOGS", ("invoice_id", "entropy", "signals", "timestamp", "wipe_marker")),
                ("APPROVALS", ("invoice_id", "cfo_id", "decision", "signature", "timestamp")),
                ("RECEIPTS", ("invoice_id", "sha256", "nonce", "timestamp", "wipe_marker")),
            ):
                rows = self._conn.execute(f"SELECT * FROM {table} ORDER BY seq ASC").fetchall()
                prev = GENESIS_PREV_HASH
                table_ok = True
                for row in rows:
                    if row["prev_hash"] != prev:
                        msg = f"{table} seq={row['seq']}: prev_hash break"
                        issues.append(msg)
                        table_ok = False
                    material: dict[str, Any] = {"table": table}
                    for f in fields:
                        material[f] = row[f]
                    material["prev_hash"] = row["prev_hash"]
                    expected = _chain_hash(material)
                    if row["entry_hash"] != expected:
                        msg = f"{table} seq={row['seq']}: entry_hash mismatch"
                        issues.append(msg)
                        table_ok = False
                    prev = row["entry_hash"]
                tables_checked[table] = {"rows": len(rows), "intact": table_ok, "tip_hash": prev}

        intact = len(issues) == 0
        wipe_marker = WipeMarker.NONE.value if intact else WipeMarker.WIPED.value
        if not intact and record_tamper:
            for issue in issues:
                table_name = issue.split(" ", 1)[0]
                self.record_tamper_event(table_name, issue)

        return {
            "intact": intact,
            "wipe_marker": wipe_marker,
            "issues": issues,
            "tables": tables_checked,
            "tamper_events_count": len(self.get_tamper_events()),
        }

    # ── ANALYTICS & VENDOR RISK ───────────────────────────────────────────
    def get_analytics(self) -> dict[str, Any]:
        with self._lock:
            status_rows = self._conn.execute(
                "SELECT status, COUNT(*) AS cnt, COALESCE(SUM(amount), 0) AS total FROM INVOICES GROUP BY status"
            ).fetchall()
            by_status = {r["status"]: {"count": r["cnt"], "total_amount": round(float(r["total"]), 2)} for r in status_rows}
            total_invoices = sum(v["count"] for v in by_status.values())
            total_amount = round(sum(v["total_amount"] for v in by_status.values()), 2)

            anomaly_rows = self._conn.execute("SELECT entropy, signals, timestamp FROM ANOMALY_LOGS ORDER BY seq ASC").fetchall()
            signal_counts: dict[str, int] = {}
            entropies: list[float] = []
            entropy_timeline: list[dict[str, Any]] = []
            for r in anomaly_rows:
                try:
                    ent = float(r["entropy"])
                except ValueError:
                    ent = 0.0
                entropies.append(ent)
                sigs = json.loads(r["signals"])
                for s in sigs:
                    signal_counts[s] = signal_counts.get(s, 0) + 1
                entropy_timeline.append({"timestamp": r["timestamp"], "entropy": round(ent, 4), "signal_count": len(sigs)})

            total_approvals = self._conn.execute("SELECT COUNT(*) FROM APPROVALS").fetchone()[0]
            total_receipts = self._conn.execute("SELECT COUNT(*) FROM RECEIPTS").fetchone()[0]
            tamper_count = self._conn.execute("SELECT COUNT(*) FROM TAMPER_EVENTS").fetchone()[0]

            vendor_rows = self._conn.execute(
                """
                SELECT COALESCE(vendor_id, vendor) AS vid, MAX(vendor) AS vname, COUNT(*) AS cnt,
                       SUM(amount) AS total,
                       SUM(CASE WHEN status IN ('HARD_LOCK') THEN 1 ELSE 0 END) AS hard_locks,
                       SUM(CASE WHEN status IN ('STEP_UP_REVIEW') THEN 1 ELSE 0 END) AS reviews
                FROM INVOICES
                GROUP BY COALESCE(vendor_id, vendor)
                ORDER BY hard_locks DESC, reviews DESC, total DESC
                LIMIT 20
                """
            ).fetchall()

        chain_state = self.verify_hash_chains(record_tamper=False)
        avg_entropy = round(sum(entropies) / len(entropies), 4) if entropies else 0.0
        flagged = by_status.get("HARD_LOCK", {}).get("count", 0) + by_status.get("STEP_UP_REVIEW", {}).get("count", 0)
        fp_protected_rate = (
            round(
                (by_status.get("STEP_UP_REVIEW", {}).get("count", 0) / flagged) * 100, 1
            )
            if flagged > 0
            else 100.0
        )

        return {
            "totals": {
                "invoices": total_invoices,
                "volume_usd": total_amount,
                "approvals": total_approvals,
                "receipts": total_receipts,
                "tamper_events": tamper_count,
                "avg_entropy": avg_entropy,
                "fp_soft_review_rate_pct": fp_protected_rate,
            },
            "by_status": by_status,
            "signal_counts": signal_counts,
            "entropy_timeline": entropy_timeline[-40:],
            "top_vendors": [dict(r) for r in vendor_rows],
            "chain_integrity": chain_state,
        }

    def get_vendor_risk(self, vendor_id: str, *, blacklisted: bool = False, whitelisted: bool = False) -> dict[str, Any]:
        with self._lock:
            inv_rows = self._conn.execute(
                "SELECT * FROM INVOICES WHERE lower(vendor_id) = lower(?) OR lower(vendor) = lower(?) ORDER BY created_at DESC",
                (vendor_id, vendor_id),
            ).fetchall()
            invoice_ids = [r["id"] for r in inv_rows]
            anomalies: list[dict[str, Any]] = []
            if invoice_ids:
                placeholders = ",".join("?" for _ in invoice_ids)
                a_rows = self._conn.execute(
                    f"SELECT * FROM ANOMALY_LOGS WHERE invoice_id IN ({placeholders}) ORDER BY seq DESC",
                    tuple(invoice_ids),
                ).fetchall()
                for r in a_rows:
                    d = dict(r)
                    d["signals"] = json.loads(d["signals"])
                    anomalies.append(d)

        count = len(inv_rows)
        hard_locks = sum(1 for r in inv_rows if r["status"] == "HARD_LOCK")
        reviews = sum(1 for r in inv_rows if r["status"] == "STEP_UP_REVIEW")
        rejected = sum(1 for r in inv_rows if r["status"] == "REJECTED")
        total_volume = round(sum(float(r["amount"]) for r in inv_rows), 2)
        avg_entropy = (
            round(sum(float(a["entropy"]) for a in anomalies) / len(anomalies), 4) if anomalies else 0.0
        )
        all_signals: dict[str, int] = {}
        for a in anomalies:
            for sig in a["signals"]:
                all_signals[sig] = all_signals.get(sig, 0) + 1

        # Deterministic risk score (0-100)
        score = 10
        if blacklisted:
            score += 75
        if whitelisted:
            score -= 8
        score += hard_locks * 28
        score += reviews * 10
        score += rejected * 18
        score += min(len(all_signals) * 5, 20)
        if avg_entropy >= 5.6:
            score += 12
        score = max(0, min(100, score))

        if score >= 70:
            tier = "CRITICAL"
        elif score >= 45:
            tier = "HIGH"
        elif score >= 25:
            tier = "MEDIUM"
        else:
            tier = "LOW"

        return {
            "vendor_id": vendor_id,
            "vendor_name": inv_rows[0]["vendor"] if inv_rows else vendor_id,
            "risk_score": score,
            "risk_tier": tier,
            "blacklisted": blacklisted,
            "whitelisted": whitelisted,
            "invoice_count": count,
            "total_volume_usd": total_volume,
            "hard_lock_count": hard_locks,
            "step_up_review_count": reviews,
            "rejected_count": rejected,
            "avg_entropy": avg_entropy,
            "signal_breakdown": all_signals,
            "recent_invoices": [
                {"id": r["id"], "amount": r["amount"], "status": r["status"], "created_at": r["created_at"]}
                for r in inv_rows[:10]
            ],
        }
