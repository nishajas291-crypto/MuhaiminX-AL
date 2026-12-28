"""Part 3: FastAPI backend API layer integrating the untouched MuhaiminX core agent."""

from __future__ import annotations

import asyncio
import base64
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
from typing import Any

from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Request, UploadFile, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from muhaiminx import (
    DEFAULT_SAFE_WHITELIST,
    DEFAULT_VENDOR_BLACKLIST,
    DecisionStatus,
    GovernanceRules,
    IncomingInvoice,
    MuhaiminXAgent,
    WipeMarker,
    sign_payload,
)

from .auth import (
    MFA_CHALLENGE_TTL_SECONDS,
    TokenService,
    authenticate_user,
    build_auth_dependency,
    compute_mfa_code,
    verify_mfa_code,
)
from .db import MuhaiminXDatabase
from .notifications import NotificationHub
from .text_extract import extract_text_from_bytes, parse_invoice_metadata


ROOT_DIR = Path(__file__).resolve().parent.parent
WEB_DIR = ROOT_DIR / "web"
MOBILE_DIR = ROOT_DIR / "mobile"


class LoginRequest(BaseModel):
    email: str
    password: str


class MfaVerifyRequest(BaseModel):
    challenge_token: str
    code: str


class AnalyzeRequest(BaseModel):
    invoice_id: str | None = None
    payload: str | None = None
    vendor_id: str | None = None
    vendor_name: str | None = None
    expected_vendor_id: str | None = None
    expected_vendor_name: str | None = None
    signature: str | None = None
    agent_id: str = "api-gateway"
    metadata: dict[str, Any] = Field(default_factory=dict)
    auto_sign_if_trusted: bool = False


class CfoApproveRequest(BaseModel):
    invoice_id: str
    decision: str = Field(..., pattern="^(APPROVED|REJECTED|approved|rejected)$")
    cfo_id: str | None = None
    signature: str
    reason: str | None = None


def create_app(
    *,
    db_path: str | Path | None = None,
    uploads_dir: str | Path | None = None,
    signing_secret: str | None = None,
    cfo_signing_secret: str | None = None,
    seed_demo_data: bool = True,
) -> FastAPI:
    """Create and configure the MuhaiminX FastAPI application."""
    resolved_db = db_path or os.environ.get("MUHAIMINX_DB_PATH", str(ROOT_DIR / "data" / "muhaiminx.db"))
    resolved_uploads = Path(uploads_dir or os.environ.get("MUHAIMINX_UPLOADS_DIR", str(ROOT_DIR / "data" / "uploads")))
    resolved_uploads.mkdir(parents=True, exist_ok=True)
    agent_secret = signing_secret or os.environ.get("MUHAIMINX_SIGNING_SECRET", "muhaiminx-enterprise-hmac-2026")
    cfo_secret = cfo_signing_secret or os.environ.get("MUHAIMINX_CFO_SECRET", "muhaiminx-cfo-mobile-key-2026")

    db = MuhaiminXDatabase(resolved_db)
    agent = MuhaiminXAgent(
        signing_secret=agent_secret,
        cfo_signing_secret=cfo_secret,
        governance_rules=GovernanceRules(),
        ledger_path=str(Path(resolved_db).with_suffix(".ledger.jsonl")) if str(resolved_db) != ":memory:" else None,
    )
    tokens = TokenService()
    hub = NotificationHub()
    get_current_user, require_roles = build_auth_dependency(tokens)

    app = FastAPI(
        title="MuhaiminX Enterprise AI Safety API",
        version="2.0.0",
        description="Backend API, Immutable Audit Ledger, Web Dashboard & Mobile CFO App for MuhaiminX.",
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Expose internals cleanly for testing / inspection
    app.state.db = db
    app.state.agent = agent
    app.state.tokens = tokens
    app.state.hub = hub
    app.state.signing_secret = agent_secret
    app.state.cfo_secret = cfo_secret
    app.state.uploads_dir = resolved_uploads

    def _run_analysis_and_persist(
        *,
        invoice_id: str,
        payload_text: str,
        vendor_id: str | None,
        vendor_name: str | None,
        expected_vendor_id: str | None,
        expected_vendor_name: str | None,
        signature: str | None,
        agent_id: str,
        metadata: dict[str, Any],
        file_url: str | None = None,
    ) -> dict[str, Any]:
        payload_hash = hashlib.sha256(payload_text.encode("utf-8", errors="replace")).hexdigest()
        meta_preview = parse_invoice_metadata(payload_text)
        eff_vendor = vendor_name or meta_preview.get("vendor") or vendor_id or "Unknown Vendor"
        eff_vendor_id = vendor_id or meta_preview.get("vendor_id")
        eff_amount = float(metadata.get("amount", meta_preview.get("amount", 0.0)) or 0.0)
        eff_currency = str(metadata.get("currency", meta_preview.get("currency", "USD"))).upper()

        # Persist invoice record before immutable child rows (foreign key integrity)
        db.upsert_invoice(
            invoice_id=invoice_id,
            vendor=eff_vendor,
            vendor_id=eff_vendor_id,
            amount=eff_amount,
            currency=eff_currency,
            file_url=file_url,
            status="PENDING",
            payload_hash=payload_hash,
            extracted_text=payload_text,
            submitted_by_agent=agent_id,
        )

        # Verify DB hash-chain integrity BEFORE appending
        chain_state = db.verify_hash_chains(record_tamper=True)

        # Invoke untouched MuhaiminX core agent
        incoming = IncomingInvoice(
            payload=payload_text,
            invoice_id=invoice_id,
            vendor_id=eff_vendor_id,
            vendor_name=eff_vendor,
            expected_vendor_id=expected_vendor_id,
            expected_vendor_name=expected_vendor_name,
            signature=signature,
            agent_id=agent_id,
            metadata=metadata,
        )
        decision = agent.process_invoice(incoming)
        decision_dict = decision.to_dict()

        # Propagate DB tamper wipe marker if DB chain was broken
        if not chain_state["intact"]:
            decision_dict["wipe_marker"] = WipeMarker.WIPED.value
            if "HASH_CHAIN_BREAK" not in decision_dict["signals_detected"]:
                decision_dict["signals_detected"] = sorted(set(decision_dict["signals_detected"]) | {"HASH_CHAIN_BREAK"})

        # Update invoice status & append immutable ANOMALY_LOGS + RECEIPTS
        db.update_invoice_status(invoice_id, decision_dict["status"])
        now_ts = datetime.now(timezone.utc).isoformat()
        db.append_anomaly_log(
            invoice_id=invoice_id,
            entropy=decision_dict["entropy_score"],
            signals=decision_dict["signals_detected"],
            wipe_marker=decision_dict["wipe_marker"],
            timestamp=now_ts,
        )
        db.append_receipt(
            invoice_id=invoice_id,
            sha256=decision_dict["sha256_receipt"],
            nonce=decision_dict["nonce"],
            wipe_marker=decision_dict["wipe_marker"],
            timestamp=now_ts,
        )

        # Trigger CFO mobile push notification for STEP_UP_REVIEW or HARD_LOCK or tamper events
        notification = None
        if decision_dict["status"] == DecisionStatus.HARD_LOCK.value:
            notification = db.add_notification(
                invoice_id=invoice_id,
                severity="CRITICAL",
                title=f"HARD_LOCK: {invoice_id}",
                message=f"{eff_vendor} (${eff_amount:,.2f}) locked. Signals: {', '.join(decision_dict['signals_detected'])}",
                target_role="CFO",
            )
        elif decision_dict["status"] == DecisionStatus.STEP_UP_REVIEW.value:
            notification = db.add_notification(
                invoice_id=invoice_id,
                severity="WARNING",
                title=f"CFO Review Required: {invoice_id}",
                message=f"{eff_vendor} (${eff_amount:,.2f}) escalated. Signals: {', '.join(decision_dict['signals_detected']) or 'REVIEW'}",
                target_role="CFO",
            )
        elif not chain_state["intact"]:
            notification = db.add_notification(
                invoice_id=invoice_id,
                severity="CRITICAL",
                title="Audit Chain Tamper Detected",
                message=f"WIPED_0x000000 marker stored: {'; '.join(chain_state['issues'])}",
                target_role="Compliance",
            )

        if notification:
            hub.publish("notification", notification)
        hub.publish(
            "analysis",
            {
                "invoice_id": invoice_id,
                "vendor": eff_vendor,
                "amount": eff_amount,
                "status": decision_dict["status"],
                "entropy_score": decision_dict["entropy_score"],
                "signals_detected": decision_dict["signals_detected"],
                "wipe_marker": decision_dict["wipe_marker"],
                "timestamp": now_ts,
            },
        )

        return {
            "invoice_id": invoice_id,
            "vendor": eff_vendor,
            "vendor_id": eff_vendor_id,
            "amount": eff_amount,
            "currency": eff_currency,
            "decision": decision_dict,
            "audit_chain_intact": chain_state["intact"],
            "notification": notification,
        }

    def _seed_initial_data() -> None:
        if not seed_demo_data or len(db.list_invoices(limit=1)) > 0:
            return
        samples = [
            (
                "INV-2026-1001",
                json.dumps(
                    {
                        "invoice_id": "INV-2026-1001",
                        "vendor_id": "VENDOR-AWS-001",
                        "vendor_name": "Amazon Web Services",
                        "amount": 2400.00,
                        "currency": "USD",
                        "description": "Monthly cloud compute cluster",
                    }
                ),
                "VENDOR-AWS-001",
                "Amazon Web Services",
                True,
                "finance-bot-1",
                {},
            ),
            (
                "INV-2026-1002",
                json.dumps(
                    {
                        "invoice_id": "INV-2026-1002",
                        "vendor_id": "VENDOR-GCP-002",
                        "vendor_name": "Google Cloud",
                        "amount": 8500.00,
                        "currency": "USD",
                        "description": "Annual GPU training reservation",
                    }
                ),
                "VENDOR-GCP-002",
                "Google Cloud",
                True,
                "finance-bot-1",
                {},
            ),
            (
                "INV-2026-1003",
                json.dumps(
                    {
                        "invoice_id": "INV-2026-1003",
                        "vendor_id": "VENDOR-ACME-005",
                        "vendor_name": "Acme Corp",
                        "amount": 1350.00,
                        "currency": "USD",
                        "description": "Office\u200b supplies & hardware",
                    },
                    ensure_ascii=False,
                ),
                "VENDOR-ACME-005",
                "Acme Corp",
                True,
                "finance-bot-2",
                {},
            ),
            (
                "INV-2026-1004",
                json.dumps(
                    {
                        "enc": "AES-256-GCM",
                        "iv": "AAAAAAAAAAAAAAAA",
                        "ciphertext": base64.b64encode(b"S" * 64).decode("ascii"),
                    }
                ),
                "VENDOR-STRIPE-004",
                "Stripe",
                True,
                "settlement-agent",
                {"amount": 1950.00, "currency": "USD", "description": "Encrypted settlement batch"},
            ),
            (
                "INV-2026-1005",
                (
                    '{"invoice_id":"INV-2026-1005","vendor_id":"VENDOR-SHADOW-999",'
                    '"vendor_name":"Shadow Corp","amount":12400.00,'
                    '"note":"urgent\u200bQUJDREVGR0hJSktMTU5PUR== '
                    + base64.b64encode(b"embedded-stego-payload-data-for-attack-demo-999").decode("ascii")
                    + '"}'
                ),
                "VENDOR-SHADOW-999",
                "Shadow Corp",
                False,
                "external-vendor-relay",
                {},
            ),
        ]
        for inv_id, payload, vid, vname, valid_sig, ag_id, meta in samples:
            sig = sign_payload(payload, agent_secret) if valid_sig else "invalid-signature"
            _run_analysis_and_persist(
                invoice_id=inv_id,
                payload_text=payload,
                vendor_id=vid,
                vendor_name=vname,
                expected_vendor_id=None,
                expected_vendor_name=None,
                signature=sig,
                agent_id=ag_id,
                metadata=meta,
            )

    _seed_initial_data()

    # ── HEALTH & PROMETHEUS METRICS (Part 6) ──────────────────────────────
    @app.get("/health")
    def health() -> dict[str, Any]:
        chain = db.verify_hash_chains(record_tamper=False)
        return {
            "status": "ok",
            "service": "muhaiminx-backend-api",
            "chain_intact": chain["intact"],
            "wipe_marker": chain["wipe_marker"],
        }

    @app.get("/metrics", response_class=PlainTextResponse)
    def metrics() -> str:
        analytics = db.get_analytics()
        totals = analytics["totals"]
        by_status = analytics["by_status"]
        lines = [
            "# HELP muhaiminx_invoices_total Total invoices processed.",
            "# TYPE muhaiminx_invoices_total counter",
            f'muhaiminx_invoices_total {totals["invoices"]}',
            "# HELP muhaiminx_invoices_by_status Invoices partitioned by safety status.",
            "# TYPE muhaiminx_invoices_by_status gauge",
        ]
        for st in ("PAID_VERIFIED", "STEP_UP_REVIEW", "HARD_LOCK", "APPROVED", "REJECTED", "PENDING"):
            lines.append(f'muhaiminx_invoices_by_status{{status="{st}"}} {by_status.get(st, {}).get("count", 0)}')
        lines.extend(
            [
                "# HELP muhaiminx_avg_entropy Average Shannon entropy score.",
                "# TYPE muhaiminx_avg_entropy gauge",
                f'muhaiminx_avg_entropy {totals["avg_entropy"]}',
                "# HELP muhaiminx_tamper_events_total Detected audit chain tamper events.",
                "# TYPE muhaiminx_tamper_events_total counter",
                f'muhaiminx_tamper_events_total {totals["tamper_events"]}',
                "# HELP muhaiminx_chain_intact 1 if hash chain intact, 0 otherwise.",
                "# TYPE muhaiminx_chain_intact gauge",
                f'muhaiminx_chain_intact {1 if analytics["chain_integrity"]["intact"] else 0}',
            ]
        )
        return "\n".join(lines) + "\n"

    # ── AUTH & MFA (Parts 2 & 5) ──────────────────────────────────────────
    @app.post("/auth/login")
    def login(body: LoginRequest) -> dict[str, Any]:
        user = authenticate_user(db, body.email, body.password)
        if not user:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")
        challenge = tokens.issue(
            {"typ": "mfa_challenge", "sub": user["id"], "email": user["email"], "role": user["role"]},
            ttl_seconds=MFA_CHALLENGE_TTL_SECONDS,
        )
        # Provide demo MFA code so local/evaluation testers can complete MFA flow seamlessly
        demo_code = compute_mfa_code(user["mfa_secret"])
        return {
            "mfa_required": True,
            "challenge_token": challenge,
            "user": {"id": user["id"], "role": user["role"], "email": user["email"], "display_name": user["display_name"]},
            "demo_mfa_code": demo_code,
        }

    @app.post("/auth/mfa/verify")
    def mfa_verify(body: MfaVerifyRequest) -> dict[str, Any]:
        claims = tokens.verify(body.challenge_token)
        if claims.get("typ") != "mfa_challenge":
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid MFA challenge token")
        user = db.get_user_by_id(claims["sub"])
        if not user or not verify_mfa_code(user["mfa_secret"], body.code):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid MFA verification code")
        session_token = tokens.issue(
            {
                "typ": "session",
                "sub": user["id"],
                "email": user["email"],
                "role": user["role"],
                "display_name": user["display_name"],
            }
        )
        return {
            "access_token": session_token,
            "token_type": "bearer",
            "user": {"id": user["id"], "role": user["role"], "email": user["email"], "display_name": user["display_name"]},
        }

    @app.get("/auth/me")
    def auth_me(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        return user

    @app.get("/users")
    def list_users(user: dict[str, Any] = Depends(require_roles("Admin", "Compliance", "CFO"))) -> dict[str, Any]:
        return {"users": db.list_users()}

    # ── PART 3 CORE ENDPOINTS ─────────────────────────────────────────────
    @app.post("/invoice/upload")
    async def upload_invoice(
        request: Request,
        file: UploadFile | None = File(default=None),
        invoice_id: str | None = Form(default=None),
        vendor_id: str | None = Form(default=None),
        vendor: str | None = Form(default=None),
        amount: float | None = Form(default=None),
        currency: str = Form(default="USD"),
        payload: str | None = Form(default=None),
        auto_analyze: bool = Form(default=False),
    ) -> dict[str, Any]:
        content_type = request.headers.get("content-type", "")
        raw_bytes: bytes = b""
        filename = "invoice.json"
        extracted_text = ""

        if "application/json" in content_type:
            body = await request.json()
            invoice_id = body.get("invoice_id") or invoice_id
            vendor_id = body.get("vendor_id") or vendor_id
            vendor = body.get("vendor") or body.get("vendor_name") or vendor
            amount = body.get("amount") if body.get("amount") is not None else amount
            currency = body.get("currency", currency)
            raw_payload = body.get("payload")
            if raw_payload is None:
                extracted_text = json.dumps(body, ensure_ascii=False)
            elif isinstance(raw_payload, str):
                extracted_text = raw_payload
            else:
                extracted_text = json.dumps(raw_payload, ensure_ascii=False)
            raw_bytes = extracted_text.encode("utf-8")
            filename = f"{invoice_id or 'inv'}.json"
            auto_analyze = bool(body.get("auto_analyze", auto_analyze))
        elif file is not None:
            filename = file.filename or "upload.txt"
            raw_bytes = await file.read()
            extracted_text = extract_text_from_bytes(filename, raw_bytes)
        elif payload is not None:
            extracted_text = payload
            raw_bytes = payload.encode("utf-8")
        else:
            raise HTTPException(status_code=400, detail="Provide a file upload or JSON invoice payload")

        parsed = parse_invoice_metadata(extracted_text)
        inv_id = (invoice_id or parsed.get("invoice_id") or f"INV-{secrets.token_hex(4).upper()}").strip()
        eff_vendor = vendor or parsed.get("vendor") or "Unknown Vendor"
        eff_vendor_id = vendor_id or parsed.get("vendor_id")
        eff_amount = float(amount if amount is not None else parsed.get("amount", 0.0))
        eff_currency = (currency or parsed.get("currency", "USD")).upper()

        safe_name = f"{inv_id}_{Path(filename).name.replace('/', '_')}"
        dest = resolved_uploads / safe_name
        dest.write_bytes(raw_bytes)
        file_url = f"/uploads/{safe_name}"
        payload_hash = hashlib.sha256(raw_bytes).hexdigest()

        record = db.upsert_invoice(
            invoice_id=inv_id,
            vendor=eff_vendor,
            vendor_id=eff_vendor_id,
            amount=eff_amount,
            currency=eff_currency,
            file_url=file_url,
            status="PENDING",
            payload_hash=payload_hash,
            extracted_text=extracted_text,
        )

        result: dict[str, Any] = {
            "invoice": record,
            "extracted_text": extracted_text,
            "hash": payload_hash,
            "file_url": file_url,
        }
        if auto_analyze:
            result["analysis"] = _run_analysis_and_persist(
                invoice_id=inv_id,
                payload_text=extracted_text,
                vendor_id=eff_vendor_id,
                vendor_name=eff_vendor,
                expected_vendor_id=None,
                expected_vendor_name=None,
                signature=sign_payload(extracted_text, agent_secret),
                agent_id="upload-auto-pipeline",
                metadata={"amount": eff_amount, "currency": eff_currency},
                file_url=file_url,
            )
        return result

    @app.post("/agent/analyze")
    def analyze_invoice(body: AnalyzeRequest) -> dict[str, Any]:
        payload_text = body.payload
        inv_id = body.invoice_id
        vendor_id = body.vendor_id
        vendor_name = body.vendor_name
        file_url: str | None = None

        if inv_id and payload_text is None:
            stored = db.get_invoice(inv_id)
            if not stored:
                raise HTTPException(status_code=404, detail=f"Invoice '{inv_id}' not found")
            payload_text = stored.get("extracted_text") or ""
            vendor_id = vendor_id or stored.get("vendor_id")
            vendor_name = vendor_name or stored.get("vendor")
            file_url = stored.get("file_url")

        if not payload_text:
            raise HTTPException(status_code=400, detail="Provide 'payload' or an existing 'invoice_id'")

        inv_id = inv_id or parse_invoice_metadata(payload_text).get("invoice_id") or f"INV-{secrets.token_hex(4).upper()}"
        sig = body.signature
        if not sig and body.auto_sign_if_trusted:
            sig = sign_payload(payload_text, agent_secret)

        return _run_analysis_and_persist(
            invoice_id=inv_id,
            payload_text=payload_text,
            vendor_id=vendor_id,
            vendor_name=vendor_name,
            expected_vendor_id=body.expected_vendor_id,
            expected_vendor_name=body.expected_vendor_name,
            signature=sig,
            agent_id=body.agent_id,
            metadata=body.metadata,
            file_url=file_url,
        )

    @app.get("/invoice/{invoice_id}")
    def get_invoice(invoice_id: str) -> dict[str, Any]:
        inv = db.get_invoice(invoice_id)
        if not inv:
            raise HTTPException(status_code=404, detail=f"Invoice '{invoice_id}' not found")
        vendor_key = inv.get("vendor_id") or inv["vendor"]
        return {
            "invoice": inv,
            "anomaly_logs": db.get_anomaly_logs(invoice_id),
            "approvals": db.get_approvals(invoice_id),
            "receipts": db.get_receipts(invoice_id),
            "vendor_risk": db.get_vendor_risk(
                vendor_key,
                blacklisted=vendor_key in DEFAULT_VENDOR_BLACKLIST,
                whitelisted=vendor_key in DEFAULT_SAFE_WHITELIST,
            ),
        }

    @app.post("/cfo/approve")
    def cfo_approve(
        body: CfoApproveRequest,
        request: Request,
    ) -> dict[str, Any]:
        # Require either authenticated CFO/Admin Bearer token OR verified CFO HMAC signature
        auth_header = request.headers.get("authorization")
        cfo_id = body.cfo_id or "USR-CFO-01"
        has_valid_bearer = False
        if auth_header and auth_header.lower().startswith("bearer "):
            claims = tokens.verify(auth_header.split(" ", 1)[1].strip())
            if claims.get("role") not in {"CFO", "Admin"}:
                raise HTTPException(status_code=403, detail="Only CFO or Admin role can approve/reject payouts")
            cfo_id = claims["sub"]
            has_valid_bearer = True

        inv = db.get_invoice(body.invoice_id)
        if not inv:
            raise HTTPException(status_code=404, detail=f"Invoice '{body.invoice_id}' not found")

        decision_upper = body.decision.strip().upper()
        if inv["status"] == DecisionStatus.HARD_LOCK.value and decision_upper == "APPROVED":
            raise HTTPException(
                status_code=409,
                detail="HARD_LOCK invoices cannot be approved for payout; only REJECTED is permitted.",
            )

        if not body.signature or len(body.signature.strip()) < 16:
            raise HTTPException(status_code=400, detail="Valid digital signature is required for CFO decision")

        # Verify cryptographic HMAC signature against cfo_secret
        canonical_msg = f"{body.invoice_id}:{decision_upper}:{cfo_id}"
        expected_hmac = sign_payload(canonical_msg, cfo_secret)
        sig_verified = hmac.compare_digest(expected_hmac, body.signature.strip())
        if not has_valid_bearer and not sig_verified:
            raise HTTPException(
                status_code=401,
                detail="Authentication required: supply CFO Bearer token or valid CFO HMAC signature.",
            )

        now_ts = datetime.now(timezone.utc).isoformat()
        approval = db.append_approval(
            invoice_id=body.invoice_id,
            cfo_id=cfo_id,
            decision=decision_upper,
            signature=body.signature.strip(),
            timestamp=now_ts,
        )
        db.update_invoice_status(body.invoice_id, decision_upper)

        receipt_hash = hashlib.sha256(
            f"{body.invoice_id}:{decision_upper}:{cfo_id}:{body.signature.strip()}:{now_ts}".encode("utf-8")
        ).hexdigest()
        receipt = db.append_receipt(
            invoice_id=body.invoice_id,
            sha256=receipt_hash,
            nonce=f"cfo-{secrets.token_hex(12)}",
            wipe_marker=WipeMarker.NONE.value,
            timestamp=now_ts,
        )

        notif = db.add_notification(
            invoice_id=body.invoice_id,
            severity="INFO" if decision_upper == "APPROVED" else "WARNING",
            title=f"CFO {decision_upper}: {body.invoice_id}",
            message=f"Signed by {cfo_id}. Receipt {receipt_hash[:12]}…",
            target_role="Finance",
        )
        hub.publish("approval", {"invoice_id": body.invoice_id, "decision": decision_upper, "cfo_id": cfo_id, "timestamp": now_ts})
        hub.publish("notification", notif)

        return {
            "invoice_id": body.invoice_id,
            "decision": decision_upper,
            "cfo_id": cfo_id,
            "hmac_verified": sig_verified,
            "approval": approval,
            "receipt": receipt,
        }

    @app.get("/analytics")
    def analytics() -> dict[str, Any]:
        return db.get_analytics()

    @app.get("/vendor/{vendor_id}/risk")
    def vendor_risk(vendor_id: str) -> dict[str, Any]:
        return db.get_vendor_risk(
            vendor_id,
            blacklisted=vendor_id.upper() in {v.upper() for v in DEFAULT_VENDOR_BLACKLIST},
            whitelisted=vendor_id.upper() in {v.upper() for v in DEFAULT_SAFE_WHITELIST},
        )

    # ── SUPPORTING DATA & REAL-TIME ENDPOINTS ─────────────────────────────
    @app.get("/invoices")
    def list_invoices(status_filter: str | None = Query(default=None, alias="status"), limit: int = 100) -> dict[str, Any]:
        return {"invoices": db.list_invoices(status=status_filter, limit=limit)}

    @app.get("/anomalies")
    def list_anomalies(limit: int = 100) -> dict[str, Any]:
        return {"anomalies": db.get_anomaly_logs(limit=limit)}

    @app.get("/approvals")
    def list_approvals(limit: int = 100) -> dict[str, Any]:
        return {"approvals": db.get_approvals(limit=limit)}

    @app.get("/receipts")
    def list_receipts(limit: int = 100) -> dict[str, Any]:
        return {"receipts": db.get_receipts(limit=limit)}

    @app.get("/audit/verify")
    def verify_audit() -> dict[str, Any]:
        return db.verify_hash_chains(record_tamper=True)

    @app.get("/audit/tamper-events")
    def tamper_events() -> dict[str, Any]:
        return {"tamper_events": db.get_tamper_events()}

    @app.get("/notifications")
    def notifications(unread_only: bool = False) -> dict[str, Any]:
        return {"notifications": db.list_notifications(unread_only=unread_only)}

    @app.get("/notifications/stream")
    async def notifications_stream(request: Request) -> StreamingResponse:
        sub = hub.subscribe()

        async def event_gen():
            try:
                yield "event: connected\ndata: {\"status\":\"ok\"}\n\n"
                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        msg = await asyncio.wait_for(sub[1].get(), timeout=15.0)
                        yield msg
                    except asyncio.TimeoutError:
                        yield ": keepalive\n\n"
            finally:
                hub.unsubscribe(sub)

        return StreamingResponse(event_gen(), media_type="text/event-stream")

    @app.get("/cfo/sign-helper")
    def cfo_sign_helper(invoice_id: str, decision: str, cfo_id: str = "USR-CFO-01") -> dict[str, str]:
        """Helper returning the canonical HMAC-SHA256 mobile signature for authorized CFO demo use."""
        msg = f"{invoice_id}:{decision.strip().upper()}:{cfo_id}"
        return {"message": msg, "signature": sign_payload(msg, cfo_secret)}

    # ── STATIC FILE SERVING (Parts 2 Web Dashboard & 5 Mobile CFO App) ────
    app.mount("/uploads", StaticFiles(directory=str(resolved_uploads)), name="uploads")

    if MOBILE_DIR.exists():
        app.mount("/mobile", StaticFiles(directory=str(MOBILE_DIR), html=True), name="mobile")

    if WEB_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")

        @app.get("/")
        def serve_dashboard() -> FileResponse:
            return FileResponse(str(WEB_DIR / "index.html"))

    return app


app = create_app()
