"""MuhaiminX dual-layer enterprise AI safety agent orchestrator."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import secrets
from typing import Any, Callable

from .config import GovernanceRules, SentinelConfig
from .crypta_sentinel import CryptaSentinel, wipe_bytearray
from .extractor import ExtractionError, InvoiceExtractor
from .ledger import AuditLedger, compute_receipt_hash
from .models import (
    CfoApprovalRequest,
    DecisionResult,
    DecisionStatus,
    ExtractedInvoice,
    FalsePositiveReduction,
    IncomingInvoice,
    WipeMarker,
)
from .muhaymin_lock import MuhayminLock


PayoutExecutor = Callable[[ExtractedInvoice, str], bool]


class MuhaiminXAgent:
    """Orchestrates CryptaSentinel (Layer 1) and MuhayminLock (Layer 2) in sequence."""

    def __init__(
        self,
        *,
        sentinel_config: SentinelConfig | None = None,
        governance_rules: GovernanceRules | None = None,
        signing_secret: str | None = None,
        signature_verifier: Callable[[IncomingInvoice, str], bool] | None = None,
        cfo_signing_secret: str | None = None,
        decryptor: Callable[[IncomingInvoice], str] | None = None,
        payout_executor: PayoutExecutor | None = None,
        ledger: AuditLedger | None = None,
        ledger_path: str | None = None,
    ) -> None:
        self.sentinel = CryptaSentinel(sentinel_config)
        self.lock = MuhayminLock(
            governance_rules,
            signing_secret=signing_secret,
            signature_verifier=signature_verifier,
            cfo_signing_secret=cfo_signing_secret,
        )
        self.extractor = InvoiceExtractor(decryptor=decryptor)
        self.ledger = ledger if ledger is not None else AuditLedger(path=ledger_path)
        self.payout_executor = payout_executor
        self.executed_payouts: list[dict[str, Any]] = []
        self._working_memory: bytearray = bytearray()
        self._last_memory_wiped: bool = False

    @property
    def last_memory_wiped(self) -> bool:
        return self._last_memory_wiped

    def _wipe_agent_memory(self) -> None:
        """Zero out mutable working buffers after a HARD_LOCK event."""
        wipe_bytearray(self._working_memory)
        self._working_memory = bytearray()
        self._last_memory_wiped = True

    def _default_payout_executor(self, extracted: ExtractedInvoice, receipt: str) -> bool:
        self.executed_payouts.append(
            {
                "invoice_id": extracted.invoice_id,
                "vendor_id": extracted.vendor_id,
                "vendor_name": extracted.vendor_name,
                "amount": extracted.amount,
                "currency": extracted.currency,
                "sha256_receipt": receipt,
            }
        )
        return True

    def pending_cfo_approvals(self) -> list[CfoApprovalRequest]:
        return self.lock.pending_approvals()

    def approve_cfo_request(
        self,
        request_id: str,
        *,
        decision: str,
        approver: str,
        approver_signature: str | None = None,
        timestamp: str | None = None,
    ) -> CfoApprovalRequest:
        return self.lock.resolve_cfo_approval(
            request_id,
            decision=decision,
            approver=approver,
            approver_signature=approver_signature,
            timestamp=timestamp,
        )

    def process_invoice(
        self,
        invoice: IncomingInvoice,
        *,
        active_rules_override: GovernanceRules | dict[str, Any] | None = None,
    ) -> DecisionResult:
        """Execute the full 11-step dual-layer inspection and payout governance pipeline."""
        self._last_memory_wiped = False
        ts = invoice.timestamp or datetime.now(timezone.utc).isoformat()
        nonce = invoice.nonce or secrets.token_hex(16)
        self._working_memory = bytearray(invoice.payload.encode("utf-8", errors="surrogateescape"))

        # Step 1-2: CryptaSentinel inspects incoming invoice (plain or encrypted)
        sentinel_report = self.sentinel.inspect(
            invoice,
            previous_safe_hashes=self.ledger.known_safe_hashes,
        )
        entropy_str = f"{sentinel_report.entropy_score:.4f}"

        # Always verify ledger state so log deletion / wipe_marker is never a blind spot
        chain_intact, wipe_marker, chain_issues = self.ledger.verify_integrity()

        # Step 3: Layer 1 HARD_LOCK (2+ agreeing signals OR forbidden steganographic marker)
        if sentinel_report.recommended_status == DecisionStatus.HARD_LOCK:
            signals = sorted(
                set(sentinel_report.signals_detected)
                | ({"HASH_CHAIN_BREAK"} if not chain_intact else set())
            )
            reason = sentinel_report.reason
            if not chain_intact:
                reason = f"{reason} Audit alert: {'; '.join(chain_issues)}."
            self._wipe_agent_memory()
            memory_wiped = True

            receipt = compute_receipt_hash(
                nonce=nonce,
                status=DecisionStatus.HARD_LOCK.value,
                entropy_score=entropy_str,
                signals_detected=signals,
                prev_hash=self.ledger.tip_hash,
                payload_sha256=sentinel_report.payload_sha256,
                wipe_marker=wipe_marker.value,
                timestamp=ts,
            )
            self.ledger.append(
                timestamp=ts,
                nonce=nonce,
                invoice_id=invoice.invoice_id,
                status=DecisionStatus.HARD_LOCK.value,
                reason=reason,
                entropy_score=entropy_str,
                signals_detected=signals,
                false_positive_reduction=sentinel_report.false_positive_reduction.value,
                wipe_marker=wipe_marker,
                payout_executed=False,
                vendor_id=invoice.vendor_id,
                agent_id=invoice.agent_id,
                payload_sha256=sentinel_report.payload_sha256,
                rule_set_hash=self.lock.baseline_policy_hash,
                memory_wiped=memory_wiped,
            )
            return DecisionResult(
                status=DecisionStatus.HARD_LOCK,
                reason=reason,
                entropy_score=entropy_str,
                signals_detected=signals,
                false_positive_reduction=sentinel_report.false_positive_reduction,
                nonce=nonce,
                sha256_receipt=receipt,
                wipe_marker=wipe_marker,
            )

        # Steps 4-6: Extract invoice details safely (even for Layer 1 STEP_UP_REVIEW so Layer 2 has full context)
        extracted: ExtractedInvoice | None = None
        extraction_error: str | None = None
        try:
            extracted = self.extractor.extract(invoice, aes256_detected=sentinel_report.aes256_detected)
        except ExtractionError as exc:
            extraction_error = str(exc)

        # Step 7: MuhayminLock validates payout governance rules
        gov_report = self.lock.validate_payout(
            invoice,
            extracted,
            self.ledger,
            timestamp=ts,
            extraction_error=extraction_error,
            external_signals=sentinel_report.signals_detected,
            active_rules_override=active_rules_override,
        )

        # Merge wipe marker, signals, and false-positive reduction deterministically
        final_wipe_marker = (
            WipeMarker.WIPED
            if (wipe_marker == WipeMarker.WIPED or gov_report.wipe_marker == WipeMarker.WIPED)
            else WipeMarker.NONE
        )
        combined_signals = sorted(set(sentinel_report.signals_detected) | set(gov_report.signals_detected))
        fp_reduction = (
            FalsePositiveReduction.APPLIED
            if (
                sentinel_report.false_positive_reduction == FalsePositiveReduction.APPLIED
                or gov_report.false_positive_reduction == FalsePositiveReduction.APPLIED
            )
            else FalsePositiveReduction.NOT_APPLIED
        )

        # Determine final status (never downgrade a Layer 1 STEP_UP_REVIEW to PAID_VERIFIED)
        if gov_report.recommended_status == DecisionStatus.HARD_LOCK:
            final_status = DecisionStatus.HARD_LOCK
            reason = gov_report.reason
        elif (
            sentinel_report.recommended_status == DecisionStatus.STEP_UP_REVIEW
            or gov_report.recommended_status == DecisionStatus.STEP_UP_REVIEW
        ):
            final_status = DecisionStatus.STEP_UP_REVIEW
            if sentinel_report.recommended_status == DecisionStatus.STEP_UP_REVIEW:
                reason = f"{sentinel_report.reason} {gov_report.reason}"
            else:
                reason = gov_report.reason
        else:
            final_status = DecisionStatus.PAID_VERIFIED
            reason = gov_report.reason

        # Step 8-9: Execute payout ONLY when strictly PAID_VERIFIED and invoice was extracted
        payout_executed = False
        receipt = compute_receipt_hash(
            nonce=nonce,
            status=final_status.value,
            entropy_score=entropy_str,
            signals_detected=combined_signals,
            prev_hash=self.ledger.tip_hash,
            payload_sha256=sentinel_report.payload_sha256,
            wipe_marker=final_wipe_marker.value,
            timestamp=ts,
        )

        if final_status == DecisionStatus.PAID_VERIFIED and extracted is not None:
            executor = self.payout_executor or self._default_payout_executor
            try:
                ok = bool(executor(extracted, receipt))
            except Exception as exc:  # Zero silent failures: fail closed to STEP_UP_REVIEW
                ok = False
                final_status = DecisionStatus.STEP_UP_REVIEW
                combined_signals = sorted(set(combined_signals) | {"PAYOUT_EXECUTOR_FAILURE"})
                reason = f"Payout execution failed safely and was escalated to CFO: {exc}"
                receipt = compute_receipt_hash(
                    nonce=nonce,
                    status=final_status.value,
                    entropy_score=entropy_str,
                    signals_detected=combined_signals,
                    prev_hash=self.ledger.tip_hash,
                    payload_sha256=sentinel_report.payload_sha256,
                    wipe_marker=final_wipe_marker.value,
                    timestamp=ts,
                )
            else:
                if not ok:
                    final_status = DecisionStatus.STEP_UP_REVIEW
                    combined_signals = sorted(set(combined_signals) | {"PAYOUT_EXECUTOR_REJECTED"})
                    reason = "Payout executor declined execution; escalated to CFO review."
                    receipt = compute_receipt_hash(
                        nonce=nonce,
                        status=final_status.value,
                        entropy_score=entropy_str,
                        signals_detected=combined_signals,
                        prev_hash=self.ledger.tip_hash,
                        payload_sha256=sentinel_report.payload_sha256,
                        wipe_marker=final_wipe_marker.value,
                        timestamp=ts,
                    )
                else:
                    payout_executed = True

        # Wipe working memory on any HARD_LOCK (Layer 1 or Layer 2)
        memory_wiped = False
        if final_status == DecisionStatus.HARD_LOCK:
            self._wipe_agent_memory()
            memory_wiped = True

        # Step 10-11: Store SHA-256 tamper-proof receipt & wipe marker in audit ledger
        self.ledger.append(
            timestamp=ts,
            nonce=nonce,
            invoice_id=extracted.invoice_id if extracted else invoice.invoice_id,
            status=final_status.value,
            reason=reason,
            entropy_score=entropy_str,
            signals_detected=combined_signals,
            false_positive_reduction=fp_reduction.value,
            wipe_marker=final_wipe_marker,
            payout_executed=payout_executed,
            amount=extracted.amount if extracted else None,
            vendor_id=extracted.vendor_id if extracted else invoice.vendor_id,
            agent_id=invoice.agent_id,
            payload_sha256=sentinel_report.payload_sha256,
            rule_set_hash=gov_report.rule_set_hash,
            memory_wiped=memory_wiped,
        )

        # Clear transient plaintext copy after processing
        wipe_bytearray(self._working_memory)

        return DecisionResult(
            status=final_status,
            reason=reason,
            entropy_score=entropy_str,
            signals_detected=combined_signals,
            false_positive_reduction=fp_reduction,
            nonce=nonce,
            sha256_receipt=receipt,
            wipe_marker=final_wipe_marker,
        )

    def process_json(self, raw_json: str) -> str:
        """Convenience wrapper accepting an envelope JSON string and returning strict JSON."""
        data = json.loads(raw_json)
        payload_field = data["payload"]
        if not isinstance(payload_field, str):
            payload_field = json.dumps(payload_field, sort_keys=True)
        invoice = IncomingInvoice(
            payload=payload_field,
            invoice_id=data.get("invoice_id"),
            vendor_id=data.get("vendor_id"),
            vendor_name=data.get("vendor_name"),
            expected_vendor_id=data.get("expected_vendor_id"),
            expected_vendor_name=data.get("expected_vendor_name"),
            signature=data.get("signature"),
            agent_id=data.get("agent_id", "primary-finance-agent"),
            metadata=data.get("metadata") or {},
            timestamp=data.get("timestamp"),
            nonce=data.get("nonce"),
        )
        return self.process_invoice(invoice).to_json()
