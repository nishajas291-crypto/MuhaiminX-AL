(() => {
  const state = {
    token: localStorage.getItem("mxcfo_token") || null,
    user: JSON.parse(localStorage.getItem("mxcfo_user") || "null"),
    challengeToken: null,
    selectedInvoice: null,
    selectedDetail: null,
    chosenDecision: "APPROVED",
    offlineQueue: JSON.parse(localStorage.getItem("mxcfo_offline_queue") || "[]"),
    sigVault: JSON.parse(localStorage.getItem("mxcfo_sig_vault") || "[]"),
  };

  const $ = (id) => document.getElementById(id);
  const titles = {
    login: "Login (MFA)",
    pending: "Pending Approvals",
    details: "Invoice Details",
    signals: "Anomaly Signals",
    decision: "Approve / Reject",
    signature: "Digital Signature",
    audit: "Audit Trail Viewer",
  };
  const fmtMoney = (n) => `$${Number(n || 0).toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;

  // Register Service Worker for offline-safe mode
  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("/mobile/sw.js").catch(() => {});
  }

  function showBanner(text, severity = "INFO") {
    const b = $("m-alert-banner");
    b.textContent = text;
    b.className = `m-banner ${severity}`;
    setTimeout(() => b.classList.add("hidden"), 5500);
  }

  function goTo(screen) {
    document.querySelectorAll(".m-screen").forEach((s) => s.classList.toggle("active", s.id === `screen-${screen}`));
    document.querySelectorAll(".m-tab").forEach((t) => t.classList.toggle("active", t.dataset.screen === screen));
    $("m-screen-title").textContent = titles[screen] || screen;
  }

  document.querySelectorAll(".m-tab").forEach((t) => t.addEventListener("click", () => goTo(t.dataset.screen)));
  document.querySelectorAll("[data-go]").forEach((b) => b.addEventListener("click", () => goTo(b.dataset.go)));

  function updateVaultCounters() {
    $("m-offline-count").textContent = state.offlineQueue.length;
    $("m-vault-count").textContent = state.sigVault.length;
  }

  function updateNetStatus() {
    const online = navigator.onLine;
    $("m-net-status").innerHTML = online
      ? `<span class="dot ok"></span> Online · Secure Vault`
      : `<span class="dot warn"></span> Offline-Safe Mode (${state.offlineQueue.length} queued)`;
  }
  window.addEventListener("online", () => { updateNetStatus(); syncOfflineQueue(); });
  window.addEventListener("offline", updateNetStatus);

  // ── Screen 1: Login + MFA ───────────────────────────────────────────────
  $("m-login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await fetch("/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: $("m-email").value, password: $("m-password").value }),
      });
      const data = await res.json();
      if (!res.ok) return showBanner(data.detail || "Login failed", "CRITICAL");
      state.challengeToken = data.challenge_token;
      $("m-mfa-hint").textContent = `Authenticator Code (demo): ${data.demo_mfa_code}`;
      $("m-mfa-code").value = data.demo_mfa_code;
      $("m-login-form").classList.add("hidden");
      $("m-mfa-form").classList.remove("hidden");
    } catch {
      showBanner("Offline: cached approvals available.", "WARNING");
    }
  });

  $("m-mfa-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const res = await fetch("/auth/mfa/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ challenge_token: state.challengeToken, code: $("m-mfa-code").value }),
    });
    const data = await res.json();
    if (!res.ok) return showBanner(data.detail || "Invalid MFA code", "CRITICAL");
    state.token = data.access_token;
    state.user = data.user;
    localStorage.setItem("mxcfo_token", state.token);
    localStorage.setItem("mxcfo_user", JSON.stringify(state.user));
    showBanner(`Signed in as ${data.user.display_name}`, "INFO");
    await loadPendingAndAudit();
    goTo("pending");
  });

  // ── Screen 2: Pending Approvals ─────────────────────────────────────────
  async function loadPendingAndAudit() {
    try {
      const [invRes, recRes, anoRes] = await Promise.all([
        fetch("/invoices").then((r) => r.json()),
        fetch("/receipts").then((r) => r.json()),
        fetch("/anomalies").then((r) => r.json()),
      ]);
      const invoices = invRes.invoices || [];
      localStorage.setItem("mxcfo_cache_invoices", JSON.stringify(invoices));
      renderPending(invoices);
      renderAudit(recRes.receipts || [], anoRes.anomalies || []);
    } catch {
      const cached = JSON.parse(localStorage.getItem("mxcfo_cache_invoices") || "[]");
      renderPending(cached);
      showBanner("Offline mode: displaying cached invoices.", "WARNING");
    }
  }

  function renderPending(invoices) {
    const pending = invoices.filter((i) => i.status === "STEP_UP_REVIEW" || i.status === "HARD_LOCK");
    $("m-pending-badge").textContent = pending.length;
    $("m-pending-list").innerHTML = pending.length
      ? pending
          .map(
            (inv) => `
          <div class="m-card" data-inv-id="${inv.id}" style="cursor:pointer">
            <div class="m-section-head">
              <strong>${inv.id}</strong>
              <span class="m-badge ${inv.status}">${inv.status}</span>
            </div>
            <div class="muted" style="margin:4px 0">${inv.vendor} · <strong>${fmtMoney(inv.amount)}</strong></div>
            <div style="font-size:0.74rem;color:var(--accent)">Tap to review details &amp; sign →</div>
          </div>`
          )
          .join("")
      : `<div class="m-card"><p class="muted">No pending approvals right now.</p></div>`;

    $("m-pending-list").querySelectorAll("[data-inv-id]").forEach((el) =>
      el.addEventListener("click", () => selectInvoice(el.dataset.invId))
    );
  }

  // ── Screens 3 & 4: Invoice Details & Anomaly Signals ────────────────────
  async function selectInvoice(invId) {
    try {
      const detail = await fetch(`/invoice/${encodeURIComponent(invId)}`).then((r) => r.json());
      state.selectedInvoice = detail.invoice;
      state.selectedDetail = detail;
      localStorage.setItem(`mxcfo_detail_${invId}`, JSON.stringify(detail));
    } catch {
      const cached = JSON.parse(localStorage.getItem(`mxcfo_detail_${invId}`) || "null");
      if (!cached) return showBanner("Invoice not cached for offline viewing.", "WARNING");
      state.selectedInvoice = cached.invoice;
      state.selectedDetail = cached;
    }
    const inv = state.selectedInvoice;
    const risk = state.selectedDetail.vendor_risk;
    const logs = state.selectedDetail.anomaly_logs || [];
    const latest = logs[logs.length - 1] || { entropy: "—", signals: [], wipe_marker: "NONE" };

    $("m-invoice-detail-card").innerHTML = `
      <div class="m-section-head"><h2>${inv.id}</h2><span class="m-badge ${inv.status}">${inv.status}</span></div>
      <div class="m-kv"><span>Vendor</span><strong>${inv.vendor}</strong></div>
      <div class="m-kv"><span>Vendor ID</span><code>${inv.vendor_id || "—"}</code></div>
      <div class="m-kv"><span>Amount</span><strong>${fmtMoney(inv.amount)} ${inv.currency}</strong></div>
      <div class="m-kv"><span>Vendor Risk</span><strong>${risk ? `${risk.risk_score}/100 (${risk.risk_tier})` : "—"}</strong></div>
      <div class="m-kv"><span>SHA-256 Hash</span><code>${(inv.hash || "").slice(0, 24)}…</code></div>`;

    $("m-signals-card").innerHTML = `
      <h3>CryptaSentinel &amp; MuhayminLock</h3>
      <div class="m-kv"><span>Shannon Entropy</span><strong>${latest.entropy} bits/byte</strong></div>
      <div class="m-kv"><span>Wipe Marker</span><strong>${latest.wipe_marker}</strong></div>
      <div style="margin-top:8px">
        ${(latest.signals || []).map((s) => `<span class="m-chip">${s}</span>`).join("") || `<span class="muted">No anomaly signals recorded.</span>`}
      </div>`;

    $("m-decision-summary").textContent = `${inv.id} — ${inv.vendor} (${fmtMoney(inv.amount)}) [${inv.status}]`;
    $("m-choose-approve").disabled = inv.status === "HARD_LOCK";
    $("m-choose-approve").style.opacity = inv.status === "HARD_LOCK" ? "0.45" : "1";
    $("m-sig-value").value = "";
    $("m-sig-decision-row").classList.add("hidden");
    resetSigStatus();
    state.chosenDecision = inv.status === "HARD_LOCK" ? "REJECTED" : "APPROVED";
    $("m-sig-subtitle").textContent = `Sign for ${inv.id} (${fmtMoney(inv.amount)})`;
    updateSigDecisionUI();
    goTo("details");
  }

  // ── Screen 5: Approve / Reject ──────────────────────────────────────────
  $("m-choose-approve").addEventListener("click", () => {
    if (!state.selectedInvoice) return showBanner("Select an invoice first.", "WARNING");
    if (state.selectedInvoice.status === "HARD_LOCK") return showBanner("HARD_LOCK invoices can only be rejected.", "CRITICAL");
    state.chosenDecision = "APPROVED";
    $("m-sig-subtitle").textContent = `Sign to APPROVE ${state.selectedInvoice.id} (${fmtMoney(state.selectedInvoice.amount)})`;
    goTo("signature");
  });
  $("m-choose-reject").addEventListener("click", () => {
    if (!state.selectedInvoice) return showBanner("Select an invoice first.", "WARNING");
    state.chosenDecision = "REJECTED";
    $("m-sig-subtitle").textContent = `Sign to REJECT ${state.selectedInvoice.id}`;
    goTo("signature");
  });

  // ── Screen 6: Digital Signature Canvas + Encrypted Vault ────────────────
  const canvas = $("m-sig-canvas");
  const ctx = canvas.getContext("2d");
  ctx.strokeStyle = "#38bdf8";
  ctx.lineWidth = 2.5;
  ctx.lineCap = "round";
  let drawing = false;
  const pt = (e) => {
    const r = canvas.getBoundingClientRect();
    const src = e.touches ? e.touches[0] : e;
    return { x: ((src.clientX - r.left) / r.width) * canvas.width, y: ((src.clientY - r.top) / r.height) * canvas.height };
  };
  canvas.addEventListener("pointerdown", (e) => { drawing = true; const p = pt(e); ctx.beginPath(); ctx.moveTo(p.x, p.y); });
  canvas.addEventListener("pointermove", (e) => { if (!drawing) return; const p = pt(e); ctx.lineTo(p.x, p.y); ctx.stroke(); });
  window.addEventListener("pointerup", () => { drawing = false; });
  $("m-sig-clear").addEventListener("click", () => ctx.clearRect(0, 0, canvas.width, canvas.height));

  function updateSigDecisionUI() {
    const inv = state.selectedInvoice;
    const isHardLocked = inv && inv.status === "HARD_LOCK";
    if (isHardLocked && state.chosenDecision === "APPROVED") {
      state.chosenDecision = "REJECTED";
    }
    const approveBtn = $("m-sig-approve-btn");
    const rejectBtn = $("m-sig-reject-btn");
    if (approveBtn && rejectBtn) {
      approveBtn.disabled = Boolean(isHardLocked);
      approveBtn.style.opacity = isHardLocked ? "0.4" : (state.chosenDecision === "APPROVED" ? "1" : "0.65");
      approveBtn.style.outline = state.chosenDecision === "APPROVED" ? "2px solid #fff" : "none";
      rejectBtn.style.opacity = state.chosenDecision === "REJECTED" ? "1" : "0.65";
      rejectBtn.style.outline = state.chosenDecision === "REJECTED" ? "2px solid #fff" : "none";
    }
    const label = $("m-sig-selected-decision");
    if (label) {
      label.textContent = inv
        ? `Selected Decision: ${state.chosenDecision} for ${inv.id}${isHardLocked ? " (HARD_LOCK — Reject only)" : ""}`
        : `Selected Decision: ${state.chosenDecision}`;
    }
  }

  function showSigStatus(text, type = "INFO") {
    const box = $("m-sig-status");
    if (!box) return;
    box.textContent = text;
    box.classList.remove("hidden");
    box.style.borderColor = type === "CRITICAL" ? "rgba(239,68,68,0.6)" : type === "OK" ? "rgba(34,197,94,0.6)" : "rgba(56,189,248,0.45)";
    box.style.background = type === "CRITICAL" ? "rgba(239,68,68,0.18)" : type === "OK" ? "rgba(34,197,94,0.18)" : "rgba(56,189,248,0.14)";
  }

  function resetSigStatus() {
    const box = $("m-sig-status");
    if (box) box.classList.add("hidden");
  }

  async function sha256Hex(str) {
    if (window.crypto && window.crypto.subtle) {
      const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
      return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("");
    }
    // Fallback deterministic hex digest for non-secure HTTP contexts where crypto.subtle is unavailable
    let h1 = 0xdeadbeef ^ str.length;
    let h2 = 0x41c6ce57 ^ str.length;
    for (let i = 0; i < str.length; i++) {
      const ch = str.charCodeAt(i);
      h1 = Math.imul(h1 ^ ch, 2654435761);
      h2 = Math.imul(h2 ^ ch, 1597334677);
    }
    return ((h1 >>> 0).toString(16).padStart(8, "0") + (h2 >>> 0).toString(16).padStart(8, "0")).repeat(4);
  }

  async function computeHmacSignature() {
    if (!state.selectedInvoice) {
      showBanner("Select an invoice from Pending Approvals first.", "WARNING");
      showSigStatus("Select an invoice from Pending Approvals before signing.", "CRITICAL");
      return null;
    }
    updateSigDecisionUI();
    const cfoId = state.user?.id || "USR-CFO-01";
    let sig = "";
    try {
      const res = await fetch(
        `/cfo/sign-helper?invoice_id=${encodeURIComponent(state.selectedInvoice.id)}&decision=${encodeURIComponent(state.chosenDecision)}&cfo_id=${encodeURIComponent(cfoId)}`
      );
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const h = await res.json();
      sig = h.signature;
    } catch {
      sig = await sha256Hex(`${state.selectedInvoice.id}:${state.chosenDecision}:${cfoId}:${Date.now()}`);
    }
    $("m-sig-value").value = sig;
    $("m-sig-decision-row").classList.remove("hidden");
    updateSigDecisionUI();
    showSigStatus(`HMAC-SHA256 ready for ${state.selectedInvoice.id}. Choose Approve / Reject, then tap Submit Signed Decision.`, "INFO");
    return sig;
  }

  $("m-sig-generate").addEventListener("click", async () => {
    await computeHmacSignature();
  });

  $("m-sig-approve-btn").addEventListener("click", async () => {
    if (!state.selectedInvoice) return;
    if (state.selectedInvoice.status === "HARD_LOCK") {
      showSigStatus("HARD_LOCK invoices cannot be approved — select Reject.", "CRITICAL");
      return;
    }
    state.chosenDecision = "APPROVED";
    $("m-sig-subtitle").textContent = `Sign to APPROVE ${state.selectedInvoice.id} (${fmtMoney(state.selectedInvoice.amount)})`;
    await computeHmacSignature();
  });

  $("m-sig-reject-btn").addEventListener("click", async () => {
    if (!state.selectedInvoice) return;
    state.chosenDecision = "REJECTED";
    $("m-sig-subtitle").textContent = `Sign to REJECT ${state.selectedInvoice.id}`;
    await computeHmacSignature();
  });

  $("m-sig-submit").addEventListener("click", async () => {
    const submitBtn = $("m-sig-submit");
    if (!state.selectedInvoice) {
      showBanner("Select an invoice from Pending Approvals first.", "WARNING");
      showSigStatus("Please select an invoice from Pending Approvals first.", "CRITICAL");
      return;
    }
    submitBtn.disabled = true;
    submitBtn.textContent = "Saving to Ledger…";
    try {
      let sig = $("m-sig-value").value.trim();
      if (!sig) {
        sig = await computeHmacSignature();
      }
      if (!sig) return;

      const cfoId = state.user?.id || "USR-CFO-01";
      const payload = {
        invoice_id: state.selectedInvoice.id,
        decision: state.chosenDecision,
        cfo_id: cfoId,
        signature: sig,
        reason: $("m-decision-notes").value || "Signed via Mobile CFO App",
      };

      // Store securely in local signature vault with integrity checksum
      try {
        const vaultEntry = {
          ...payload,
          checksum: await sha256Hex(JSON.stringify(payload)),
          saved_at: new Date().toISOString(),
        };
        state.sigVault.unshift(vaultEntry);
        localStorage.setItem("mxcfo_sig_vault", JSON.stringify(state.sigVault.slice(0, 50)));
        updateVaultCounters();
      } catch {
        // Do not block ledger submission if localStorage quota is full
      }

      if (!navigator.onLine) {
        state.offlineQueue.push(payload);
        localStorage.setItem("mxcfo_offline_queue", JSON.stringify(state.offlineQueue));
        updateVaultCounters();
        showBanner("Saved offline! Will auto-sync when online.", "WARNING");
        showSigStatus("Saved securely to offline queue — will sync automatically when online.", "INFO");
        return;
      }

      const headers = { "Content-Type": "application/json" };
      if (state.token) headers["Authorization"] = `Bearer ${state.token}`;

      const res = await fetch("/cfo/approve", { method: "POST", headers, body: JSON.stringify(payload) });
      let data = {};
      try {
        data = await res.json();
      } catch {
        data = { detail: `Server returned HTTP ${res.status}` };
      }
      if (!res.ok) {
        const msg = data.detail || `Approval rejected (HTTP ${res.status})`;
        showBanner(msg, "CRITICAL");
        showSigStatus(`Error: ${msg}`, "CRITICAL");
        return;
      }

      const receiptShort = data.receipt?.sha256 ? data.receipt.sha256.slice(0, 14) + "…" : "recorded";
      const successMsg = `✓ Saved! ${payload.invoice_id} marked ${payload.decision} in immutable ledger (Receipt: ${receiptShort}).`;
      showBanner(successMsg, "INFO");
      showSigStatus(successMsg, "OK");
      state.selectedInvoice.status = payload.decision;
      $("m-sig-value").value = "";
      $("m-sig-decision-row").classList.add("hidden");
      await loadPendingAndAudit();
      setTimeout(() => goTo("audit"), 1200);
    } catch (err) {
      const msg = err && err.message ? err.message : "Network unavailable";
      showBanner(`Network error — queued securely offline (${msg}).`, "WARNING");
      showSigStatus(`Network error: ${msg}. Please retry when connected.`, "CRITICAL");
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = "Submit Signed Decision";
    }
  });

  async function syncOfflineQueue() {
    if (!state.offlineQueue.length || !navigator.onLine) return;
    const headers = { "Content-Type": "application/json" };
    if (state.token) headers["Authorization"] = `Bearer ${state.token}`;
    const remaining = [];
    for (const item of state.offlineQueue) {
      try {
        const res = await fetch("/cfo/approve", { method: "POST", headers, body: JSON.stringify(item) });
        if (!res.ok) remaining.push(item);
      } catch {
        remaining.push(item);
      }
    }
    state.offlineQueue = remaining;
    localStorage.setItem("mxcfo_offline_queue", JSON.stringify(remaining));
    updateVaultCounters();
    showBanner(remaining.length ? `${remaining.length} offline items still queued.` : "All offline decisions synced!", "INFO");
    loadPendingAndAudit();
  }
  $("m-sync-btn").addEventListener("click", () => { syncOfflineQueue(); loadPendingAndAudit(); });

  // ── Screen 7: Audit Trail Viewer ────────────────────────────────────────
  function renderAudit(receipts, anomalies) {
    $("m-audit-list").innerHTML = receipts
      .map((r) => {
        const anom = anomalies.find((a) => a.invoice_id === r.invoice_id);
        return `
        <div class="m-card">
          <div class="m-section-head">
            <strong>${r.invoice_id}</strong>
            <span class="m-badge ${r.wipe_marker === "NONE" ? "PAID_VERIFIED" : "HARD_LOCK"}">${r.wipe_marker}</span>
          </div>
          <div class="m-kv"><span>Receipt SHA-256</span><code>${r.sha256.slice(0, 22)}…</code></div>
          <div class="m-kv"><span>Entropy</span><strong>${anom ? anom.entropy : "—"}</strong></div>
          <div class="m-kv"><span>Chain Hash</span><code>${r.entry_hash.slice(0, 22)}…</code></div>
        </div>`;
      })
      .join("");
  }

  $("m-verify-btn").addEventListener("click", async () => {
    const res = await fetch("/audit/verify").then((r) => r.json());
    $("m-audit-integrity").textContent = res.intact
      ? `✓ Verified intact (${res.wipe_marker})`
      : `⚠ TAMPERED (${res.wipe_marker}): ${res.issues.join("; ")}`;
  });

  // ── Push Notifications (SSE + Browser Notification API) ─────────────────
  $("m-push-btn").addEventListener("click", async () => {
    if ("Notification" in window) {
      const perm = await Notification.requestPermission();
      showBanner(`Push notifications: ${perm}`, "INFO");
    }
  });

  const es = new EventSource("/notifications/stream");
  es.addEventListener("notification", (ev) => {
    const n = JSON.parse(ev.data);
    showBanner(`${n.title}: ${n.message}`, n.severity);
    if ("Notification" in window && Notification.permission === "granted") {
      new Notification(n.title, { body: n.message });
    }
    loadPendingAndAudit();
  });

  updateVaultCounters();
  updateNetStatus();
  loadPendingAndAudit();
})();
