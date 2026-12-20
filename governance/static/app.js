"use strict";

const VALID_TABS = ["overview", "consent", "erasure", "breach", "security", "ledger", "scope"];

const state = {
  tab: "overview",
  subjectId: "user_402",
  minorsOnly: false,
  users: [],
  incidents: [],
  selectedIncidentId: null,
  alertLang: "en",
  busy: false,
};

const TAB_META = {
  overview: ["Home", "Review how your information is used, inspect cybersecurity defenses, remove personal details, and monitor alerts."],
  consent: ["Privacy", "Decide which app features can use each piece of your information. Changes apply immediately."],
  erasure: ["Your data", "See every place your details are saved, remove personal information, and download a private receipt."],
  breach: ["Alerts", "See unusual downloads or rapid lookups, test preventive 403 blocking, and read plain-language notices."],
  security: ["Security", "Live hardening checks, STRIDE threat model, OWASP API mapping, and forensic readiness."],
  ledger: ["Activity", "A tamper-evident timeline of every consent change, block, deletion, and alert."],
  scope: ["About", "Team CyberNex (CB26-071) deliverables, self-test checks, architecture, and honest limits."],
};

const FRIENDLY_EVENT = {
  engine_initialized: "System started",
  consent_granted: "Allowed",
  consent_withdrawn: "Stopped",
  action_allowed: "SMS sent",
  action_blocked: "Blocked",
  erasure_executed: "Deleted",
  erasure_incomplete: "Incomplete",
  retention_clock_simulated: "Clock moved",
  retention_advance_notice: "Expiry warning",
  breach_detected: "Leak flagged",
  breach_status_updated: "Status changed",
  setting_updated: "Setting changed",
  guardian_verification_updated: "Guardian check",
  demo_reset: "Demo reset",
};

function esc(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function showToast(msg, isError = false) {
  const el = document.getElementById("toast");
  if (!el) return;
  el.textContent = msg;
  el.style.background = isError ? "#991b1b" : "#111827";
  el.hidden = false;
  clearTimeout(showToast._t);
  showToast._t = setTimeout(() => { el.hidden = true; }, 4200);
}

function detailsBlock(label, objOrText) {
  const txt = typeof objOrText === "string" ? objOrText : JSON.stringify(objOrText, null, 2);
  return `<details class="tech-details"><summary>${esc(label)}</summary><pre>${esc(txt)}</pre></details>`;
}

function showAuthModal(show = true, msg = "") {
  const modal = document.getElementById("authModal");
  const err = document.getElementById("authError");
  if (!modal) return;
  modal.hidden = !show;
  if (err) {
    if (msg) {
      err.textContent = msg;
      err.hidden = false;
    } else {
      err.hidden = true;
    }
  }
}

async function api(url, opts = {}) {
  try {
    const method = (opts.method || "GET").toUpperCase();
    const fetchOpts = {
      credentials: "same-origin",
      ...opts,
      headers: {
        ...(method === "POST" || opts.body ? { "Content-Type": "application/json" } : {}),
        ...(opts.headers || {}),
      },
    };
    if (method === "POST" && fetchOpts.body === undefined && url.startsWith("/gov/")) {
      fetchOpts.body = "{}";
    }
    const res = await fetch(url, fetchOpts);
    const data = await res.json().catch(() => ({}));
    if (res.status === 401 && data.auth_required && !url.includes("/gov/auth/login")) {
      showAuthModal(true, "Please enter the admin token from governance_state/admin.token.");
    }
    return { ok: res.ok, status: res.status, headers: res.headers, data };
  } catch (err) {
    showToast(`Could not reach the server (${url}). Is run.py running?`, true);
    return { ok: false, status: 0, headers: new Headers(), data: { error: String(err) } };
  }
}

async function withButtonBusy(btn, fn) {
  if (!btn || btn.disabled) return;
  btn.disabled = true;
  try {
    await fn();
  } finally {
    btn.disabled = false;
  }
}

function updateHeroIdentity() {
  const u = state.users.find((x) => x.id === state.subjectId);
  const avatar = document.getElementById("heroAvatar");
  const titleEl = document.getElementById("pageTitle");
  const subEl = document.getElementById("pageSubtitle");
  const [tabTitle, tabSub] = TAB_META[state.tab] || ["Home", ""];

  if (avatar) {
    if (!u || u.is_erased) {
      avatar.textContent = "—";
    } else {
      const parts = String(u.name || "").trim().split(/\s+/);
      avatar.textContent = ((parts[0]?.[0] || "") + (parts[1]?.[0] || "")).toUpperCase() || "U";
    }
  }
  if (state.tab === "overview" && u) {
    if (u.is_erased) {
      titleEl.textContent = `Account deleted (${u.id})`;
      subEl.textContent = "Personal details were removed while non-personal records stayed intact.";
    } else {
      const first = String(u.name || u.id).trim().split(/\s+/)[0];
      titleEl.textContent = `Welcome, ${first}`;
      subEl.textContent = tabSub;
    }
  } else {
    titleEl.textContent = tabTitle;
    subEl.textContent = tabSub;
  }
  document.title = `${tabTitle} · ConsentLedger`;
}

function switchTab(tab, updateHash = true) {
  if (!VALID_TABS.includes(tab)) tab = "overview";
  state.tab = tab;
  document.querySelectorAll(".nav-item").forEach((b) => {
    const isAct = b.dataset.tab === tab;
    b.classList.toggle("active", isAct);
    b.setAttribute("aria-selected", isAct ? "true" : "false");
    b.setAttribute("tabindex", isAct ? "0" : "-1");
  });
  document.querySelectorAll(".tab-panel").forEach((p) => {
    p.classList.toggle("active", p.id === `tab-${tab}`);
  });
  if (updateHash && window.location.hash !== `#${tab}`) {
    history.replaceState(null, "", `#${tab}`);
  }
  updateHeroIdentity();
  if (window.innerWidth <= 960) {
    window.scrollTo({ top: 0, behavior: "smooth" });
  }
  refreshActiveTab();
}

async function loadUsers(search = "") {
  const qs = `q=${encodeURIComponent(search)}&minors=${state.minorsOnly ? "1" : "0"}`;
  const { ok, data } = await api(`/gov/users?${qs}`);
  if (!ok) return;
  state.users = data.users || [];
  const sel = document.getElementById("subjectSelect");
  if (!state.users.length) {
    state.subjectId = "";
    sel.innerHTML = `<option value="">No matching accounts</option>`;
    updateHeroIdentity();
    return;
  }
  if (!state.users.some((u) => u.id === state.subjectId)) {
    state.subjectId = state.users[0].id;
  }
  sel.innerHTML = state.users
    .map((u) => {
      const tags = [];
      if (u.id === "user_402") tags.push("Demo");
      if (u.is_minor) tags.push("Under 18");
      if (u.is_erased) tags.push("Deleted");
      const suffix = tags.length ? ` · ${tags.join(", ")}` : "";
      return `<option value="${esc(u.id)}" ${u.id === state.subjectId ? "selected" : ""}>${esc(u.name)} (${esc(u.id)})${esc(suffix)}</option>`;
    })
    .join("");
  sel.value = state.subjectId;
  updateHeroIdentity();
}

async function loadOverview() {
  const [ovRes, peRes] = await Promise.all([api("/gov/overview"), api("/gov/proxy-events")]);
  if (!ovRes.ok) {
    document.getElementById("sidebarChainText").textContent = "Server offline";
    document.getElementById("chainDot").className = "dot dot-red";
    return;
  }
  const ov = ovRes.data;
  const pe = peRes.data || {};
  const s = ov.stats || {};
  const chain = ov.chain || {};

  const enforceEl = document.getElementById("enforceBlockToggle");
  if (enforceEl && typeof ov.enforce_block === "boolean") {
    enforceEl.checked = ov.enforce_block;
  }

  document.getElementById("chainDot").className = "dot " + (chain.valid ? "dot-green" : "dot-red");
  document.getElementById("sidebarChainText").textContent = chain.valid
    ? `Verified (${chain.total_entries})`
    : "Check log";

  const badge = document.getElementById("navBreachBadge");
  if (s.open_incidents_count > 0) {
    badge.textContent = s.open_incidents_count;
    badge.hidden = false;
  } else {
    badge.hidden = true;
  }

  document.getElementById("overviewKpis").innerHTML = `
    <div class="kpi-card kpi-indigo">
      <div class="kpi-label">Allowed for user_402</div>
      <div class="kpi-value">${s.u402_granted ?? 0} of ${(s.u402_granted ?? 0) + (s.u402_withdrawn ?? 0)}</div>
      <div class="kpi-sub">${s.blocked_actions ?? 0} blocked · ${s.masked_reads ?? 0} masked</div>
    </div>
    <div class="kpi-card kpi-emerald">
      <div class="kpi-label">Deletion Receipts</div>
      <div class="kpi-value">${s.erasure_certificates_count ?? 0}</div>
      <div class="kpi-sub">Links safe: <strong>${s.fk_check_ok ? "Yes" : "Check"}</strong> · ${s.erased_users ?? 0} deleted</div>
    </div>
    <div class="kpi-card kpi-rose">
      <div class="kpi-label">Security Alerts</div>
      <div class="kpi-value">${s.breach_incidents_count ?? 0}</div>
      <div class="kpi-sub">${s.open_incidents_count ?? 0} open · ${s.minors_count ?? 0} under 18</div>
    </div>
    <div class="kpi-card ${chain.valid ? "kpi-emerald" : "kpi-rose"}">
      <div class="kpi-label">Audit Chain Seal</div>
      <div class="kpi-value">${chain.valid ? "Intact" : "Warning"}</div>
      <div class="kpi-sub">${chain.total_entries ?? 0} entries · ${s.pending_retention_notices ?? 0} due soon</div>
    </div>
  `;

  const events = pe.events || [];
  document.getElementById("proxyEventsBody").innerHTML = events.length
    ? events
        .slice(0, 10)
        .map((e) => {
          const cls =
            e.decision === "BLOCKED" || e.decision === "FLAGGED_BREACH"
              ? "pill-rose"
              : e.decision === "MASKED"
              ? "pill-amber"
              : "pill-emerald";
          const friendlyDec =
            e.decision === "BLOCKED"
              ? "Blocked"
              : e.decision === "FLAGGED_BREACH"
              ? "Leak Alert"
              : e.decision === "MASKED"
              ? "Hidden Fields"
              : "Allowed";
          return `<tr>
            <td data-label="Time" class="mono">${esc(String(e.timestamp || "").slice(11, 19))}</td>
            <td data-label="Action" class="mono full-row"><strong>${esc(e.method)}</strong> ${esc(e.path)}</td>
            <td data-label="By">${esc(e.actor)}</td>
            <td data-label="Result"><span class="pill ${cls}">${friendlyDec}</span></td>
            <td data-label="Code">${e.status_code}</td>
          </tr>`;
        })
        .join("")
    : `<tr><td colspan="5" class="muted">No live proxy checks yet. Open <strong>Privacy</strong> to send or block a test SMS.</td></tr>`;

  const limsHtml = (ov.limitations || []).map((l) => `<li>${esc(l)}</li>`).join("");
  document.getElementById("overviewLimitations").innerHTML = (ov.limitations || []).slice(0, 5).map((l) => `<li>${esc(l)}</li>`).join("");
  document.getElementById("scopeLimitationsFull").innerHTML = limsHtml;

  if (ov.stack_deviation_note) {
    document.getElementById("stackDeviationNote").textContent = ov.stack_deviation_note;
  }
  const slBody = document.getElementById("scopeLockBody");
  if (slBody && Array.isArray(ov.scope_lock_commitments)) {
    slBody.innerHTML = ov.scope_lock_commitments
      .map(
        (c) => `<tr>
          <td data-label="ID" class="mono"><strong>${esc(c.id)}</strong></td>
          <td data-label="Feature"><strong>${esc(c.feature)}</strong></td>
          <td data-label="Priority"><span class="pill pill-slate">${esc(c.priority)}</span></td>
          <td data-label="Phase 1 Plan" class="full-row">${esc(c.phase1_plan)}</td>
          <td data-label="Built in Phase 2" class="full-row">${esc(c.phase2_built)}</td>
          <td data-label="Status"><span class="pill ${c.status === "Exceeded" ? "pill-indigo" : "pill-emerald"}">${esc(c.status)}</span></td>
        </tr>`
      )
      .join("");
  }
}

async function loadConsent() {
  if (!state.subjectId) return;
  const { ok, data } = await api(`/gov/consent/${encodeURIComponent(state.subjectId)}`);
  if (!ok || !data.found) return;
  const u = data.user;
  const tags = [];
  if (u.is_minor) {
    tags.push(`<span class="pill pill-rose">Under 18 (Age ${u.age}) — ${data.guardian_verified ? "Guardian Verified" : "Ads Auto-Blocked"}</span>`);
    if (!u.is_erased) {
      tags.push(`<button type="button" class="btn btn-sm ${data.guardian_verified ? "btn-outline" : "btn-emerald"}" id="btnToggleGuardian" data-guardian-verified="${data.guardian_verified ? "false" : "true"}">${data.guardian_verified ? "Revoke guardian approval" : "Verify guardian"}</button>`);
    }
  } else if (u.age !== null) tags.push(`<span class="pill pill-slate">Age ${u.age}</span>`);
  if (u.is_erased) tags.push(`<span class="pill pill-amber">Personal data deleted</span>`);

  document.getElementById("consentUserBanner").innerHTML = `
    <div>
      <strong style="font-size:16px">${esc(u.name)}</strong> <span class="mono" style="color:#64748b">(${esc(u.id)})</span>
      <div class="muted">${esc([u.email, u.phone, u.city].filter(Boolean).join(" · ") || "No active contact details")}</div>
    </div>
    <div class="action-row mb-0">${tags.join("")}</div>
  `;
  document.getElementById("btnToggleGuardian")?.addEventListener("click", (e) => {
    const btn = e.currentTarget;
    const verified = btn.dataset.guardianVerified === "true";
    withButtonBusy(btn, async () => {
      const actor = document.getElementById("actorModeSelect").value || "privacy_officer";
      const res = await api(`/gov/consent/${encodeURIComponent(state.subjectId)}/guardian`, {
        method: "POST",
        body: JSON.stringify({ verified, actor }),
      });
      if (!res.ok) {
        showToast(res.data.error || "Could not update guardian status.", true);
        return;
      }
      showToast(verified ? "Guardian verification recorded." : "Guardian verification revoked.");
      await loadConsent();
      await loadOverview();
    });
  });
  document.getElementById("consentSummaryPill").textContent = `${data.granted_count} Allowed · ${data.withdrawn_count} Stopped`;

  document.getElementById("consentList").innerHTML = data.purposes
    .map((p) => {
      const granted = p.status === "granted";
      const isCore = Boolean(p.required_for_core);
      const isFixture = p.consent_source === "demo_fixture";
      const statusBadge = granted
        ? p.effective_allowed
          ? `<span class="pill pill-emerald">Allowed</span>`
          : `<span class="pill pill-rose">Blocked (safety)</span>`
        : `<span class="pill pill-slate">Stopped</span>`;
      const extraBadge = isCore
        ? `<span class="pill pill-indigo">Required</span>`
        : isFixture
        ? `<span class="pill pill-amber">Demo fixture</span>`
        : "";
      const seqNote = p.last_ledger_seq ? ` · Sealed #${p.last_ledger_seq}` : "";
      const stopDisabled = (isCore && !u.is_erased) ? "disabled title='Required for core order/safety; erase your data instead'" : "";
      return `
        <div class="consent-item ${granted ? "" : "state-withdrawn"}">
          <div class="consent-main">
            <div class="consent-title">
              <span>${esc(p.label)}</span>
              ${statusBadge}
              ${extraBadge}
            </div>
            <div class="consent-desc">${esc(p.description)}</div>
            <div class="consent-meta">
              Uses: <code>${esc(p.field)}</code> · Controls: <code>${esc(p.blocks_action)}</code>${seqNote}
              ${p.block_reason ? `<br><strong style="color:#b3261e">${esc(p.block_reason)}</strong>` : ""}
            </div>
          </div>
          <div class="consent-actions">
            <button type="button" class="btn btn-sm ${granted ? "btn-emerald" : "btn-outline"}" ${u.is_erased ? "disabled" : ""} data-consent-purpose="${esc(p.purpose_id)}" data-consent-status="granted">Allow</button>
            <button type="button" class="btn btn-sm ${!granted ? "btn-danger" : "btn-outline"}" ${stopDisabled} data-consent-purpose="${esc(p.purpose_id)}" data-consent-status="withdrawn">Stop</button>
          </div>
        </div>
      `;
    })
    .join("");

  loadAppLogTail();
}

async function updateConsent(purposeId, status, btn) {
  await withButtonBusy(btn, async () => {
    const actor = document.getElementById("actorModeSelect").value || "user_self_service";
    const { ok, data } = await api(`/gov/consent/${encodeURIComponent(state.subjectId)}`, {
      method: "POST",
      body: JSON.stringify({ purpose_id: purposeId, status, actor }),
    });
    if (!ok) {
      showToast(data.error || "Could not update choice.", true);
      return;
    }
    if (data.changed === false) {
      showToast(`Already ${status === "granted" ? "Allowed" : "Stopped"} — no ledger write.`);
      return;
    }
    const verb = status === "granted" ? "Allowed" : "Stopped";
    showToast(`Saved: ${verb} (sealed #${data.ledger_entry.seq}).`);
    await loadConsent();
    await loadOverview();
  });
}

async function loadAppLogTail() {
  if (!state.subjectId) return;
  const { ok, data } = await api(`/gov/logs/app-tail?user_id=${encodeURIComponent(state.subjectId)}`);
  const box = document.getElementById("appLogTail");
  if (!ok) {
    box.textContent = "(Could not load app.log)";
    return;
  }
  box.textContent = (data.lines || []).length ? data.lines.join("\n") : "(No app log lines for this account yet)";
}

async function testMarketingSms(btn) {
  if (!state.subjectId) { showToast("Select an account first.", true); return; }
  await withButtonBusy(btn, async () => {
    const box = document.getElementById("gateResult");
    const { status, data } = await api(`/api/marketing/send/${encodeURIComponent(state.subjectId)}`, {
      method: "POST",
      headers: { "X-Actor-Id": "marketing_campaign_ui" },
    });
    if (status === 200) {
      box.className = "result-box ok";
      box.innerHTML =
        `<div class="result-headline">SMS sent (HTTP 200)</div>` +
        `<div class="result-sub">Marketing SMS Offers is allowed. A new entry was written to app.log below.</div>` +
        detailsBlock("Technical details (JSON)", data);
      showToast("Test SMS sent.");
    } else if (status === 403) {
      box.className = "result-box err";
      box.innerHTML =
        `<div class="result-headline">SMS blocked (HTTP 403)</div>` +
        `<div class="result-sub">${esc(data.reason || "Blocked by privacy guard.")} Nothing was sent or written to app.log.</div>` +
        detailsBlock("Technical details (JSON)", data);
      showToast("Test SMS blocked.", true);
    } else {
      box.className = "result-box warn";
      box.innerHTML =
        `<div class="result-headline">SMS test failed (HTTP ${status || "error"})</div>` +
        `<div class="result-sub">${esc(data.error || data.reason || "Could not reach the upstream seed app.")}</div>` +
        detailsBlock("Technical details (JSON)", data);
      showToast("SMS test failed.", true);
    }
    await loadAppLogTail();
    await loadOverview();
  });
}

async function testMarketingRead(btn) {
  if (!state.subjectId) { showToast("Select an account first.", true); return; }
  await withButtonBusy(btn, async () => {
    const box = document.getElementById("gateResult");
    const { ok, status, headers, data } = await api(`/api/users/${encodeURIComponent(state.subjectId)}?purpose=marketing`, {
      headers: { "X-Actor-Role": "marketing", "X-Actor-Id": "marketing_analyst" },
    });
    if (!ok) {
      box.className = "result-box err";
      box.innerHTML =
        `<div class="result-headline">Marketing view check failed (HTTP ${status || "error"})</div>` +
        `<div class="result-sub">${esc(data.error || "Could not reach the upstream seed app.")}</div>`;
      showToast("Marketing view check failed.", true);
      return;
    }
    const masked = headers.get("X-Gov-Masked-Fields") || "";
    if (masked) {
      box.className = "result-box warn";
      box.innerHTML =
        `<div class="result-headline">Hidden from marketing: ${esc(masked)}</div>` +
        `<div class="result-sub">Marketing staff cannot view fields with stopped consent, under-18 restrictions, or erased records.</div>` +
        detailsBlock("Technical response (JSON)", data);
    } else {
      box.className = "result-box ok";
      box.innerHTML =
        `<div class="result-headline">Marketing view shows allowed fields</div>` +
        `<div class="result-sub">Stop Marketing SMS or Promotional Emails to mask those fields automatically.</div>` +
        detailsBlock("Technical response (JSON)", data);
    }
    await loadOverview();
  });
}

function friendlyLayerStatus(status) {
  if (status === "contains_pii") return ["Has personal info", "pill-rose"];
  if (status === "error") return ["Scan error", "pill-rose"];
  if (status === "retained_exception") return ["Kept for forensics", "pill-amber"];
  if (status === "erased") return ["Cleaned", "pill-emerald"];
  return ["Nothing here", "pill-slate"];
}

async function loadLineageAndErasure() {
  if (!state.subjectId) return;
  const [linRes, retRes, certsRes] = await Promise.all([
    api(`/gov/lineage/${encodeURIComponent(state.subjectId)}`),
    api("/gov/retention"),
    api("/gov/certificates"),
  ]);

  if (linRes.ok && linRes.data.found) {
    const lin = linRes.data;
    const eraseBtn = document.getElementById("btnExecuteErasure");
    const partialBtn = document.getElementById("btnSimulatePartialErasure");
    const isErased = Boolean(lin.user && lin.user.is_erased);
    const hasResidual = lin.total_erasable_records > 0;
    if (isErased && !hasResidual) {
      eraseBtn.disabled = true;
      eraseBtn.textContent = "All cleaned";
      partialBtn.disabled = true;
    } else if (isErased && hasResidual) {
      eraseBtn.disabled = false;
      eraseBtn.textContent = `Finish cleaning (${lin.total_erasable_records} left)`;
      partialBtn.disabled = true;
    } else {
      eraseBtn.disabled = false;
      eraseBtn.textContent = "Delete personal data";
      partialBtn.disabled = false;
    }

    document.getElementById("lineageSubtitle").textContent =
      lin.total_erasable_records > 0
        ? `Found ${lin.total_erasable_records} record(s) with personal details across ${lin.layers_with_pii} place(s). Non-personal order totals stay intact.`
        : `All removable personal details for ${lin.user_id} are cleaned.`;

    const fkPill = document.getElementById("fkCheckPill");
    fkPill.className = "pill " + (lin.fk_check_ok ? "pill-emerald" : "pill-rose");
    fkPill.textContent = lin.fk_check_ok ? "Links intact (0 broken)" : "Link issue";

    const idr = lin.identifiers_resolved || {};
    const chips = [
      ...(idr.phone_variants_tracked || []).map((v) => `phone: ${v}`),
      ...(idr.emails || []).map((v) => `email: ${v}`),
      ...(idr.addresses || []).map((v) => `addr: ${v}`),
    ];
    document.getElementById("identifierChips").innerHTML = chips.length
      ? `<span class="muted" style="align-self:center;margin:0 4px 0 0">Formats tracked:</span>` + chips.map((c) => `<span class="chip">${esc(c)}</span>`).join("")
      : `<span class="pill pill-emerald">No active phone, email, or address remains in the main profile.</span>`;

    const sBox = document.getElementById("sensitiveAlertBox");
    if ((lin.sensitive_free_text_flags || []).length) {
      sBox.hidden = false;
      sBox.innerHTML = `<strong>Sensitive wording in support ticket:</strong> ` +
        lin.sensitive_free_text_flags.map((f) => `Ticket #${f.ticket_id} mentions <code>${esc(f.terms.join(", "))}</code>`).join(" · ") +
        ` — this will also be redacted when deleted.`;
    } else {
      sBox.hidden = true;
    }

    document.getElementById("lineageTableBody").innerHTML = lin.layers
      .map((l) => {
        const [label, cls] = friendlyLayerStatus(l.status);
        const fmts = [...(l.formats_found || []), ...(l.fields || [])];
        const errNote = l.error ? `<div style="color:#b3261e;font-size:12px;margin-top:2px"><strong>Error:</strong> ${esc(l.error)}</div>` : "";
        return `<tr>
          <td data-label="Place" class="full-row"><strong>${esc(l.location)}</strong><div class="muted" style="margin:0">${esc(l.storage_type)}</div>${errNote}</td>
          <td data-label="Status"><span class="pill ${cls}">${label}</span></td>
          <td data-label="Found"><strong>${l.records_with_pii}</strong> / ${l.total_records}</td>
          <td data-label="Details" class="full-row">${fmts.length ? fmts.slice(0, 6).map((x) => `<span class="chip">${esc(x)}</span>`).join(" ") : "—"}</td>
          <td data-label="Action" class="full-row">${esc(l.action_plan)}</td>
        </tr>`;
      })
      .join("");
  }

  if (retRes.ok) {
    const ret = retRes.data;
    document.getElementById("simClockPill").textContent = `Demo date: ${ret.effective_date || "—"}`;
    const u402r = ret.user_402_retention;
    document.getElementById("u402RetentionSummary").innerHTML = u402r
      ? `<strong>user_402 inactivity timer:</strong> Last active <code>${esc(String(u402r.last_activity_at || u402r.created_at || "").slice(0, 10))}</code> · Age: <strong>${u402r.age_days}d</strong> / ${u402r.threshold_days}d · ${
          u402r.is_erased
            ? `<span class="pill pill-emerald">Already deleted</span>`
            : u402r.is_due
            ? `<span class="pill pill-rose">Ready to delete</span>`
            : `<strong>${u402r.days_remaining} days left</strong> (due ${esc(u402r.due_date || "—")})`
        }<br><span class="muted">Totals: <strong>${ret.overdue_count ?? 0}</strong> overdue · <strong>${ret.advance_notice_count ?? 0}</strong> advance notice(s) across all 8 policies.</span>`
      : "";

    const polWrap = document.getElementById("policySummariesWrap");
    if (polWrap && Array.isArray(ret.policy_summaries)) {
      polWrap.innerHTML = `<table class="data-table mobile-cards"><thead><tr><th>Policy (8 total)</th><th>Items</th><th>Age / Limit</th><th>Status</th></tr></thead><tbody>${ret.policy_summaries
        .map((ps) => {
          const pCls = ps.state === "overdue" ? "pill-rose" : ps.state === "advance_notice" ? "pill-amber" : "pill-emerald";
          return `<tr>
            <td data-label="Policy" class="full-row"><strong>${esc(ps.label)}</strong><div class="muted" style="margin:0">${esc(ps.note)}</div></td>
            <td data-label="Items">${ps.item_count}</td>
            <td data-label="Age / Limit">${ps.age_days}d / ${ps.threshold_days}d</td>
            <td data-label="Status"><span class="pill ${pCls}">${esc(ps.state.replace("_", " "))}</span></td>
          </tr>`;
        })
        .join("")}</tbody></table>`;
    }

    const notices = ret.notices || [];
    document.getElementById("retentionNoticesBody").innerHTML = notices.length
      ? notices
          .slice(0, 12)
          .map((n) => {
            const pill = n.status === "executed" ? "pill-emerald" : n.is_due ? "pill-rose" : "pill-amber";
            return `<tr>
              <td data-label="Account" class="mono"><strong>${esc(n.user_id)}</strong></td>
              <td data-label="Age / Limit">${n.record_age_days}d / ${n.threshold_days}d</td>
              <td data-label="Status"><span class="pill ${pill}">${n.status === "executed" ? "Deleted" : n.is_due ? "Overdue" : "Notice sent"}</span></td>
              <td data-label="Action">${
                n.status === "executed"
                  ? `<span class="mono">${esc(n.cert_id || "Done")}</span>`
                  : `<button type="button" class="btn btn-danger btn-sm" data-exec-retention="${esc(n.notice_id)}">Delete now</button>`
              }</td>
            </tr>`;
          })
          .join("")
      : `<tr><td colspan="4" class="muted">Nothing is close to expiring yet. Click <strong>Jump +6 months</strong> or <strong>Jump +1 year</strong> above.</td></tr>`;
  }

  if (certsRes.ok) {
    const cl = certsRes.data.certificates || [];
    document.getElementById("certCountPill").textContent = `${cl.length} saved`;
    document.getElementById("certificatesList").innerHTML = cl.length
      ? cl
          .map((c) => {
            const vs = (c.summary && c.summary.verification_status) || "COMPLETE";
            const vsCls = vs === "COMPLETE" ? "pill-emerald" : "pill-rose";
            const vsText = vs === "COMPLETE" ? "Complete" : "Incomplete";
            const incLayers = (c.summary && c.summary.incomplete_layers) || [];
            return `
          <div class="list-card">
            <div class="list-card-head">
              <strong class="mono">${esc(c.cert_id)}</strong>
              <div style="display:flex;gap:4px">
                <span class="pill ${vsCls}">${vsText}</span>
                <span class="pill ${c.fk_check_passed ? "pill-emerald" : "pill-rose"}">${c.fk_check_passed ? "Links safe" : "Check links"}</span>
              </div>
            </div>
            <div class="muted" style="margin:2px 0 8px">
              Account: <strong>${esc(c.user_id)}</strong> · ${c.summary.total_records_erased_or_anonymised} cleaned · ${c.summary.residual_erasable_records ?? 0} left
              ${incLayers.length ? `<br><strong style="color:#b3261e">Still left in: ${esc(incLayers.join(", "))} — click Finish cleaning</strong>` : ""}
            </div>
            <div class="action-row mb-0">
              <a class="btn btn-primary btn-sm" href="/gov/certificates/${encodeURIComponent(c.cert_id)}/print" target="_blank" rel="noopener noreferrer">Open private receipt</a>
              <a class="btn btn-outline btn-sm" href="/gov/certificates/${encodeURIComponent(c.cert_id)}" target="_blank" rel="noopener noreferrer">JSON</a>
            </div>
          </div>`;
          })
          .join("")
      : `<div class="muted">No receipts yet. Click <strong>Delete personal data</strong> above to generate one live.</div>`;
  }
}

async function executeErasure(simulatePartial, btn) {
  if (!state.subjectId) { showToast("Select an account first.", true); return; }
  const actorMode = document.getElementById("actorModeSelect").value || "privacy_officer";
  const label = simulatePartial
    ? `Test partial failure for ${state.subjectId}?\n\nWe will skip the backup file on purpose so the receipt honestly reports INCOMPLETE. Then click 'Finish cleaning'.`
    : `Delete personal data for ${state.subjectId}?\n\nNon-personal orders stay intact, and your receipt will NOT show phone, email, or name. You can reset the demo anytime.`;
  if (!confirm(label)) return;
  await withButtonBusy(btn, async () => {
    const { ok, data } = await api(`/gov/erasure/${encodeURIComponent(state.subjectId)}`, {
      method: "POST",
      body: JSON.stringify({
        reason: simulatePartial ? "partial_failure_test" : "on_demand_erasure",
        actor: actorMode === "staff_assisted" ? "staff_assisted" : "privacy_officer",
        simulate_partial_failure: simulatePartial,
      }),
    });
    if (!ok) {
      showToast(data.error || "Could not delete.", true);
      return;
    }
    const c = data.certificate;
    const isIncomplete = c.verification_status === "INCOMPLETE";
    showToast(
      isIncomplete
        ? `Receipt says INCOMPLETE (${c.incomplete_layers.join(", ")}). Click 'Finish cleaning' to complete.`
        : `Done! ${c.total_records_erased_or_anonymised} record(s) cleaned. Private receipt ready.`,
      isIncomplete
    );
    await loadUsers(document.getElementById("subjectSearch").value);
    await loadLineageAndErasure();
    await loadOverview();
  });
}

async function executeRetention(noticeId, btn) {
  await withButtonBusy(btn, async () => {
    const { ok, data } = await api(`/gov/retention/execute/${encodeURIComponent(noticeId)}`, { method: "POST" });
    if (!ok) {
      showToast(data.error || "Could not run scheduled deletion.", true);
      if (data.already_erased) {
        await loadLineageAndErasure();
        await loadOverview();
      }
      return;
    }
    showToast(`Scheduled deletion complete! Receipt ${data.certificate.cert_id} ready.`);
    await loadUsers(document.getElementById("subjectSearch").value);
    await loadLineageAndErasure();
    await loadOverview();
  });
}

async function loadBreaches() {
  const [brRes, stRes] = await Promise.all([api("/gov/breaches"), api("/gov/settings")]);
  if (stRes.ok && typeof stRes.data.enforce_block === "boolean") {
    const el = document.getElementById("enforceBlockToggle");
    if (el) el.checked = stRes.data.enforce_block;
  }
  if (!brRes.ok) return;
  state.incidents = brRes.data.incidents || [];
  document.getElementById("incidentCountPill").textContent = `${state.incidents.length} alert(s)`;
  if (!state.incidents.some((x) => x.incident_id === state.selectedIncidentId)) {
    state.selectedIncidentId = state.incidents.length ? state.incidents[0].incident_id : null;
  }
  renderIncidentList();
  renderIncidentDetail();
}

function renderIncidentList() {
  document.getElementById("incidentList").innerHTML = state.incidents.length
    ? state.incidents
        .map((inc) => {
          const sevCls = inc.severity === "CRITICAL" ? "pill-rose" : "pill-amber";
          const stCls = inc.status === "open" ? "pill-rose" : inc.status === "closed" ? "pill-emerald" : "pill-slate";
          const simPill = inc.simulated ? `<span class="pill pill-amber">SIMULATED</span>` : "";
          return `<div class="list-card ${inc.incident_id === state.selectedIncidentId ? "selected" : ""}" role="button" tabindex="0" data-incident-id="${esc(inc.incident_id)}">
            <div class="list-card-head">
              <strong class="mono">${esc(inc.incident_id)}</strong>
              <div style="display:flex;gap:4px;flex-wrap:wrap">
                ${simPill}
                <span class="pill ${stCls}">${esc(inc.status)}</span>
                <span class="pill ${sevCls}">${esc(inc.severity)}</span>
              </div>
            </div>
            <div style="font-size:13px;font-weight:600">${esc(inc.rule_triggered)}</div>
            <div class="muted" style="margin:2px 0 0">
              ${inc.unique_users_count} people · ${inc.minors_affected_count} under 18 · ${inc.user_402_exposed ? "<strong style='color:#b3261e'>user_402 affected</strong>" : "user_402 safe"}
            </div>
          </div>`;
        })
        .join("")
    : `<div class="muted">No alerts yet. Click one of the simulation buttons above to test detection.</div>`;
}

function selectIncident(id) {
  state.selectedIncidentId = id;
  renderIncidentList();
  renderIncidentDetail();
}

async function updateIncidentStatus(incidentId, status) {
  const { ok, data } = await api(`/gov/breaches/${encodeURIComponent(incidentId)}/status`, {
    method: "POST",
    body: JSON.stringify({ status, actor: "privacy_officer" }),
  });
  if (!ok) {
    showToast(data.error || "Could not update status.", true);
    return;
  }
  showToast(`Alert marked '${status}'.`);
  await loadBreaches();
  await loadOverview();
}

function renderIncidentDetail() {
  const card = document.getElementById("incidentDetailCard");
  const inc = state.incidents.find((x) => x.incident_id === state.selectedIncidentId);
  if (!inc) {
    card.innerHTML = `<div class="muted">Select an alert to read the plain-language notice, see affected accounts, and open the draft report.</div>`;
    return;
  }
  const alert = inc.plain_alert[state.alertLang] || inc.plain_alert.en;
  const erasedCount = (inc.affected_users || []).filter((u) => u.is_erased).length;
  const usersRows = (inc.affected_users || [])
    .slice(0, 25)
    .map(
      (u) => `<tr>
      <td data-label="Account" class="mono"><strong>${esc(u.user_id)}</strong> ${u.user_id === "user_402" ? `<span class="pill pill-rose">Demo</span>` : ""} ${u.is_erased ? `<span class="pill pill-emerald">Deleted</span>` : ""}</td>
      <td data-label="Name">${esc(u.name)}</td>
      <td data-label="City">${esc(u.city)}</td>
      <td data-label="Age Group">${u.is_minor ? `<span class="pill pill-rose">Under 18</span>` : "Adult"}</td>
    </tr>`
    )
    .join("");

  const simBanner = inc.simulated
    ? `<div class="alert-banner alert-amber"><strong>SIMULATED DRILL:</strong> Triggered in isolation — real <code>logs/access.log</code> was NOT modified.</div>`
    : "";
  card.innerHTML = `
    ${simBanner}
    <div class="card-head">
      <div>
        <h3 class="mono">${esc(inc.incident_id)} ${inc.simulated ? `<span class="pill pill-amber">SIMULATED</span>` : ""}</h3>
        <div class="muted" style="margin:0">By <code>${esc(inc.actor)}</code> · Endpoint: <code>${esc(inc.endpoint)}</code> · Sealed #${inc.ledger_seq}</div>
      </div>
      <div class="action-row mb-0">
        <select class="status-select" data-incident-status="${esc(inc.incident_id)}" aria-label="Alert status">
          ${[
            ["open", "Open"],
            ["contained", "Contained"],
            ["reported_draft", "Draft reported"],
            ["closed", "Closed"],
          ].map(([val, lbl]) => `<option value="${val}" ${inc.status === val ? "selected" : ""}>${lbl}</option>`).join("")}
        </select>
        <a class="btn btn-primary btn-sm" href="/gov/breaches/${encodeURIComponent(inc.incident_id)}/report" target="_blank" rel="noopener noreferrer">Open draft report</a>
        <a class="btn btn-outline btn-sm" href="/gov/breaches/${encodeURIComponent(inc.incident_id)}" target="_blank" rel="noopener noreferrer">JSON</a>
      </div>
    </div>

    <div class="incident-kpi-grid">
      <div class="kpi-card"><div class="kpi-label">People affected</div><div class="kpi-value">${inc.unique_users_count}</div>${erasedCount ? `<div class="kpi-sub">${erasedCount} already deleted</div>` : ""}</div>
      <div class="kpi-card kpi-rose"><div class="kpi-label">Under 18</div><div class="kpi-value">${inc.minors_affected_count}</div></div>
      <div class="kpi-card ${inc.user_402_exposed ? "kpi-rose" : "kpi-emerald"}"><div class="kpi-label">user_402</div><div class="kpi-value">${inc.user_402_exposed ? "Affected" : "Safe"}</div></div>
    </div>

    <div class="chip-row">
      <span class="muted" style="align-self:center;margin:0 4px 0 0">Details exposed:</span>
      ${(inc.fields_exposed || []).map((f) => `<span class="chip">${esc(f)}</span>`).join("")}
    </div>

    <h3 style="margin-top:12px">Plain-language notice for people</h3>
    <div class="lang-tabs">
      <button type="button" class="lang-tab ${state.alertLang === "en" ? "active" : ""}" data-alert-lang="en">English</button>
      <button type="button" class="lang-tab ${state.alertLang === "kn" ? "active" : ""}" data-alert-lang="kn">ಕನ್ನಡ</button>
      <button type="button" class="lang-tab ${state.alertLang === "hi" ? "active" : ""}" data-alert-lang="hi">हिन्दी</button>
    </div>
    <div class="notice-card">
      <strong>${esc(alert.title)}</strong><br/>
      <span style="display:block;margin-top:6px">${esc(alert.body)}</span>
    </div>

    <h3 style="margin-top:14px">Who was affected (${(inc.affected_users || []).length <= 25 ? `All ${(inc.affected_users || []).length}` : `First 25 of ${(inc.affected_users || []).length}`})</h3>
    <div class="table-wrap table-scroll-y">
      <table class="data-table mobile-cards">
        <thead><tr><th>Account</th><th>Name</th><th>City</th><th>Age group</th></tr></thead>
        <tbody>${usersRows}</tbody>
      </table>
    </div>
  `;
}

async function simulateExport(table, btn) {
  await withButtonBusy(btn, async () => {
    const box = document.getElementById("breachSimResult");
    box.hidden = false;
    // Enforcement is controlled server-side via POST /gov/settings/enforce-block (no client header!)
    const headers = { "X-Actor-Id": "staff_9_rogue" };
    const { ok, status, headers: respHeaders, data } = await api(`/api/admin/export?table=${table}`, { headers });
    const incId = respHeaders.get("X-Gov-Breach-Incident") || data.incident_id || "none";
    box.className = "result-box err";
    if (status === 403 && data.blocked) {
      box.innerHTML = `<div class="result-headline">Bulk export blocked pre-upstream (HTTP 403)</div><div class="result-sub">Stopped BEFORE reaching <code>seed_app/app.py</code>. Alert ID: <strong>${esc(incId)}</strong></div>`;
      showToast(`Bulk export blocked (${incId}).`, true);
    } else if (!ok) {
      box.innerHTML = `<div class="result-headline">Export check failed (HTTP ${status || "error"})</div><div class="result-sub">${esc(data.error || "Could not reach the upstream seed app.")}</div>`;
      showToast(data.error || "Export simulation failed.", true);
      return;
    } else {
      box.innerHTML = `<div class="result-headline">Bulk export detected (${Array.isArray(data) ? data.length : 0} ${esc(table)} rows)</div><div class="result-sub">Monitor mode flagged exposure and mapped affected accounts. Alert ID: <strong>${esc(incId)}</strong></div>`;
      showToast(`Leak alert created (${incId}).`, true);
    }
    state.selectedIncidentId = incId !== "none" ? incId : state.selectedIncidentId;
    await loadBreaches();
    await loadOverview();
  });
}

async function loadSecurityPosture() {
  const { ok, data } = await api("/gov/security/posture");
  if (!ok) return;
  const s = data.summary || {};
  const t = data.telemetry || {};

  document.getElementById("secChecksBadge").textContent = `${s.pass_count} pass · ${s.warn_count} warn`;

  document.getElementById("securityKpis").innerHTML = `
    <div class="kpi-card ${s.fail_count ? "kpi-rose" : "kpi-emerald"}">
      <div class="kpi-label">Hardening Checks</div>
      <div class="kpi-value">${s.pass_count} / ${s.total_checks}</div>
      <div class="kpi-sub">${s.warn_count} deployment warning(s)</div>
    </div>
    <div class="kpi-card kpi-indigo">
      <div class="kpi-label">Crypto Strength</div>
      <div class="kpi-value">${s.hmac_key_bits}-bit</div>
      <div class="kpi-sub">SHA-256 + HMAC-SHA256</div>
    </div>
    <div class="kpi-card kpi-amber">
      <div class="kpi-label">Blocked / Masked</div>
      <div class="kpi-value">${t.blocked_actions ?? 0} / ${t.masked_reads ?? 0}</div>
      <div class="kpi-sub">${t.flagged_exports ?? 0} bulk export(s) flagged</div>
    </div>
    <div class="kpi-card kpi-rose">
      <div class="kpi-label">CERT-In Reference</div>
      <div class="kpi-value">${s.cert_in_reporting_hours ?? 6}h</div>
      <div class="kpi-sub">${t.open_incidents ?? 0} open incident(s)</div>
    </div>
  `;

  document.getElementById("secHardeningBody").innerHTML = (data.hardening_checks || [])
    .map((c) => {
      const cls = c.status === "PASS" ? "pill-emerald" : c.status === "WARN" ? "pill-amber" : "pill-rose";
      return `<tr>
        <td data-label="ID" class="mono"><strong>${esc(c.id)}</strong></td>
        <td data-label="Check" class="full-row"><strong>${esc(c.name)}</strong></td>
        <td data-label="Status"><span class="pill ${cls}">${esc(c.status)}</span></td>
        <td data-label="Details" class="full-row">${esc(c.detail)}</td>
      </tr>`;
    })
    .join("");

  document.getElementById("secForensicList").innerHTML = (data.forensic_controls || [])
    .map((f) => `<li><strong>${esc(f.control)}:</strong> ${esc(f.detail)}</li>`)
    .join("");

  document.getElementById("secStrideBody").innerHTML = (data.stride_threat_model || [])
    .map((m) => {
      const cls = m.status === "Mitigated" ? "pill-emerald" : "pill-amber";
      return `<tr>
        <td data-label="Category"><strong>${esc(m.category)}</strong></td>
        <td data-label="Threat" class="full-row">${esc(m.threat)}</td>
        <td data-label="Control" class="full-row">${esc(m.mitigation)}</td>
        <td data-label="Status"><span class="pill ${cls}">${esc(m.status)}</span></td>
        <td data-label="Residual gap" class="full-row muted">${esc(m.residual_gap)}</td>
      </tr>`;
    })
    .join("");

  document.getElementById("secOwaspBody").innerHTML = (data.owasp_api_mapping || [])
    .map((o) => {
      const cls = o.status === "Enforced" ? "pill-emerald" : "pill-indigo";
      return `<tr>
        <td data-label="ID" class="mono"><strong>${esc(o.id)}</strong></td>
        <td data-label="Risk"><strong>${esc(o.name)}</strong></td>
        <td data-label="Mitigation" class="full-row">${esc(o.control)}</td>
        <td data-label="Status"><span class="pill ${cls}">${esc(o.status)}</span></td>
      </tr>`;
    })
    .join("");

  document.getElementById("secHeadersList").innerHTML = Object.entries(data.security_headers || {})
    .map(
      ([k, v]) => `
        <div class="header-item">
          <div class="header-item-name">${esc(k)}</div>
          <div class="header-item-val">${esc(v)}</div>
        </div>`
    )
    .join("");
}

async function loadLedger() {
  const et = document.getElementById("ledgerFilter").value;
  const { ok, data } = await api(`/gov/ledger?limit=150${et ? `&event_type=${encodeURIComponent(et)}` : ""}`);
  if (!ok) return;
  const entries = data.entries || [];
  document.getElementById("ledgerBody").innerHTML = entries.length
    ? entries
        .map((e) => {
          const ts = String(e.timestamp || "").replace("T", " ").replace("Z", "");
          const eh = String(e.entry_hash || "");
          const cls =
            e.event_type.includes("block") || e.event_type.includes("breach")
              ? "pill-rose"
              : e.event_type.includes("erasure_executed") || e.event_type === "consent_granted"
              ? "pill-emerald"
              : e.event_type.includes("incomplete") || e.event_type.includes("retention") || e.event_type === "consent_withdrawn"
              ? "pill-amber"
              : "pill-indigo";
          const label = FRIENDLY_EVENT[e.event_type] || e.event_type;
          return `<tr>
          <td data-label="#" class="mono"><strong>#${e.seq}</strong></td>
          <td data-label="Time" class="mono">${esc(ts)}</td>
          <td data-label="Action"><span class="pill ${cls}" title="${esc(e.event_type)}">${esc(label)}</span></td>
          <td data-label="Account" class="mono">${esc(e.subject_id || "—")}</td>
          <td data-label="Summary" class="full-row">${esc(e.summary)}</td>
          <td data-label="Seal" class="mono" title="prev: ${esc(e.prev_hash)}&#10;hash: ${esc(eh)}&#10;sig:  ${esc(e.hmac_sig)}">${esc(eh.slice(0, 12))}…</td>
        </tr>`;
        })
        .join("")
    : `<tr><td colspan="6" class="muted">No matching events in the audit ledger.</td></tr>`;
}

function refreshActiveTab() {
  if (state.tab === "overview") return loadOverview();
  if (state.tab === "consent") return loadConsent();
  if (state.tab === "erasure") return loadLineageAndErasure();
  if (state.tab === "breach") return loadBreaches();
  if (state.tab === "security") return loadSecurityPosture();
  if (state.tab === "ledger") return loadLedger();
  if (state.tab === "scope") return loadOverview();
}

// Primary navigation + keyboard arrows for ARIA tablist
const navButtons = Array.from(document.querySelectorAll(".nav-item"));
navButtons.forEach((b, idx) => {
  b.addEventListener("click", () => switchTab(b.dataset.tab));
  b.addEventListener("keydown", (e) => {
    let nextIdx = null;
    if (e.key === "ArrowRight") nextIdx = (idx + 1) % navButtons.length;
    else if (e.key === "ArrowLeft") nextIdx = (idx - 1 + navButtons.length) % navButtons.length;
    else if (e.key === "Home") nextIdx = 0;
    else if (e.key === "End") nextIdx = navButtons.length - 1;
    if (nextIdx !== null) {
      e.preventDefault();
      navButtons[nextIdx].focus();
      switchTab(navButtons[nextIdx].dataset.tab);
    }
  });
});

document.querySelectorAll("[data-goto]").forEach((b) =>
  b.addEventListener("click", () => switchTab(b.dataset.goto))
);

document.getElementById("brandHomeLink")?.addEventListener("click", (e) => {
  e.preventDefault();
  switchTab("overview");
});

window.addEventListener("hashchange", () => {
  const hashTab = window.location.hash.replace("#", "").trim();
  if (VALID_TABS.includes(hashTab) && hashTab !== state.tab) {
    switchTab(hashTab, false);
  }
});

// Delegated event listeners (strict CSP — zero inline JS!)
document.getElementById("consentList").addEventListener("click", (e) => {
  const btn = e.target.closest("[data-consent-purpose]");
  if (!btn || btn.disabled) return;
  updateConsent(btn.dataset.consentPurpose, btn.dataset.consentStatus, btn);
});

document.getElementById("retentionNoticesBody").addEventListener("click", (e) => {
  const btn = e.target.closest("[data-exec-retention]");
  if (!btn || btn.disabled) return;
  executeRetention(btn.dataset.execRetention, btn);
});

document.getElementById("incidentList").addEventListener("click", (e) => {
  const card = e.target.closest("[data-incident-id]");
  if (!card) return;
  selectIncident(card.dataset.incidentId);
});

document.getElementById("incidentList").addEventListener("keydown", (e) => {
  const card = e.target.closest("[data-incident-id]");
  if (!card) return;
  if (e.key === "Enter" || e.key === " ") {
    e.preventDefault();
    selectIncident(card.dataset.incidentId);
  }
});

document.getElementById("incidentDetailCard").addEventListener("click", (e) => {
  const langBtn = e.target.closest("[data-alert-lang]");
  if (langBtn) {
    state.alertLang = langBtn.dataset.alertLang;
    renderIncidentDetail();
  }
});

document.getElementById("incidentDetailCard").addEventListener("change", (e) => {
  const sel = e.target.closest("[data-incident-status]");
  if (sel) {
    updateIncidentStatus(sel.dataset.incidentStatus, sel.value);
  }
});

// Account controls
document.getElementById("subjectSelect").addEventListener("change", (e) => {
  if (!e.target.value) return;
  state.subjectId = e.target.value;
  updateHeroIdentity();
  refreshActiveTab();
});

document.getElementById("minorsOnlyToggle").addEventListener("change", async (e) => {
  state.minorsOnly = e.target.checked;
  await loadUsers(document.getElementById("subjectSearch").value);
  refreshActiveTab();
});

let searchTimer;
document.getElementById("subjectSearch").addEventListener("input", (e) => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(async () => {
    const prevId = state.subjectId;
    await loadUsers(e.target.value);
    if (state.subjectId !== prevId) refreshActiveTab();
  }, 220);
});

// Button bindings with busy protection
document.getElementById("btnRefreshOverview").addEventListener("click", (e) => withButtonBusy(e.currentTarget, loadOverview));
document.getElementById("btnTestSms").addEventListener("click", (e) => testMarketingSms(e.currentTarget));
document.getElementById("btnTestReadMarketing").addEventListener("click", (e) => testMarketingRead(e.currentTarget));
document.getElementById("btnRefreshAppLog").addEventListener("click", (e) => withButtonBusy(e.currentTarget, loadAppLogTail));
document.getElementById("btnRescanLineage").addEventListener("click", (e) => withButtonBusy(e.currentTarget, loadLineageAndErasure));
document.getElementById("btnExecuteErasure").addEventListener("click", (e) => executeErasure(false, e.currentTarget));
document.getElementById("btnSimulatePartialErasure").addEventListener("click", (e) => executeErasure(true, e.currentTarget));
document.getElementById("btnRefreshSecurity").addEventListener("click", (e) => withButtonBusy(e.currentTarget, loadSecurityPosture));

document.getElementById("btnRunE2Suite").addEventListener("click", async (e) => {
  const btn = e.currentTarget;
  const box = document.getElementById("e2SuiteResult");
  await withButtonBusy(btn, async () => {
    box.innerHTML = "Running 10 blocked-action checks + 5 deletion test cases...";
    const { ok, data } = await api("/gov/verify/e2-targets", { method: "POST", body: "{}" });
    if (!ok) {
      box.innerHTML = `<div class="result-box err">Could not run checks: ${esc(data.error || "unknown error")}</div>`;
      return;
    }
    const renderBlock = (t) => `
      <div style="margin-top:12px">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;gap:8px;flex-wrap:wrap">
          <strong>${esc(t.target)}: ${t.passed_count} / ${t.total_count}</strong>
          <span class="pill ${t.verdict === "PASS" ? "pill-emerald" : "pill-rose"}">${esc(t.verdict)}</span>
        </div>
        <div class="table-wrap"><table class="data-table mobile-cards"><thead><tr><th>ID</th><th>Check</th><th>Result</th></tr></thead><tbody>
          ${t.cases.map((c) => `<tr><td data-label="ID" class="mono">${esc(c.id)}</td><td data-label="Check" class="full-row">${esc(c.case)}</td><td data-label="Result" class="full-row"><span class="pill ${c.passed ? "pill-emerald" : "pill-rose"}">${c.passed ? "PASS" : "FAIL"}</span> <span class="mono" style="font-size:11px;color:#475569">${esc(c.actual || c.detail || "")}</span></td></tr>`).join("")}
        </tbody></table></div>
      </div>`;
    box.innerHTML = `<div class="result-box ${data.overall_verdict === "PASS" ? "ok" : "err"}" style="margin:0 0 8px"><div class="result-headline">${data.overall_verdict === "PASS" ? "All 15 checks passed" : "Some checks failed"}</div><div class="result-sub">${esc(data.note)}</div></div>` + renderBlock(data.target_1) + renderBlock(data.target_2);
    showToast(`Self-test: ${data.overall_verdict} (${data.target_1.passed_count}/${data.target_1.total_count} + ${data.target_2.passed_count}/${data.target_2.total_count})`);
  });
});

document.getElementById("btnScanRetention").addEventListener("click", (e) =>
  withButtonBusy(e.currentTarget, async () => {
    const { ok } = await api("/gov/retention/scan", { method: "POST" });
    if (ok) showToast("Checked for expiring items.");
    await loadLineageAndErasure();
  })
);

document.querySelectorAll("[data-advance]").forEach((b) =>
  b.addEventListener("click", (e) => {
    const btn = e.currentTarget;
    const days = Number(btn.dataset.advance);
    withButtonBusy(btn, async () => {
      const { ok, data } = await api("/gov/retention/advance", { method: "POST", body: JSON.stringify({ days }) });
      if (!ok) {
        showToast(data.error || "Could not move demo clock.", true);
        return;
      }
      showToast(`Demo clock jumped to ${data.effective_date}. ${data.newly_queued} new warning(s).`);
      await loadLineageAndErasure();
      await loadOverview();
    });
  })
);

document.getElementById("btnSimExportUsers").addEventListener("click", (e) => simulateExport("users", e.currentTarget));
document.getElementById("btnSimExportTickets").addEventListener("click", (e) => simulateExport("tickets", e.currentTarget));

document.getElementById("enforceBlockToggle").addEventListener("change", async (e) => {
  const cb = e.currentTarget;
  const enabled = cb.checked;
  const { ok, data } = await api("/gov/settings/enforce-block", {
    method: "POST",
    body: JSON.stringify({ enabled, actor: "privacy_officer" }),
  });
  if (!ok) {
    cb.checked = !enabled;
    showToast(data.error || "Could not update server block mode.", true);
    return;
  }
  showToast(`Server block mode ${enabled ? "ENABLED (HTTP 403)" : "DISABLED (Monitor HTTP 200)"}.`);
  await loadOverview();
});

document.getElementById("btnSimEnumSpike").addEventListener("click", (e) =>
  withButtonBusy(e.currentTarget, async () => {
    const { ok, data } = await api("/gov/breaches/simulate-enumeration", { method: "POST" });
    if (!ok) {
      showToast(data.error || "Test failed.", true);
      return;
    }
    const box = document.getElementById("breachSimResult");
    box.hidden = false;
    box.className = "result-box warn";
    box.innerHTML = `<div class="result-headline">Simulated lookup burst flagged</div><div class="result-sub">Synthetic burst recorded in <code>logs/access_simulated.log</code> (real <code>logs/access.log</code> untouched). Alert(s): <strong>${esc((data.flagged_incident_ids || []).join(", ") || "none")}</strong></div>`;
    showToast("Rapid lookup burst caught!");
    await loadBreaches();
    await loadOverview();
  })
);

document.getElementById("btnScanAccessLog").addEventListener("click", (e) =>
  withButtonBusy(e.currentTarget, async () => {
    const { ok, data } = await api("/gov/breaches/scan", { method: "POST" });
    if (!ok) {
      showToast(data.error || "Could not scan access log.", true);
      return;
    }
    showToast(`Checked ${data.lines_scanned} log lines.`);
    await loadBreaches();
    await loadOverview();
  })
);

document.getElementById("ledgerFilter").addEventListener("change", loadLedger);
document.getElementById("btnVerifyChain").addEventListener("click", (e) =>
  withButtonBusy(e.currentTarget, async () => {
    const { ok, data } = await api("/gov/ledger/verify");
    if (!ok) {
      showToast(data.error || "Could not check history.", true);
      return;
    }
    const box = document.getElementById("ledgerVerifyResult");
    box.hidden = false;
    box.className = "result-box " + (data.valid ? "ok" : "err");
    box.innerHTML =
      `<div class="result-headline">${data.valid ? "History intact — no edits detected" : "Tampering detected in history log"}</div>` +
      `<div class="result-sub">Verified ${data.total_entries} sealed entries.</div>` +
      detailsBlock("Fingerprint details", data);
    await loadOverview();
  })
);

document.getElementById("btnTamperTest").addEventListener("click", (e) =>
  withButtonBusy(e.currentTarget, async () => {
    const { ok, data } = await api("/gov/ledger/tamper-test", { method: "POST", body: "{}" });
    if (!ok || data.ok === false) {
      showToast(data.error || "Could not run tamper test.", true);
      return;
    }
    const box = document.getElementById("ledgerVerifyResult");
    box.hidden = false;
    box.className = "result-box warn";
    box.innerHTML =
      `<div class="result-headline">Tamper test passed — altered copy rejected</div>` +
      `<div class="result-sub">Modified one word on entry <strong>#${data.tested_seq}</strong> in memory only (stored log unchanged). Both hash and HMAC failed verification.</div>` +
      detailsBlock("Before and after hashes", data);
  })
);

document.getElementById("btnResetDemo").addEventListener("click", (e) => {
  if (!confirm("Start over with fresh demo data?\n\nYour history log will stay safe with a 'Demo reset' note.")) return;
  withButtonBusy(e.currentTarget, async () => {
    const { ok, data } = await api("/gov/demo/reset", { method: "POST" });
    if (ok) {
      state.selectedIncidentId = null;
      document.getElementById("breachSimResult").hidden = true;
      document.getElementById("ledgerVerifyResult").hidden = true;
      const gr = document.getElementById("gateResult");
      gr.className = "result-box muted";
      gr.textContent = "No test run yet.";
      showToast("Fresh demo data restored! History log kept safe (#" + data.ledger_seq + ").");
      await loadUsers(document.getElementById("subjectSearch").value);
      if (state.tab !== "overview" && state.tab !== "scope") await loadOverview();
      refreshActiveTab();
    } else {
      showToast(data.error || "Reset failed", true);
    }
  });
});

// Subtle desktop cursor-spotlight glow on action tiles & KPI cards (zero inline JS)
if (window.matchMedia("(hover: hover) and (pointer: fine)").matches) {
  let spotRaf = 0;
  document.addEventListener("pointermove", (e) => {
    const target = e.target.closest?.(".tile-card, .kpi-card");
    if (!target || spotRaf) return;
    const cx = e.clientX;
    const cy = e.clientY;
    spotRaf = requestAnimationFrame(() => {
      const r = target.getBoundingClientRect();
      target.style.setProperty("--mx", `${cx - r.left}px`);
      target.style.setProperty("--my", `${cy - r.top}px`);
      spotRaf = 0;
    });
  }, { passive: true });
}

// Always-changing abstract glowing background (desktop mouse + mobile touch/scroll reactive)
(function initAmbientCanvas() {
  const canvas = document.getElementById("ambientCanvas");
  if (!canvas || !canvas.getContext) return;
  const ctx = canvas.getContext("2d", { alpha: true });
  if (!ctx) return;

  const prefersReduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  let width = 0;
  let height = 0;
  let dpr = 1;
  let isMobile = window.innerWidth <= 640;
  let rafId = 0;
  let paused = false;
  let lastTs = 0;
  let elapsed = 0;
  let scrollShift = 0;

  // Pointer / touch tracking with silky spring interpolation
  const pointer = {
    x: 0.5,
    y: 0.35,
    tx: 0.5,
    ty: 0.35,
    active: 0,
    targetActive: 0,
    lastEmitX: 0,
    lastEmitY: 0,
  };

  // Morphing luminous blobs (continuously shifting hue & Lissajous drift)
  const blobs = [
    { hueOffset: 0,   sx: 0.19, sy: 0.14, px: 0.22, py: 0.24, rFrac: 0.42, ax: 0.26, ay: 0.20, pull: 0.18, alpha: 0.44 },
    { hueOffset: 62,  sx: 0.14, sy: 0.21, px: 0.78, py: 0.22, rFrac: 0.39, ax: 0.24, ay: 0.24, pull: 0.14, alpha: 0.40 },
    { hueOffset: 130, sx: 0.17, sy: 0.12, px: 0.52, py: 0.68, rFrac: 0.44, ax: 0.30, ay: 0.18, pull: 0.20, alpha: 0.38 },
    { hueOffset: 205, sx: 0.13, sy: 0.18, px: 0.18, py: 0.78, rFrac: 0.36, ax: 0.22, ay: 0.22, pull: 0.12, alpha: 0.36 },
    { hueOffset: 280, sx: 0.16, sy: 0.15, px: 0.84, py: 0.72, rFrac: 0.38, ax: 0.24, ay: 0.20, pull: 0.16, alpha: 0.36 },
  ];

  // Ambient floating bokeh glow particles
  let particles = [];
  // Interactive cursor / touch glow trail particles
  const trails = [];
  // Tap / click expanding glow ripples
  const ripples = [];

  function seedParticles() {
    const count = isMobile ? 20 : 34;
    particles = Array.from({ length: count }, (_, i) => ({
      x: Math.random(),
      y: Math.random(),
      vx: (Math.random() - 0.5) * 0.016,
      vy: (Math.random() - 0.5) * 0.016 - 0.004,
      r: 2.2 + Math.random() * 5.2,
      hueOffset: (i * 37) % 360,
      phase: Math.random() * Math.PI * 2,
    }));
  }

  function resize() {
    isMobile = window.innerWidth <= 640;
    dpr = Math.min(window.devicePixelRatio || 1, isMobile ? 1.25 : 1.5);
    width = window.innerWidth;
    height = window.innerHeight;
    canvas.width = Math.max(1, Math.round(width * dpr));
    canvas.height = Math.max(1, Math.round(height * dpr));
    canvas.style.width = `${width}px`;
    canvas.style.height = `${height}px`;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    if (!particles.length) seedParticles();
  }

  function emitTrail(px, py, baseHue, burst = false) {
    const maxTrails = isMobile ? 55 : 95;
    const count = burst ? (isMobile ? 10 : 14) : 1;
    for (let i = 0; i < count; i++) {
      if (trails.length >= maxTrails) trails.shift();
      const angle = burst ? (Math.PI * 2 * i) / count + Math.random() * 0.35 : Math.random() * Math.PI * 2;
      const speed = burst ? 42 + Math.random() * 78 : 8 + Math.random() * 26;
      trails.push({
        x: px,
        y: py,
        vx: Math.cos(angle) * speed,
        vy: Math.sin(angle) * speed,
        r: burst ? 10 + Math.random() * 14 : 26 + Math.random() * 34,
        life: 1,
        decay: burst ? 1.15 + Math.random() * 0.55 : 0.95 + Math.random() * 0.45,
        hue: (baseHue + Math.random() * 55) % 360,
      });
    }
  }

  function emitRipple(px, py, baseHue) {
    if (ripples.length >= 6) ripples.shift();
    ripples.push({
      x: px,
      y: py,
      r: 14,
      maxR: isMobile ? Math.min(width, height) * 0.55 : 260,
      life: 1,
      hue: baseHue % 360,
    });
  }

  function updatePointer(clientX, clientY, isTouch = false) {
    if (!width || !height) return;
    pointer.tx = Math.min(1, Math.max(0, clientX / width));
    pointer.ty = Math.min(1, Math.max(0, clientY / height));
    pointer.targetActive = 1;

    const dx = clientX - pointer.lastEmitX;
    const dy = clientY - pointer.lastEmitY;
    const minDist = isTouch ? 12 : 16;
    if (dx * dx + dy * dy >= minDist * minDist) {
      pointer.lastEmitX = clientX;
      pointer.lastEmitY = clientY;
      const baseHue = (elapsed * 26 + 210) % 360;
      emitTrail(clientX, clientY, baseHue, false);
    }
  }

  function renderFrame(dt, t) {
    const baseHue = (t * 18 + 205) % 360; // Smooth endless hue journey across blue -> cyan -> emerald -> violet -> magenta
    const maxDim = Math.max(width, height);
    const minDim = Math.min(width, height);

    // Smooth pointer spring & gentle fade when idle
    const ease = Math.min(1, dt * 6.5);
    pointer.x += (pointer.tx - pointer.x) * ease;
    pointer.y += (pointer.ty - pointer.y) * ease;
    pointer.active += (pointer.targetActive - pointer.active) * Math.min(1, dt * 3.8);
    pointer.targetActive = Math.max(0, pointer.targetActive - dt * 0.42);

    // Soft bright base wash so glowing colors stay vibrant yet cards stay crystal clear
    ctx.clearRect(0, 0, width, height);
    const bgGrad = ctx.createLinearGradient(0, 0, width, height);
    bgGrad.addColorStop(0, `hsla(${baseHue % 360}, 85%, 94%, 0.72)`);
    bgGrad.addColorStop(0.5, `hsla(${(baseHue + 52) % 360}, 82%, 95%, 0.65)`);
    bgGrad.addColorStop(1, `hsla(${(baseHue + 115) % 360}, 85%, 94%, 0.72)`);
    ctx.fillStyle = bgGrad;
    ctx.fillRect(0, 0, width, height);

    const pX = pointer.x * width;
    const pY = pointer.y * height;

    // 1. Always-changing morphing abstract glow blobs
    for (let i = 0; i < blobs.length; i++) {
      const b = blobs[i];
      const waveX = Math.sin(t * b.sx + i * 1.9) * b.ax + Math.cos(t * b.sx * 0.55 + i) * 0.06;
      const waveY = Math.cos(t * b.sy + i * 2.3) * b.ay + Math.sin(t * b.sy * 0.62 + i) * 0.05;
      const scrollParallax = Math.sin(scrollShift * 0.002 + i * 1.2) * 34;

      let cx = (b.px + waveX) * width;
      let cy = (b.py + waveY) * height + scrollParallax;

      // Subtle magnetic drift toward mouse / touch point
      if (pointer.active > 0.02) {
        cx += (pX - cx) * b.pull * pointer.active;
        cy += (pY - cy) * b.pull * pointer.active;
      }

      const breath = 1 + Math.sin(t * 0.55 + i * 1.7) * 0.14;
      const radius = maxDim * b.rFrac * breath;
      const hue = (baseHue + b.hueOffset + Math.sin(t * 0.25 + i) * 18) % 360;

      const grad = ctx.createRadialGradient(cx, cy, 0, cx, cy, radius);
      grad.addColorStop(0, `hsla(${hue}, 92%, 64%, ${b.alpha})`);
      grad.addColorStop(0.38, `hsla(${(hue + 28) % 360}, 88%, 68%, ${b.alpha * 0.52})`);
      grad.addColorStop(0.72, `hsla(${(hue + 56) % 360}, 84%, 76%, ${b.alpha * 0.16})`);
      grad.addColorStop(1, `hsla(${(hue + 72) % 360}, 84%, 84%, 0)`);

      ctx.fillStyle = grad;
      ctx.beginPath();
      ctx.arc(cx, cy, radius, 0, Math.PI * 2);
      ctx.fill();
    }

    // 2. Flowing abstract aurora wave ribbons (bend toward pointer / touch)
    const ribbonCount = isMobile ? 2 : 3;
    ctx.save();
    ctx.lineCap = "round";
    for (let r = 0; r < ribbonCount; r++) {
      const rHue = (baseHue + r * 68 + 20) % 360;
      const baseY = height * (0.28 + r * 0.24);
      const amp = minDim * (0.09 + r * 0.02);
      const ribbonGrad = ctx.createLinearGradient(0, baseY - amp, width, baseY + amp);
      ribbonGrad.addColorStop(0, `hsla(${rHue}, 95%, 64%, 0)`);
      ribbonGrad.addColorStop(0.3, `hsla(${rHue}, 95%, 62%, 0.18)`);
      ribbonGrad.addColorStop(0.7, `hsla(${(rHue + 50) % 360}, 95%, 60%, 0.20)`);
      ribbonGrad.addColorStop(1, `hsla(${(rHue + 95) % 360}, 95%, 66%, 0)`);

      ctx.strokeStyle = ribbonGrad;
      ctx.lineWidth = isMobile ? 48 + r * 18 : 74 + r * 26;
      ctx.beginPath();
      const steps = 18;
      for (let s = 0; s <= steps; s++) {
        const u = s / steps;
        const x = u * width;
        const distP = Math.abs(u - pointer.x);
        const pull = Math.max(0, 1 - distP * 2.5) * pointer.active;
        const bend = (pY - baseY) * 0.26 * pull;
        const y =
          baseY +
          Math.sin(u * Math.PI * 2.4 + t * (0.48 + r * 0.11) + r * 1.4) * amp +
          Math.cos(u * Math.PI * 4.2 - t * 0.34 + r) * (amp * 0.32) +
          bend +
          Math.sin(scrollShift * 0.0025 + r) * 20;
        if (s === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      }
      ctx.stroke();
    }
    ctx.restore();

    // 3. Ambient floating glowing bokeh particles
    for (let i = 0; i < particles.length; i++) {
      const p = particles[i];
      p.x += p.vx * dt;
      p.y += p.vy * dt;
      if (p.x < -0.05) p.x = 1.05;
      if (p.x > 1.05) p.x = -0.05;
      if (p.y < -0.05) p.y = 1.05;
      if (p.y > 1.05) p.y = -0.05;

      let px = p.x * width;
      let py = p.y * height;

      // Gentle swirl near mouse / touch
      if (pointer.active > 0.02) {
        const dx = pX - px;
        const dy = pY - py;
        const dist = Math.hypot(dx, dy);
        if (dist > 8 && dist < 240) {
          const force = (1 - dist / 240) * 0.12 * pointer.active;
          px += dx * force;
          py += dy * force;
        }
      }

      const twinkle = 0.55 + 0.45 * Math.sin(t * 1.8 + p.phase);
      const rad = p.r * (0.9 + twinkle * 0.35);
      const pHue = (baseHue + p.hueOffset) % 360;
      const g = ctx.createRadialGradient(px, py, 0, px, py, rad * 3.1);
      g.addColorStop(0, `hsla(${pHue}, 95%, 64%, ${0.42 * twinkle})`);
      g.addColorStop(0.5, `hsla(${(pHue + 35) % 360}, 92%, 70%, ${0.15 * twinkle})`);
      g.addColorStop(1, `hsla(${pHue}, 90%, 75%, 0)`);
      ctx.fillStyle = g;
      ctx.beginPath();
      ctx.arc(px, py, rad * 3.1, 0, Math.PI * 2);
      ctx.fill();
    }

    // 4. Direct glowing cursor / touch halo
    if (pointer.active > 0.015) {
      const auraR = isMobile ? 165 : 230;
      const auraGrad = ctx.createRadialGradient(pX, pY, 0, pX, pY, auraR);
      const aHue = (baseHue + 32) % 360;
      auraGrad.addColorStop(0, `hsla(${aHue}, 96%, 62%, ${0.42 * pointer.active})`);
      auraGrad.addColorStop(0.35, `hsla(${(aHue + 52) % 360}, 94%, 66%, ${0.22 * pointer.active})`);
      auraGrad.addColorStop(0.7, `hsla(${(aHue + 100) % 360}, 90%, 72%, ${0.07 * pointer.active})`);
      auraGrad.addColorStop(1, `hsla(${(aHue + 120) % 360}, 90%, 80%, 0)`);
      ctx.fillStyle = auraGrad;
      ctx.beginPath();
      ctx.arc(pX, pY, auraR, 0, Math.PI * 2);
      ctx.fill();
    }

    // 5. Trailing luminous energy orbs spawned on mouse/touch movement
    for (let i = trails.length - 1; i >= 0; i--) {
      const tr = trails[i];
      tr.x += tr.vx * dt;
      tr.y += tr.vy * dt;
      tr.vx *= 0.96;
      tr.vy *= 0.96;
      tr.life -= tr.decay * dt;
      if (tr.life <= 0) {
        trails.splice(i, 1);
        continue;
      }
      const rad = tr.r * (0.65 + (1 - tr.life) * 0.95);
      const tg = ctx.createRadialGradient(tr.x, tr.y, 0, tr.x, tr.y, rad);
      tg.addColorStop(0, `hsla(${tr.hue}, 96%, 64%, ${0.34 * tr.life})`);
      tg.addColorStop(0.5, `hsla(${(tr.hue + 40) % 360}, 92%, 68%, ${0.14 * tr.life})`);
      tg.addColorStop(1, `hsla(${tr.hue}, 90%, 78%, 0)`);
      ctx.fillStyle = tg;
      ctx.beginPath();
      ctx.arc(tr.x, tr.y, rad, 0, Math.PI * 2);
      ctx.fill();
    }

    // 6. Tap / click expanding glow rings
    for (let i = ripples.length - 1; i >= 0; i--) {
      const rp = ripples[i];
      rp.life -= dt * 1.15;
      rp.r += (rp.maxR - rp.r) * Math.min(1, dt * 3.8);
      if (rp.life <= 0) {
        ripples.splice(i, 1);
        continue;
      }
      ctx.save();
      ctx.strokeStyle = `hsla(${rp.hue}, 94%, 60%, ${0.34 * rp.life})`;
      ctx.lineWidth = 2.5 + rp.life * 2.5;
      ctx.beginPath();
      ctx.arc(rp.x, rp.y, rp.r, 0, Math.PI * 2);
      ctx.stroke();
      ctx.restore();
    }
  }

  function loop(ts) {
    if (paused) return;
    if (!lastTs) lastTs = ts;
    const dt = Math.min(0.05, Math.max(0.001, (ts - lastTs) / 1000));
    lastTs = ts;
    elapsed += dt;
    renderFrame(dt, elapsed);
    rafId = requestAnimationFrame(loop);
  }

  resize();
  window.addEventListener("resize", () => {
    resize();
    if (prefersReduced) renderFrame(0.016, 4.2);
  }, { passive: true });
  window.addEventListener("scroll", () => { scrollShift = window.scrollY || 0; }, { passive: true });

  document.addEventListener("pointermove", (e) => {
    updatePointer(e.clientX, e.clientY, e.pointerType === "touch");
  }, { passive: true });

  document.addEventListener("touchmove", (e) => {
    const touch = e.touches && e.touches[0];
    if (touch) updatePointer(touch.clientX, touch.clientY, true);
  }, { passive: true });

  document.addEventListener("pointerdown", (e) => {
    updatePointer(e.clientX, e.clientY, e.pointerType === "touch");
    const baseHue = (elapsed * 26 + 210) % 360;
    emitRipple(e.clientX, e.clientY, baseHue);
    emitTrail(e.clientX, e.clientY, baseHue, true);
  }, { passive: true });

  document.addEventListener("visibilitychange", () => {
    paused = document.hidden;
    if (!paused && !prefersReduced) {
      lastTs = 0;
      rafId = requestAnimationFrame(loop);
    } else if (paused && rafId) {
      cancelAnimationFrame(rafId);
      rafId = 0;
    }
  });

  if (prefersReduced) {
    renderFrame(0.016, 4.2);
  } else {
    rafId = requestAnimationFrame(loop);
  }
})();

// Admin token login form handler
document.getElementById("authForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const input = document.getElementById("authTokenInput");
  const token = (input?.value || "").trim();
  const { ok, data } = await api("/gov/auth/login", {
    method: "POST",
    body: JSON.stringify({ token }),
  });
  if (!ok) {
    showAuthModal(true, data.error || "Invalid token.");
    return;
  }
  if (input) input.value = "";
  showAuthModal(false);
  showToast("Signed in.");
  await loadUsers();
  await loadOverview();
  refreshActiveTab();
});

// Boot — check auth, respect URL hash if provided
(async function init() {
  const hashTab = window.location.hash.replace("#", "").trim();
  const initialTab = VALID_TABS.includes(hashTab) ? hashTab : "overview";
  const auth = await api("/gov/auth/status");
  await loadOverview();
  if (auth.ok && !auth.data.authenticated) {
    showAuthModal(true);
    return;
  }
  await loadUsers();
  if (initialTab !== "overview") {
    switchTab(initialTab, false);
  }
})();
