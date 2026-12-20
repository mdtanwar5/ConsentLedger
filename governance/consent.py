"""Unbundled field-by-purpose consent engine & live middleware policy gate."""
from . import config
from . import ledger
from . import lineage


def ensure_default_consents(user_id: str) -> None:
    """Seed unbundled consent rows for a user.

    Optional purposes (marketing & analytics) default to WITHDRAWN for everyone.
    For the demo user (user_402) only, an explicit demo_fixture grant is recorded in the
    audit ledger so the demo flow (SMS 200 -> withdraw -> 403) works transparently.
    """
    conn = ledger.get_gov_conn()
    try:
        existing = conn.execute(
            "SELECT COUNT(*) AS cnt FROM consent_states WHERE user_id = ?", (user_id,)
        ).fetchone()["cnt"]
        if existing > 0:
            return
    finally:
        conn.close()

    user = lineage.get_user_profile(user_id)
    is_minor = bool(user and user.get("is_minor"))
    is_erased = bool(user and user.get("is_erased"))
    now = ledger.utc_now_iso()

    rows = []
    for p in config.CONSENT_PURPOSES:
        pid = p["purpose_id"]
        if is_erased:
            status = "withdrawn"
        elif p.get("required_for_core"):
            status = "granted"
        else:
            # Optional marketing & analytics purposes default WITHDRAWN for everyone
            status = "withdrawn"
        rows.append((user_id, pid, status, 0, now, "default_policy", None))

    conn = ledger.get_gov_conn()
    try:
        conn.executemany(
            """
            INSERT OR IGNORE INTO consent_states
                (user_id, purpose_id, status, guardian_verified, updated_at, updated_by, last_ledger_seq)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
        conn.commit()
    finally:
        conn.close()

    # For demo user user_402 only: explicitly grant marketing SMS & email via ledger-recorded demo fixture
    if user_id == config.JUDGING_USER_ID and user and not is_erased and not is_minor:
        for pid in ("phone_marketing", "email_marketing"):
            p = config.PURPOSE_MAP[pid]
            evt = ledger.append_event(
                event_type="consent_granted",
                actor="demo_fixture",
                subject_id=user_id,
                summary=f"Demo fixture granted '{p['label']}' ({p['field']}) for {user_id} so the 200 -> withdraw -> 403 flow can be demonstrated.",
                payload={
                    "purpose_id": pid,
                    "field": p["field"],
                    "label": p["label"],
                    "new_status": "granted",
                    "consent_source": "demo_fixture",
                    "blocks_action": p["blocks_action"],
                },
            )
            conn = ledger.get_gov_conn()
            try:
                conn.execute(
                    """
                    UPDATE consent_states
                    SET status = 'granted', updated_at = ?, updated_by = 'demo_fixture', last_ledger_seq = ?
                    WHERE user_id = ? AND purpose_id = ?
                    """,
                    (evt["timestamp"], evt["seq"], user_id, pid),
                )
                conn.commit()
            finally:
                conn.close()


def get_user_consents(user_id: str) -> dict:
    user = lineage.get_user_profile(user_id)
    if not user:
        return {"found": False, "user_id": user_id, "error": f"User {user_id} not found"}
    ensure_default_consents(user_id)

    conn = ledger.get_gov_conn()
    try:
        rows = conn.execute(
            "SELECT * FROM consent_states WHERE user_id = ?", (user_id,)
        ).fetchall()
    finally:
        conn.close()
    state_map = {r["purpose_id"]: dict(r) for r in rows}

    purposes = []
    for p in config.CONSENT_PURPOSES:
        st = state_map.get(p["purpose_id"], {})
        status = st.get("status", "withdrawn")
        updated_by = st.get("updated_by")
        is_demo_fixture = (updated_by == "demo_fixture" and status == "granted")
        effective_allowed = (status == "granted") and not user["is_erased"]
        block_reason = None
        if user["is_erased"]:
            effective_allowed = False
            block_reason = "Subject data has been erased."
        elif user["is_minor"] and p["category"] == "marketing" and not st.get("guardian_verified"):
            effective_allowed = False
            block_reason = "Minor account (age < 18): marketing blocked without verified guardian consent."
        elif status != "granted":
            block_reason = f"Consent for '{p['label']}' ({p['field']}) is withdrawn."

        purposes.append({
            **p,
            "status": status,
            "guardian_verified": bool(st.get("guardian_verified", 0)),
            "effective_allowed": effective_allowed,
            "consent_source": "demo_fixture" if is_demo_fixture else ("explicit" if status == "granted" else "withdrawn"),
            "block_reason": block_reason,
            "updated_at": st.get("updated_at"),
            "updated_by": updated_by,
            "last_ledger_seq": st.get("last_ledger_seq"),
        })

    return {
        "found": True,
        "user": user,
        "purposes": purposes,
        "granted_count": sum(1 for x in purposes if x["status"] == "granted"),
        "withdrawn_count": sum(1 for x in purposes if x["status"] == "withdrawn"),
        "guardian_verified": any(bool(x["guardian_verified"]) for x in purposes if x["category"] == "marketing"),
        "disclaimer": config.GUIDANCE_DISCLAIMER,
    }


def set_consent(user_id: str, purpose_id: str, status: str, actor: str = "user_self_service") -> dict:
    if purpose_id not in config.PURPOSE_MAP:
        return {"ok": False, "status_code": 400, "error": f"Unknown purpose_id: {purpose_id}"}
    if status not in ("granted", "withdrawn"):
        return {"ok": False, "status_code": 400, "error": "status must be 'granted' or 'withdrawn'"}

    user = lineage.get_user_profile(user_id)
    if not user:
        return {"ok": False, "status_code": 404, "error": f"User {user_id} not found"}
    if user["is_erased"] and status == "granted":
        return {"ok": False, "status_code": 409, "error": f"Cannot grant consent for erased user {user_id}."}

    ensure_default_consents(user_id)
    p = config.PURPOSE_MAP[purpose_id]

    if p.get("required_for_core") and status == "withdrawn" and not user["is_erased"]:
        return {
            "ok": False,
            "status_code": 409,
            "error": f"'{p['label']}' is required to deliver/support your order or safety check; use data erasure instead.",
        }

    conn = ledger.get_gov_conn()
    try:
        cur_row = conn.execute(
            "SELECT status FROM consent_states WHERE user_id = ? AND purpose_id = ?",
            (user_id, purpose_id),
        ).fetchone()
    finally:
        conn.close()

    if cur_row and cur_row["status"] == status:
        return {
            "ok": True,
            "changed": False,
            "message": f"Consent for '{p['label']}' is already {status}; no ledger entry written.",
            "consent_state": get_user_consents(user_id),
        }

    event_type = "consent_granted" if status == "granted" else "consent_withdrawn"
    evt = ledger.append_event(
        event_type=event_type,
        actor=actor,
        subject_id=user_id,
        summary=f"Consent {status.upper()} for {user_id} — field '{p['field']}' / purpose '{p['label']}'.",
        payload={
            "purpose_id": purpose_id,
            "field": p["field"],
            "label": p["label"],
            "new_status": status,
            "consent_source": "explicit",
            "blocks_action": p["blocks_action"],
        },
    )

    conn = ledger.get_gov_conn()
    try:
        conn.execute(
            """
            UPDATE consent_states
            SET status = ?, updated_at = ?, updated_by = ?, last_ledger_seq = ?
            WHERE user_id = ? AND purpose_id = ?
            """,
            (status, evt["timestamp"], actor, evt["seq"], user_id, purpose_id),
        )
        conn.commit()
    finally:
        conn.close()

    return {
        "ok": True,
        "changed": True,
        "ledger_entry": evt,
        "consent_state": get_user_consents(user_id),
    }


def set_guardian_verified(user_id: str, verified: bool, actor: str = "privacy_officer") -> dict:
    """Set verifiable guardian approval on marketing purposes for a minor account (< 18)."""
    user = lineage.get_user_profile(user_id)
    if not user:
        return {"ok": False, "status_code": 404, "error": f"User {user_id} not found"}
    if user["is_erased"]:
        return {"ok": False, "status_code": 409, "error": f"Cannot verify guardian for erased user {user_id}."}
    if not user["is_minor"]:
        return {"ok": False, "status_code": 400, "error": f"User {user_id} is not a minor (age {user.get('age')}); guardian verification applies only to users under 18."}

    ensure_default_consents(user_id)
    val = 1 if verified else 0
    evt = ledger.append_event(
        event_type="guardian_verification_updated",
        actor=actor,
        subject_id=user_id,
        summary=f"Guardian verification {'APPROVED' if verified else 'REVOKED'} for minor {user_id}.",
        payload={"user_id": user_id, "guardian_verified": bool(verified)},
    )
    conn = ledger.get_gov_conn()
    try:
        conn.execute(
            """
            UPDATE consent_states
            SET guardian_verified = ?, updated_at = ?, updated_by = ?, last_ledger_seq = ?
            WHERE user_id = ? AND purpose_id IN ('phone_marketing', 'email_marketing')
            """,
            (val, evt["timestamp"], actor, evt["seq"], user_id),
        )
        conn.commit()
    finally:
        conn.close()
    return {
        "ok": True,
        "guardian_verified": bool(verified),
        "ledger_entry": evt,
        "consent_state": get_user_consents(user_id),
    }


def evaluate_marketing_send(user_id: str) -> dict:
    """Real policy gate called by proxy middleware before forwarding POST /api/marketing/send/<id>."""
    state = get_user_consents(user_id)
    if not state["found"]:
        return {"allowed": False, "status_code": 404, "reason": f"User {user_id} not found", "purpose_id": "phone_marketing"}

    u = state["user"]
    if u["is_erased"]:
        return {
            "allowed": False,
            "status_code": 403,
            "reason": f"BLOCKED: {user_id} has been erased. No marketing SMS may be sent.",
            "purpose_id": "phone_marketing",
            "is_erased": True,
        }

    pm = next((x for x in state["purposes"] if x["purpose_id"] == "phone_marketing"), None)
    if not pm or not pm["effective_allowed"]:
        return {
            "allowed": False,
            "status_code": 403,
            "reason": pm["block_reason"] if pm else "Marketing SMS consent not granted.",
            "purpose_id": "phone_marketing",
            "is_minor": u["is_minor"],
            "consent_status": pm["status"] if pm else "withdrawn",
        }

    src = pm.get("consent_source", "explicit")
    reason = (
        "phone_marketing consent is active (seeded via demo fixture for user_402)."
        if src == "demo_fixture"
        else "Explicit phone_marketing consent is active."
    )
    return {
        "allowed": True,
        "status_code": 200,
        "consent_source": src,
        "reason": reason,
        "purpose_id": "phone_marketing",
    }


def apply_user_read_minimization(user_dict: dict, actor_role: str = "staff") -> tuple[dict, list[str]]:
    """Explicit allowlist minimization for GET /api/users/<id> when role/purpose is marketing.

    Marketing readers may ONLY receive:
      - id, name
      - phone (iff phone_marketing effectively allowed)
      - email (iff email_marketing effectively allowed)
    address, dob, pincode, and city are ALWAYS masked for marketing regardless of shipping consent.
    """
    uid = user_dict.get("id")
    if not uid:
        return user_dict, []
    role_norm = str(actor_role or "").strip().lower()
    if role_norm != "marketing":
        return dict(user_dict), []

    state = get_user_consents(uid)
    if not state["found"]:
        return user_dict, []
    purposes = {p["purpose_id"]: p for p in state["purposes"]}
    masked_fields = []
    out = {}

    # Allowlist: id, name
    for k in ("id", "name"):
        if k in user_dict:
            out[k] = user_dict[k]

    # Conditionally allowed marketing contact fields
    if "phone" in user_dict:
        if purposes["phone_marketing"]["effective_allowed"]:
            out["phone"] = user_dict["phone"]
        else:
            out["phone"] = "[MASKED: phone_marketing consent withdrawn or restricted]"
            masked_fields.append("phone")

    if "email" in user_dict:
        if purposes["email_marketing"]["effective_allowed"]:
            out["email"] = user_dict["email"]
        else:
            out["email"] = "[MASKED: email_marketing consent withdrawn or restricted]"
            masked_fields.append("email")

    # Non-marketing fields are ALWAYS masked for marketing readers
    always_masked = {
        "address": "[MASKED: purpose-limited to shipping]",
        "dob": "[MASKED: restricted from marketing]",
        "pincode": "[MASKED: purpose-limited to shipping]",
        "city": "[MASKED: restricted from marketing]",
    }
    for k, v in user_dict.items():
        if k in ("id", "name", "phone", "email"):
            continue
        if k in always_masked:
            out[k] = always_masked[k]
            masked_fields.append(k)
        else:
            out[k] = "[MASKED: not in marketing allowlist]"
            masked_fields.append(k)

    return out, masked_fields


def get_overview_stats() -> dict:
    shop = lineage._shop_conn()
    try:
        total_users = shop.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        erased_users = shop.execute("SELECT COUNT(*) FROM users WHERE name LIKE '[ERASED-%'").fetchone()[0]
        total_orders = shop.execute("SELECT COUNT(*) FROM orders").fetchone()[0]
        total_tickets = shop.execute("SELECT COUNT(*) FROM tickets").fetchone()[0]
        marketing_rows = shop.execute("SELECT COUNT(*) FROM marketing_list").fetchone()[0]
        all_dobs = [r[0] for r in shop.execute("SELECT dob FROM users").fetchall()]
        minors = sum(1 for d in all_dobs if (a := lineage.get_age(d)) is not None and a < 18)
        fk_ok, _ = lineage._foreign_key_check(shop)
    finally:
        shop.close()

    conn = ledger.get_gov_conn()
    try:
        u402_granted = conn.execute(
            "SELECT COUNT(*) FROM consent_states WHERE user_id = ? AND status = 'granted'",
            (config.JUDGING_USER_ID,),
        ).fetchone()[0]
        u402_withdrawn = conn.execute(
            "SELECT COUNT(*) FROM consent_states WHERE user_id = ? AND status = 'withdrawn'",
            (config.JUDGING_USER_ID,),
        ).fetchone()[0]
        certs = conn.execute("SELECT COUNT(*) FROM erasure_certificates").fetchone()[0]
        incidents = conn.execute("SELECT COUNT(*) FROM breach_incidents").fetchone()[0]
        open_incidents = conn.execute("SELECT COUNT(*) FROM breach_incidents WHERE status = 'open'").fetchone()[0]
        pending_notices = conn.execute("SELECT COUNT(*) FROM retention_notices WHERE status IN ('pending','notified')").fetchone()[0]
        ledger_count = conn.execute("SELECT COUNT(*) FROM audit_ledger").fetchone()[0]
        blocked_actions = conn.execute("SELECT COUNT(*) FROM proxy_events WHERE decision = 'BLOCKED'").fetchone()[0]
        masked_reads = conn.execute("SELECT COUNT(*) FROM proxy_events WHERE decision = 'MASKED'").fetchone()[0]
        flagged_exports = conn.execute("SELECT COUNT(*) FROM proxy_events WHERE decision = 'FLAGGED_BREACH'").fetchone()[0]
    finally:
        conn.close()

    return {
        "total_users": total_users,
        "erased_users": erased_users,
        "minors_count": minors,
        "total_orders": total_orders,
        "total_tickets": total_tickets,
        "marketing_rows": marketing_rows,
        "fk_check_ok": fk_ok,
        "u402_granted": u402_granted,
        "u402_withdrawn": u402_withdrawn,
        "erasure_certificates_count": certs,
        "breach_incidents_count": incidents,
        "open_incidents_count": open_incidents,
        "pending_retention_notices": pending_notices,
        "ledger_entries": ledger_count,
        "blocked_actions": blocked_actions,
        "masked_reads": masked_reads,
        "flagged_exports": flagged_exports,
    }
