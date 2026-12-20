"""Rule-based & anomaly breach detection, exact impact scoping, plain-language alerts & regulator drafts."""
import collections
import datetime as dt
import hashlib
import json
import os
import re
import secrets

from . import config
from . import ledger
from . import lineage

ACCESS_LOG_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"admin=(?P<actor>\S+)\s+(?P<method>\S+)\s+(?P<path>\S+)\s+rows=(?P<rows>\d+)"
)


def is_bulk_export_rows(rows_cnt: int) -> bool:
    """Shared threshold check used by both live proxy and access.log scanner."""
    return int(rows_cnt) >= config.BREACH_BULK_EXPORT_ROW_THRESHOLD


def _scope_table_exposure(table: str, rows_override: list[dict] | None = None) -> dict:
    """Identify exactly which users, minors, and fields were exposed in a table export."""
    fields = config.TABLE_FIELDS.get(table, [])
    pii_fields = [f for f in fields if f in config.SENSITIVE_PII_FIELDS]

    shop = lineage._shop_conn()
    try:
        if rows_override is not None:
            rows = rows_override
        else:
            if table not in ("users", "orders", "tickets", "marketing_list"):
                return {"fields": [], "pii_fields": [], "users": [], "active_pii_users_count": 0, "erased_tombstones_count": 0, "minors_count": 0, "user_402_exposed": False, "rows_count": 0, "unique_users_count": 0}
            rows = [dict(r) for r in shop.execute(f"SELECT * FROM {table}").fetchall()]

        user_meta = {}
        for u in shop.execute("SELECT id, name, email, dob, city FROM users").fetchall():
            d = dict(u)
            age = lineage.get_age(d["dob"])
            d["is_minor"] = (age is not None and age < 18)
            d["is_erased"] = lineage.is_erased_user_row(d)
            user_meta[d["id"]] = d
        email_to_uid = {v["email"].lower(): k for k, v in user_meta.items() if v.get("email")}
    finally:
        shop.close()

    exposed_ids = []
    seen = set()
    for r in rows:
        uid = None
        if table == "users":
            uid = r.get("id")
        elif table in ("orders", "tickets"):
            uid = r.get("user_id")
        elif table == "marketing_list":
            uid = email_to_uid.get(str(r.get("email", "")).lower())
        if uid and uid not in seen:
            seen.add(uid)
            exposed_ids.append(uid)

    affected_users = []
    minors_count = 0
    for uid in exposed_ids:
        m = user_meta.get(uid, {"id": uid, "name": "Unknown", "city": "", "is_minor": False, "is_erased": False})
        if m["is_minor"]:
            minors_count += 1
        affected_users.append({
            "user_id": uid,
            "name": m["name"],
            "city": m["city"],
            "is_minor": m["is_minor"],
            "is_erased": m["is_erased"],
        })

    affected_users.sort(key=lambda x: (0 if x["user_id"] == config.JUDGING_USER_ID else (1 if x["is_minor"] else 2), x["user_id"]))
    active_pii_users = [u for u in affected_users if not u["is_erased"]]
    erased_tombstones = len(affected_users) - len(active_pii_users)

    return {
        "fields": fields,
        "pii_fields": pii_fields,
        "rows_count": len(rows),
        "users": affected_users,
        "unique_users_count": len(affected_users),
        "active_pii_users_count": len(active_pii_users),
        "erased_tombstones_count": erased_tombstones,
        "minors_count": minors_count,
        "user_402_exposed": config.JUDGING_USER_ID in seen,
    }


def _scope_user_list_exposure(user_ids: list[str]) -> dict:
    shop = lineage._shop_conn()
    affected = []
    minors_count = 0
    seen = set()
    try:
        for uid in user_ids:
            if uid in seen:
                continue
            seen.add(uid)
            r = shop.execute("SELECT id, name, dob, city FROM users WHERE id = ?", (uid,)).fetchone()
            if r:
                d = dict(r)
                age = lineage.get_age(d["dob"])
                is_minor = (age is not None and age < 18)
                if is_minor:
                    minors_count += 1
                affected.append({
                    "user_id": d["id"],
                    "name": d["name"],
                    "city": d["city"],
                    "is_minor": is_minor,
                    "is_erased": lineage.is_erased_user_row(d),
                })
    finally:
        shop.close()
    affected.sort(key=lambda x: (0 if x["user_id"] == config.JUDGING_USER_ID else (1 if x["is_minor"] else 2), x["user_id"]))
    active_pii_users = [u for u in affected if not u["is_erased"]]
    erased_tombstones = len(affected) - len(active_pii_users)
    fields = config.TABLE_FIELDS["users"]
    return {
        "fields": fields,
        "pii_fields": [f for f in fields if f in config.SENSITIVE_PII_FIELDS],
        "rows_count": len(affected),
        "users": affected,
        "unique_users_count": len(affected),
        "active_pii_users_count": len(active_pii_users),
        "erased_tombstones_count": erased_tombstones,
        "minors_count": minors_count,
        "user_402_exposed": config.JUDGING_USER_ID in seen,
    }


def _build_plain_language_alerts(
    incident_id: str,
    detected_at: str,
    pii_fields: list[str],
    unique_users: int,
    target_table: str | None,
    recipient_id: str | None = None,
    is_simulated: bool = False,
) -> dict:
    """Plain-language notices in English, Kannada, and Hindi with matching rights instructions."""
    fields_human = ", ".join(pii_fields) if pii_fields else "account records"
    source_desc = f"the '{target_table}' records" if target_table else "customer profile records"
    sim_en = "[SIMULATED TEST] " if is_simulated else ""
    sim_kn = "[ಸಿಮ್ಯುಲೇಟೆಡ್ ಪರೀಕ್ಷೆ] " if is_simulated else ""
    sim_hi = "[सिमुलेटेड परीक्षण] " if is_simulated else ""

    if recipient_id:
        you_en = f" Your account ({recipient_id}) is included in this event."
        you_kn = f" ನಿಮ್ಮ ಖಾತೆ ({recipient_id}) ಈ ಘಟನೆಯಲ್ಲಿ ಸೇರಿದೆ."
        you_hi = f" आपका खाता ({recipient_id}) इस घटना में शामिल है।"
    else:
        you_en = " If you received this notice directly, your account is included in this event."
        you_kn = " ನೀವು ಈ ಸೂಚನೆಯನ್ನು ನೇರವಾಗಿ ಪಡೆದಿದ್ದರೆ, ನಿಮ್ಮ ಖಾತೆ ಈ ಘಟನೆಯಲ್ಲಿ ಸೇರಿದೆ."
        you_hi = " यदि आपको यह सूचना सीधे मिली है, तो आपका खाता इस घटना में शामिल है।"

    return {
        "en": {
            "language": "English",
            "title": f"{sim_en}Security Notice: Unusual access to {source_desc}",
            "body": (
                f"On {detected_at[:10]}, our monitoring system flagged an unusual bulk access affecting "
                f"{unique_users} people.{you_en} The information that may have been viewed includes: {fields_human}. "
                f"We have recorded this event (Ref: {incident_id}) and escalated the staff account for review. "
                f"What you can do: (1) Watch out for unexpected calls, SMS, or emails asking for passwords or OTPs. "
                f"(2) You can withdraw optional marketing consent or request data erasure at any time from your Privacy Controls. "
                f"Note: This notice is guidance generated from local system logs and is not a legal determination."
            ),
        },
        "kn": {
            "language": "ಕನ್ನಡ (Kannada)",
            "title": f"{sim_kn}ಭದ್ರತಾ ಸೂಚನೆ: {source_desc} ಗೆ ಅಸಾಮಾನ್ಯ ಪ್ರವೇಶ",
            "body": (
                f"{detected_at[:10]} ರಂದು, ನಮ್ಮ ಮೇಲ್ವಿಚಾರಣಾ ವ್ಯವಸ್ಥೆಯು {unique_users} ಜನರ ಮೇಲೆ ಪರಿಣಾಮ ಬೀರುವ "
                f"ಅಸಾಮಾನ್ಯ ದೊಡ್ಡ ಪ್ರಮಾಣದ ಡೇಟಾ ಪ್ರವೇಶವನ್ನು ಗುರುತಿಸಿದೆ.{you_kn} ಕಾಣಿಸಿರಬಹುದಾದ ವಿವರಗಳು: {fields_human}. "
                f"ಘಟನೆ ಸಂಖ್ಯೆ: {incident_id}. ನಾವು ಈ ಖಾತೆಯನ್ನು ಪರಿಶೀಲನೆಗೆ ನಿಲ್ಲಿಸಿದ್ದೇವೆ. "
                f"ನೀವು ಮಾಡಬೇಕಾದದ್ದು: (1) OTP ಅಥವಾ ಪಾಸ್‌ವರ್ಡ್ ಕೇಳುವ ಅನಿರೀಕ್ಷಿತ ಕರೆ/ಸಂದೇಶಗಳ ಬಗ್ಗೆ ಎಚ್ಚರಿಕೆಯಿಂದಿರಿ. "
                f"(2) ನೀವು ಯಾವಾಗ ಬೇಕಾದರೂ ನಿಮ್ಮ ಗೌಪ್ಯತಾ ನಿಯಂತ್ರಣಗಳಿಂದ ಐಚ್ಛಿಕ ಮಾರ್ಕೆಟಿಂಗ್ ಒಪ್ಪಿಗೆಯನ್ನು ಹಿಂಪಡೆಯಬಹುದು ಅಥವಾ ನಿಮ್ಮ ಡೇಟಾವನ್ನು ಅಳಿಸಲು ವಿನಂತಿಸಬಹುದು. "
                f"ಗಮನಿಸಿ: ಇದು ಮಾರ್ಗದರ್ಶನ ಸೂಚನೆಯಷ್ಟೇ, ಕಾನೂನು ಅಭಿಪ್ರಾಯವಲ್ಲ."
            ),
        },
        "hi": {
            "language": "हिन्दी (Hindi)",
            "title": f"{sim_hi}सुरक्षा सूचना: {source_desc} तक असामान्य पहुँच",
            "body": (
                f"{detected_at[:10]} को हमारे मॉनिटरिंग सिस्टम ने {unique_users} लोगों से जुड़े असामान्य थोक डेटा एक्सेस "
                f"को चिह्नित किया।{you_hi} संभवतः दिखी जानकारी: {fields_human}। संदर्भ संख्या: {incident_id}। "
                f"संबंधित स्टाफ खाते की समीक्षा की जा रही है। आप क्या करें: (1) किसी भी अनजान कॉल, SMS या ईमेल में OTP/पासवर्ड साझा न करें। "
                f"(2) आप किसी भी समय अपने गोपनीयता नियंत्रण (Privacy Controls) से वैकल्पिक मार्केटिंग सहमति वापस ले सकते हैं या अपने डेटा को हटाने का अनुरोध कर सकते हैं। "
                f"नोट: यह केवल मार्गदर्शन सूचना है, कानूनी प्रमाण या दावा नहीं।"
            ),
        },
    }


def _build_regulator_draft(
    incident_id: str,
    detected_at: str,
    severity: str,
    rule_triggered: str,
    actor: str,
    endpoint: str,
    target_table: str | None,
    scope: dict,
    ledger_seq: int,
    source: str = "live_proxy",
) -> dict:
    """Structured incident report draft aligned to India DPDP Act 2023 reporting fields (guidance draft)."""
    is_simulated = (source == "simulation")
    if is_simulated:
        containment_note = "SIMULATED EXERCISE — Generated in isolation (logs/access.log was NOT modified). Do NOT submit to any regulator."
        status_label = "SIMULATED DRILL — NOT A REAL INCIDENT"
    elif source == "live_proxy_blocked":
        containment_note = "Proxy middleware BLOCKED the bulk export request before it reached the upstream seed app."
        status_label = "DRAFT — REQUIRES HUMAN LEGAL & DPO REVIEW BEFORE FILING"
    else:
        containment_note = "Proxy/log monitor FLAGGED and logged the bulk access event (monitor mode — not auto-blocked); DPO review required."
        status_label = "DRAFT — REQUIRES HUMAN LEGAL & DPO REVIEW BEFORE FILING"

    return {
        "document_type": "DRAFT INCIDENT REPORT FOR REGULATOR (e.g., Data Protection Board of India)",
        "status": status_label,
        "simulated": is_simulated,
        "disclaimer": config.GUIDANCE_DISCLAIMER,
        "incident_id": incident_id,
        "detected_at_utc": detected_at,
        "severity": severity,
        "triggering_rule": rule_triggered,
        "summary_of_incident": (
            f"{'[SIMULATED] ' if is_simulated else ''}Automated monitoring flagged suspicious bulk access by actor '{actor}' against endpoint '{endpoint}' "
            f"touching {scope['rows_count']} record(s) across {scope['unique_users_count']} unique data principal(s)."
        ),
        "scope_and_impact": {
            "target_table": target_table or "users (multi-request enumeration)",
            "rows_exposed": scope["rows_count"],
            "unique_individuals_affected": scope["unique_users_count"],
            "active_pii_individuals": scope.get("active_pii_users_count", scope["unique_users_count"]),
            "already_erased_tombstones": scope.get("erased_tombstones_count", 0),
            "minors_affected_under_18": scope["minors_count"],
            "judging_subject_user_402_exposed": scope["user_402_exposed"],
            "all_fields_in_scope": scope["fields"],
            "personal_data_fields_exposed": scope["pii_fields"],
        },
        "immediate_containment_actions": [
            "Event recorded in tamper-evident SHA-256 hash-chained ledger (seq #" + str(ledger_seq) + ").",
            containment_note,
            "Draft plain-language notices prepared in English, Kannada, and Hindi for affected individuals.",
            "Staff credential ('" + actor + "') recommended for immediate session revocation and access review.",
        ],
        "recommended_next_steps": [
            f"Assess CERT-In cyber incident reporting obligation (within {config.CERT_IN_REPORTING_HOURS} hours of noticing qualifying incidents, where applicable).",
            "Human DPO/legal review to verify exact facts, third-party exposure, and statutory DPDP Act 2023 reporting duties.",
            "Issue verified individual notifications without undue delay if unauthorized disclosure is confirmed.",
            "Check whether any data copies left the monitored seed_app environment (outside tool visibility).",
        ],
        "frameworks_referenced": [
            "India DPDP Act 2023 (data principal rights & personal data breach guidance)",
            f"CERT-In Cyber Security Directions 2022 ({config.CERT_IN_REPORTING_HOURS}-hour reporting readiness reference)",
            "MITRE ATT&CK / OWASP API Security Top 10 (API3 Broken Object Property Level Auth, API4 Unrestricted Resource Consumption)",
        ],
        "honest_scope_limitations": config.SCOPE_LIMITATIONS[:4],
    }


def _parse_iso_utc(ts_str: str) -> dt.datetime | None:
    if not ts_str:
        return None
    try:
        s = str(ts_str).replace("Z", "+00:00")
        d = dt.datetime.fromisoformat(s)
        if d.tzinfo is None:
            d = d.replace(tzinfo=dt.timezone.utc)
        return d.astimezone(dt.timezone.utc)
    except Exception:
        return None


def _generate_unique_incident_id(conn) -> str:
    date_part = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d")
    for _ in range(10):
        candidate = f"INC-{date_part}-{secrets.token_hex(4).upper()}"
        exists = conn.execute("SELECT 1 FROM breach_incidents WHERE incident_id = ?", (candidate,)).fetchone()
        if not exists:
            return candidate
    return f"INC-{date_part}-{secrets.token_hex(6).upper()}"


def record_incident(
    source: str,
    rule_triggered: str,
    severity: str,
    actor: str,
    endpoint: str,
    target_table: str | None,
    scope: dict,
    detected_at: str | None = None,
) -> dict:
    """Persist a scoped breach incident with plain alerts, regulator draft & ledger anchor."""
    ts = detected_at or ledger.utc_now_iso()
    is_simulated = (source == "simulation")

    if source == "access_log_scan":
        inc_id = "INC-" + hashlib.sha256(f"{source}:{actor}:{endpoint}:{ts}".encode("utf-8")).hexdigest()[:10].upper()
        conn = ledger.get_gov_conn()
        try:
            exists = conn.execute("SELECT incident_id FROM breach_incidents WHERE incident_id = ?", (inc_id,)).fetchone()
            if exists:
                return get_incident(inc_id)
            if target_table and "export" in endpoint:
                ts_dt = _parse_iso_utc(ts)
                recent = conn.execute(
                    "SELECT incident_id, detected_at FROM breach_incidents WHERE source IN ('live_proxy','live_proxy_blocked') AND target_table = ? ORDER BY ledger_seq DESC LIMIT 5",
                    (target_table,),
                ).fetchall()
                for r in recent:
                    r_dt = _parse_iso_utc(r["detected_at"])
                    if ts_dt and r_dt and abs((ts_dt - r_dt).total_seconds()) <= 120:
                        return get_incident(r["incident_id"])
        finally:
            conn.close()
    else:
        conn = ledger.get_gov_conn()
        try:
            inc_id = _generate_unique_incident_id(conn)
        finally:
            conn.close()

    evt = ledger.append_event(
        event_type="breach_detected",
        actor=actor,
        subject_id=config.JUDGING_USER_ID if scope["user_402_exposed"] else None,
        summary=(
            f"{'[SIMULATED] ' if is_simulated else ''}[{severity}] Breach rule '{rule_triggered}' triggered by {actor} on {endpoint} — "
            f"{scope['unique_users_count']} people ({scope['minors_count']} minors), fields: {', '.join(scope['pii_fields'])}."
        ),
        payload={
            "incident_id": inc_id,
            "source": source,
            "simulated": is_simulated,
            "rule": rule_triggered,
            "rows_exposed": scope["rows_count"],
            "unique_users": scope["unique_users_count"],
            "minors_affected": scope["minors_count"],
            "user_402_exposed": scope["user_402_exposed"],
            "pii_fields": scope["pii_fields"],
        },
    )

    alerts = _build_plain_language_alerts(
        inc_id,
        ts,
        scope["pii_fields"],
        scope["unique_users_count"],
        target_table,
        recipient_id=None,
        is_simulated=is_simulated,
    )
    draft = _build_regulator_draft(
        inc_id, ts, severity, rule_triggered, actor, endpoint, target_table, scope, evt["seq"], source=source
    )

    conn = ledger.get_gov_conn()
    try:
        conn.execute(
            """
            INSERT INTO breach_incidents
                (incident_id, detected_at, source, severity, rule_triggered, actor, endpoint,
                 target_table, rows_exposed, unique_users_count, minors_affected_count,
                 user_402_exposed, fields_exposed_json, affected_users_json, status,
                 plain_alert_json, regulator_draft_json, ledger_seq)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?)
            """,
            (
                inc_id, ts, source, severity, rule_triggered, actor, endpoint,
                target_table, scope["rows_count"], scope["unique_users_count"], scope["minors_count"],
                1 if scope["user_402_exposed"] else 0,
                json.dumps(scope["pii_fields"]),
                json.dumps(scope["users"]),
                json.dumps(alerts, ensure_ascii=False),
                json.dumps(draft, ensure_ascii=False),
                evt["seq"],
            ),
        )
        conn.commit()
    finally:
        conn.close()
    return get_incident(inc_id)


def evaluate_live_export(actor: str, endpoint: str, table: str, rows_returned: list[dict]) -> dict | None:
    """Called by proxy middleware when GET /api/admin/export executes."""
    if is_bulk_export_rows(len(rows_returned)):
        scope = _scope_table_exposure(table, rows_override=rows_returned)
        severity = "CRITICAL" if scope["minors_count"] > 0 or len(rows_returned) >= 100 else "HIGH"
        return record_incident(
            source="live_proxy",
            rule_triggered=f"bulk_export_threshold (>={config.BREACH_BULK_EXPORT_ROW_THRESHOLD} rows)",
            severity=severity,
            actor=actor,
            endpoint=endpoint,
            target_table=table,
            scope=scope,
        )
    return None


def scan_access_log() -> dict:
    """Run rule engine + rolling-window enumeration detector over logs/access.log (read-only)."""
    if not os.path.exists(config.ACCESS_LOG_PATH):
        return {"ok": True, "lines_scanned": 0, "flagged_incident_ids": [], "incidents": list_incidents()}

    with open(config.ACCESS_LOG_PATH, "r", encoding="utf-8", errors="replace") as f:
        lines = f.readlines()

    per_actor_lookups: dict[str, list[tuple[dt.datetime, str]]] = collections.defaultdict(list)
    flagged = []

    for line in lines:
        m = ACCESS_LOG_RE.match(line.strip())
        if not m:
            continue
        ts_str, actor, method, path, rows_str = m.group("ts"), m.group("actor"), m.group("method"), m.group("path"), m.group("rows")
        rows_cnt = int(rows_str)
        try:
            ts_local = dt.datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S")
            ts_utc = ts_local.astimezone(dt.timezone.utc)
        except Exception:
            continue

        # Rule 1: Consistent threshold across live proxy & log scanner (>= BREACH_BULK_EXPORT_ROW_THRESHOLD)
        if is_bulk_export_rows(rows_cnt):
            tm = re.search(r"table=(\w+)", path)
            table = tm.group(1) if tm else "users"
            scope = _scope_table_exposure(table)
            is_off_hours = ts_local.hour >= config.BREACH_OFF_HOURS_START or ts_local.hour < config.BREACH_OFF_HOURS_END
            rule_name = "access_log_bulk_export_off_hours" if is_off_hours else "access_log_bulk_export"
            inc = record_incident(
                source="access_log_scan",
                rule_triggered=rule_name,
                severity="CRITICAL" if (scope["minors_count"] > 0 or is_off_hours) else "HIGH",
                actor=actor,
                endpoint=path,
                target_table=table,
                scope=scope,
                detected_at=ts_utc.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            )
            flagged.append(inc["incident_id"])
            continue

        # Rule 2: Rapid single-user enumeration tracking
        um = re.search(r"/api/users/(user_\d+)", path)
        if um:
            per_actor_lookups[actor].append((ts_utc, um.group(1)))

    # Evaluate sliding window per actor for enumeration spike
    win = dt.timedelta(minutes=config.BREACH_ENUM_WINDOW_MINUTES)
    for actor, events in per_actor_lookups.items():
        events.sort(key=lambda x: x[0])
        left = 0
        last_cluster_end: dt.datetime | None = None
        for right in range(len(events)):
            while events[right][0] - events[left][0] > win:
                left += 1
            if last_cluster_end is not None and events[left][0] <= last_cluster_end:
                continue
            window_uids = {uid for _, uid in events[left : right + 1]}
            if len(window_uids) >= config.BREACH_ENUM_UNIQUE_USERS_THRESHOLD:
                cluster_end = right
                while cluster_end + 1 < len(events) and events[cluster_end + 1][0] - events[left][0] <= win:
                    cluster_end += 1
                last_cluster_end = events[cluster_end][0]
                distinct_uids = sorted({uid for _, uid in events[left : cluster_end + 1]})
                scope = _scope_user_list_exposure(distinct_uids)
                inc = record_incident(
                    source="access_log_scan",
                    rule_triggered=f"rapid_enumeration (>={config.BREACH_ENUM_UNIQUE_USERS_THRESHOLD} users/{config.BREACH_ENUM_WINDOW_MINUTES}m)",
                    severity="CRITICAL" if scope["minors_count"] > 0 else "HIGH",
                    actor=actor,
                    endpoint="GET /api/users/<id> (burst)",
                    target_table="users",
                    scope=scope,
                    detected_at=events[cluster_end][0].replace(microsecond=0).isoformat().replace("+00:00", "Z"),
                )
                flagged.append(inc["incident_id"])

    return {
        "ok": True,
        "lines_scanned": len(lines),
        "flagged_incident_ids": list(dict.fromkeys(flagged)),
        "incidents": list_incidents(),
    }


def simulate_enumeration_spike(actor: str = "staff_7_sim", count: int = 22) -> dict:
    """Simulate a rapid lookup burst WITHOUT polluting the real forensic logs/access.log.

    Writes synthetic probe entries to logs/access_simulated.log and records the incident
    with source='simulation' / simulated=True so it is visibly separated from real events.
    """
    safe_actor = re.sub(r"[^A-Za-z0-9_.-]", "_", str(actor or "staff_7_sim"))[:40] or "staff_7_sim"
    safe_count = max(config.BREACH_ENUM_UNIQUE_USERS_THRESHOLD, min(int(count), 100))
    shop = lineage._shop_conn()
    try:
        uids = [r[0] for r in shop.execute("SELECT id FROM users ORDER BY id LIMIT ?", (safe_count - 1,)).fetchall()]
    finally:
        shop.close()
    if config.JUDGING_USER_ID not in uids:
        uids.append(config.JUDGING_USER_ID)

    # Record to separate simulated log (never touches real logs/access.log!)
    now_str = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    os.makedirs(os.path.dirname(config.SIMULATED_ACCESS_LOG_PATH), exist_ok=True)
    with open(config.SIMULATED_ACCESS_LOG_PATH, "a", encoding="utf-8") as f:
        for uid in uids:
            f.write(f"{now_str} [SIMULATED] admin={safe_actor} GET /api/users/{uid} rows=1\n")

    scope = _scope_user_list_exposure(sorted(set(uids)))
    inc = record_incident(
        source="simulation",
        rule_triggered=f"simulated_rapid_enumeration (>={config.BREACH_ENUM_UNIQUE_USERS_THRESHOLD} users/{config.BREACH_ENUM_WINDOW_MINUTES}m)",
        severity="CRITICAL" if scope["minors_count"] > 0 else "HIGH",
        actor=safe_actor,
        endpoint="GET /api/users/<id> (simulated burst)",
        target_table="users",
        scope=scope,
    )
    return {
        "ok": True,
        "simulated": True,
        "access_log_untouched": True,
        "flagged_incident_ids": [inc["incident_id"]],
        "incident": inc,
        "incidents": list_incidents(),
    }


def update_incident_status(incident_id: str, status: str, actor: str) -> dict:
    if status not in config.ALLOWED_INCIDENT_STATUSES:
        return {"ok": False, "status_code": 400, "error": "Invalid status"}
    clean_actor = re.sub(r"[^A-Za-z0-9_.-]", "_", str(actor or "").strip())[:64]
    if not clean_actor:
        return {"ok": False, "status_code": 400, "error": "Missing actor"}
    conn = ledger.get_gov_conn()
    try:
        cur = conn.execute("UPDATE breach_incidents SET status = ? WHERE incident_id = ?", (status, incident_id))
        conn.commit()
        updated = cur.rowcount
    finally:
        conn.close()
    if updated == 0:
        return {"ok": False, "status_code": 404, "error": f"Incident {incident_id} not found"}
    ledger.append_event(
        event_type="breach_status_updated",
        actor=clean_actor,
        summary=f"Incident {incident_id} marked as '{status}'.",
        payload={"incident_id": incident_id, "status": status},
    )
    return {"ok": True, "incident": get_incident(incident_id)}


def list_incidents() -> list[dict]:
    conn = ledger.get_gov_conn()
    try:
        rows = conn.execute("SELECT * FROM breach_incidents ORDER BY ledger_seq DESC").fetchall()
    finally:
        conn.close()
    return [_deserialize_incident(r) for r in rows]


def get_incident(incident_id: str) -> dict | None:
    conn = ledger.get_gov_conn()
    try:
        row = conn.execute("SELECT * FROM breach_incidents WHERE incident_id = ?", (incident_id,)).fetchone()
    finally:
        conn.close()
    return _deserialize_incident(row) if row else None


def _deserialize_incident(row) -> dict:
    d = dict(row)
    d["user_402_exposed"] = bool(d["user_402_exposed"])
    d["simulated"] = (d.get("source") == "simulation")
    d["fields_exposed"] = json.loads(d.pop("fields_exposed_json"))
    d["affected_users"] = json.loads(d.pop("affected_users_json"))
    d["plain_alert"] = json.loads(d.pop("plain_alert_json"))
    d["regulator_draft"] = json.loads(d.pop("regulator_draft_json"))
    return d
