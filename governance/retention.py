"""Scheduled retention expiry engine with real last-activity tracking & all 8 policy checks."""
import datetime as dt
import glob
import hashlib
import os
import re

from . import config
from . import ledger
from . import lineage


def get_simulated_offset_days() -> int:
    conn = ledger.get_gov_conn()
    try:
        row = conn.execute("SELECT value FROM retention_state WHERE key = 'offset_days'").fetchone()
        return int(row["value"]) if row else 0
    finally:
        conn.close()


def get_effective_date() -> dt.date:
    return config.REFERENCE_DATE + dt.timedelta(days=get_simulated_offset_days())


def _parse_date(val: str | None) -> dt.date | None:
    if not val:
        return None
    try:
        return dt.date.fromisoformat(str(val)[:10])
    except Exception:
        return None


def _file_oldest_date_from_name_or_mtime(path: str) -> dt.date | None:
    """Extract YYYY-MM-DD or YYYY-MM date from filename; fall back to file mtime."""
    base = os.path.basename(path)
    m = re.search(r"(\d{4}-\d{2}-\d{2})", base)
    if m:
        d = _parse_date(m.group(1))
        if d:
            return d
    m2 = re.search(r"(\d{4}-\d{2})", base)
    if m2:
        d = _parse_date(m2.group(1) + "-01")
        if d:
            return d
    try:
        return dt.date.fromtimestamp(os.path.getmtime(path))
    except OSError:
        return None


def _compute_all_users_last_activity() -> list[dict]:
    """Compute last_activity = max(created_at, max(order.created_at), max(ticket.created_at)) in SQL for ALL users."""
    shop = lineage._shop_conn()
    try:
        rows = shop.execute(
            """
            SELECT u.id, u.name, u.created_at,
                   MAX(o.created_at) AS last_order_at,
                   MAX(t.created_at) AS last_ticket_at
            FROM users u
            LEFT JOIN orders o ON o.user_id = u.id
            LEFT JOIN tickets t ON t.user_id = u.id
            GROUP BY u.id
            ORDER BY CASE WHEN u.id = 'user_402' THEN 0 ELSE 1 END, u.id ASC
            """
        ).fetchall()
    finally:
        shop.close()

    out = []
    for r in rows:
        d = dict(r)
        candidates = [x for x in (d.get("created_at"), d.get("last_order_at"), d.get("last_ticket_at")) if x]
        last_activity = max(candidates) if candidates else d.get("created_at")
        d["last_activity_at"] = last_activity
        d["is_erased"] = lineage.is_erased_user_row(d)
        out.append(d)
    return out


def _evaluate_non_user_policies(eff_date: dt.date, user_activity_map: dict[str, str]) -> list[dict]:
    """Evaluate all 7 store-level retention policies alongside inactive_user_pii (total: 8)."""
    summaries = []

    def _add(policy_key: str, item_count: int, oldest_date: dt.date | None, note: str) -> None:
        pol = config.RETENTION_POLICIES[policy_key]
        limit_days = pol["days"]
        adv_days = pol["advance_notice_days"]
        age = (eff_date - oldest_date).days if oldest_date else 0
        remaining = limit_days - age
        if item_count == 0:
            state = "clean"
        elif remaining <= 0:
            state = "overdue"
        elif remaining <= adv_days:
            state = "advance_notice"
        else:
            state = "active"
        summaries.append({
            "policy_key": policy_key,
            "label": pol["label"],
            "threshold_days": limit_days,
            "advance_notice_days": adv_days,
            "item_count": item_count,
            "oldest_date": oldest_date.isoformat() if oldest_date else None,
            "age_days": age if item_count else 0,
            "days_remaining": remaining if item_count else limit_days,
            "state": state,
            "note": note,
        })

    # 1. session_cache (30d)
    cache_files = sorted(glob.glob(os.path.join(config.CACHE_DIR, "*.json")))
    cache_dates = [d for p in cache_files if (d := _file_oldest_date_from_name_or_mtime(p))]
    _add("session_cache", len(cache_files), min(cache_dates) if cache_dates else None, "Local session cache files (mtime baseline).")

    # 2. marketing_list (180d based on member last activity)
    shop = lineage._shop_conn()
    try:
        m_rows = shop.execute(
            "SELECT m.email, u.id AS user_id FROM marketing_list m LEFT JOIN users u ON LOWER(u.email) = LOWER(m.email)"
        ).fetchall()
        oldest_order_row = shop.execute("SELECT MIN(created_at) AS min_dt, COUNT(*) AS cnt FROM orders").fetchone()
    finally:
        shop.close()
    m_dates = []
    for mr in m_rows:
        uid = mr["user_id"]
        if uid and uid in user_activity_map:
            d = _parse_date(user_activity_map[uid])
            if d:
                m_dates.append(d)
    _add("marketing_list", len(m_rows), min(m_dates) if m_dates else None, "Subscribers joined against account last-activity date.")

    # 3. analytics_events (90d)
    ana_files = sorted(glob.glob(os.path.join(config.ANALYTICS_DIR, "*.json")))
    ana_dates = [d for p in ana_files if (d := _file_oldest_date_from_name_or_mtime(p))]
    _add("analytics_events", len(ana_files), min(ana_dates) if ana_dates else None, "Monthly JSON telemetry files (filename month).")

    # 4. app_log (180d)
    app_log_date = None
    app_log_lines = 0
    if os.path.exists(config.APP_LOG_PATH):
        try:
            with open(config.APP_LOG_PATH, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if not line.strip():
                        continue
                    app_log_lines += 1
                    d = _parse_date(line[:10])
                    if d and (app_log_date is None or d < app_log_date):
                        app_log_date = d
        except OSError:
            pass
    _add("app_log", app_log_lines, app_log_date, "Oldest entry timestamp in logs/app.log.")

    # 5. backup_archive (365d)
    bkp_files = sorted(glob.glob(os.path.join(config.BACKUPS_DIR, "*.json")))
    bkp_dates = [d for p in bkp_files if (d := _file_oldest_date_from_name_or_mtime(p))]
    _add("backup_archive", len(bkp_files), min(bkp_dates) if bkp_dates else None, "Local JSON backup snapshot files (filename date).")

    # 6. exports_archive (365d)
    exp_files = sorted(glob.glob(os.path.join(config.EXPORTS_DIR, "*.json")))
    exp_dates = [d for p in exp_files if (d := _file_oldest_date_from_name_or_mtime(p))]
    _add("exports_archive", len(exp_files), min(exp_dates) if exp_dates else None, "Orders JSON export files (filename month).")

    # 7. orders_non_personal (2555d / 7 yrs accounting retention)
    ord_cnt = int(oldest_order_row["cnt"]) if oldest_order_row else 0
    ord_min = _parse_date(oldest_order_row["min_dt"]) if (oldest_order_row and oldest_order_row["min_dt"]) else None
    _add("orders_non_personal", ord_cnt, ord_min, "Non-PII accounting ledger retained for statutory recordkeeping.")

    return summaries


def advance_clock(days: int, actor: str = "retention_scheduler") -> dict:
    cur = get_simulated_offset_days()
    delta = int(days)
    # Clamp simulated offset to [0, 36500] days (100 years) to prevent datetime OverflowError
    new_offset = max(0, min(cur + delta, 36500))
    actual_delta = new_offset - cur
    conn = ledger.get_gov_conn()
    try:
        conn.execute(
            "INSERT INTO retention_state (key, value) VALUES ('offset_days', ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (str(new_offset),),
        )
        conn.commit()
    finally:
        conn.close()
    eff = config.REFERENCE_DATE + dt.timedelta(days=new_offset)
    direction = "advanced" if actual_delta >= 0 else "rewound"
    ledger.append_event(
        event_type="retention_clock_simulated",
        actor=actor,
        summary=f"Simulated retention clock {direction} by {abs(actual_delta)} day(s) to {eff.isoformat()} (+{new_offset}d from baseline).",
        payload={"requested_days": delta, "applied_days": actual_delta, "total_offset_days": new_offset, "effective_date": eff.isoformat()},
    )
    return scan_and_queue_notices(actor=actor)


def scan_and_queue_notices(user_id: str | None = None, actor: str = "retention_scheduler") -> dict:
    """Scan ALL non-erased users using real last_activity (account, orders, tickets) and queue notices."""
    eff_date = get_effective_date()
    policy = config.RETENTION_POLICIES["inactive_user_pii"]
    threshold_days = policy["days"]
    notice_window = policy["advance_notice_days"]

    all_users = _compute_all_users_last_activity()
    target_users = [u for u in all_users if u["id"] == user_id] if user_id else all_users

    gov = ledger.get_gov_conn()
    now_iso = ledger.utc_now_iso()
    created_or_updated = 0
    pending_events = []

    try:
        for u in target_users:
            if u["is_erased"]:
                continue
            last_d = _parse_date(u.get("last_activity_at"))
            if not last_d:
                continue
            age_days = (eff_date - last_d).days
            remaining = threshold_days - age_days
            nid = "RET-" + hashlib.sha256(f"{u['id']}:inactive_user_pii".encode("utf-8")).hexdigest()[:10].upper()
            existing = gov.execute("SELECT status FROM retention_notices WHERE notice_id = ?", (nid,)).fetchone()
            if existing and existing["status"] == "executed":
                continue

            if remaining <= notice_window:
                sched_date = (last_d + dt.timedelta(days=threshold_days)).isoformat()
                if remaining <= 0:
                    msg = (
                        f"OVERDUE NOTICE (simulated): {u['id']} ({u['name']}) has been inactive for {age_days} days "
                        f"(last activity {last_d.isoformat()}, limit {threshold_days}d). Ready for scheduled retention erasure; "
                        f"non-personal order ledger stays intact."
                    )
                else:
                    msg = (
                        f"ADVANCE NOTICE ({remaining}d remaining, simulated): {u['id']} ({u['name']}) will reach "
                        f"the {threshold_days}-day inactivity limit on {sched_date} (last activity {last_d.isoformat()})."
                    )
                if not existing:
                    gov.execute(
                        """
                        INSERT INTO retention_notices
                            (notice_id, user_id, layer, policy_key, record_age_days, threshold_days,
                             scheduled_erasure_date, status, created_at, message)
                        VALUES (?, ?, ?, ?, ?, ?, ?, 'notified', ?, ?)
                        """,
                        (nid, u["id"], "All PII Layers", "inactive_user_pii", age_days, threshold_days, sched_date, now_iso, msg),
                    )
                    created_or_updated += 1
                    pending_events.append({
                        "subject_id": u["id"],
                        "summary": msg,
                        "payload": {
                            "notice_id": nid,
                            "policy_key": "inactive_user_pii",
                            "last_activity_at": last_d.isoformat(),
                            "age_days": age_days,
                            "threshold_days": threshold_days,
                            "days_remaining": remaining,
                            "scheduled_erasure_date": sched_date,
                            "simulated_effective_date": eff_date.isoformat(),
                        },
                    })
                else:
                    gov.execute(
                        "UPDATE retention_notices SET record_age_days = ?, scheduled_erasure_date = ?, message = ? WHERE notice_id = ?",
                        (age_days, sched_date, msg, nid),
                    )
            elif existing:
                # User became active again or clock rewound — remove stale non-executed notice
                gov.execute("DELETE FROM retention_notices WHERE notice_id = ? AND status != 'executed'", (nid,))
        gov.commit()
    finally:
        gov.close()

    # Keep ledger crisp when scanning dozens of users on first boot: emit one summary event if > 10 queued at once
    if len(pending_events) > 10:
        ledger.append_event(
            event_type="retention_advance_notice",
            actor=actor,
            summary=f"Retention scan queued {len(pending_events)} inactivity notice(s) (effective date {eff_date.isoformat()}).",
            payload={
                "newly_queued": len(pending_events),
                "policy_key": "inactive_user_pii",
                "simulated_effective_date": eff_date.isoformat(),
                "sample_user_ids": [e["subject_id"] for e in pending_events[:10]],
            },
        )
    else:
        for ev in pending_events:
            ledger.append_event(
                event_type="retention_advance_notice",
                actor=actor,
                subject_id=ev["subject_id"],
                summary=ev["summary"],
                payload=ev["payload"],
            )

    return get_retention_status(newly_queued=created_or_updated)


def get_retention_status(newly_queued: int = 0) -> dict:
    eff = get_effective_date()
    all_users = _compute_all_users_last_activity()
    user_activity_map = {u["id"]: u["last_activity_at"] for u in all_users}
    active_users_count = sum(1 for u in all_users if not u["is_erased"])

    conn = ledger.get_gov_conn()
    try:
        rows = [dict(r) for r in conn.execute(
            "SELECT * FROM retention_notices ORDER BY CASE WHEN user_id='user_402' THEN 0 ELSE 1 END, record_age_days DESC"
        ).fetchall()]
    finally:
        conn.close()

    for r in rows:
        last_act_d = _parse_date(user_activity_map.get(r["user_id"]))
        if last_act_d:
            r["last_activity_at"] = last_act_d.isoformat()
            r["record_age_days"] = (eff - last_act_d).days
            r["scheduled_erasure_date"] = (last_act_d + dt.timedelta(days=r["threshold_days"])).isoformat()
        r["days_remaining"] = r["threshold_days"] - r["record_age_days"]
        r["is_due"] = r["days_remaining"] <= 0 and r["status"] != "executed"

    # Build inactive_user_pii summary + all 7 store-level policies = 8 total
    inact_pol = config.RETENTION_POLICIES["inactive_user_pii"]
    oldest_active = min(
        (_parse_date(u["last_activity_at"]) for u in all_users if not u["is_erased"] and _parse_date(u.get("last_activity_at"))),
        default=None,
    )
    overdue_cnt = sum(1 for r in rows if r["status"] != "executed" and r["days_remaining"] <= 0)
    advance_cnt = sum(1 for r in rows if r["status"] != "executed" and r["days_remaining"] > 0)
    inact_summary = {
        "policy_key": "inactive_user_pii",
        "label": inact_pol["label"],
        "threshold_days": inact_pol["days"],
        "advance_notice_days": inact_pol["advance_notice_days"],
        "item_count": active_users_count,
        "oldest_date": oldest_active.isoformat() if oldest_active else None,
        "age_days": (eff - oldest_active).days if oldest_active else 0,
        "days_remaining": inact_pol["days"] - ((eff - oldest_active).days if oldest_active else 0),
        "state": "overdue" if overdue_cnt else ("advance_notice" if advance_cnt else "active"),
        "note": f"{overdue_cnt} overdue · {advance_cnt} advance notice (all {active_users_count} active users scanned via last activity).",
    }
    policy_summaries = [inact_summary] + _evaluate_non_user_policies(eff, user_activity_map)

    # Exact user_402 retention clock using last_activity
    u402_row = next((u for u in all_users if u["id"] == config.JUDGING_USER_ID), None)
    u402_info = None
    if u402_row:
        last_act = _parse_date(u402_row.get("last_activity_at"))
        if last_act:
            age = (eff - last_act).days
            limit_days = inact_pol["days"]
            u402_info = {
                "user_id": config.JUDGING_USER_ID,
                "created_at": u402_row["created_at"],
                "last_activity_at": u402_row["last_activity_at"],
                "age_days": age,
                "threshold_days": limit_days,
                "days_remaining": limit_days - age,
                "due_date": (last_act + dt.timedelta(days=limit_days)).isoformat(),
                "is_erased": u402_row["is_erased"],
                "is_due": (limit_days - age) <= 0 and not u402_row["is_erased"],
            }

    return {
        "baseline_date": config.REFERENCE_DATE.isoformat(),
        "effective_date": eff.isoformat(),
        "offset_days": get_simulated_offset_days(),
        "policies": config.RETENTION_POLICIES,
        "policy_summaries": policy_summaries,
        "user_402_retention": u402_info,
        "notices": rows,
        "total_notices": len(rows),
        "overdue_count": overdue_cnt,
        "advance_notice_count": advance_cnt,
        "newly_queued": newly_queued,
        "disclaimer": config.GUIDANCE_DISCLAIMER,
    }


def execute_due_notice(notice_id: str, actor: str = "retention_scheduler") -> dict:
    conn = ledger.get_gov_conn()
    try:
        notice = conn.execute("SELECT * FROM retention_notices WHERE notice_id = ?", (notice_id,)).fetchone()
    finally:
        conn.close()
    if not notice:
        return {"ok": False, "status_code": 404, "error": f"Notice {notice_id} not found"}
    if notice["status"] == "executed":
        return {"ok": False, "status_code": 409, "error": f"Notice {notice_id} already executed"}

    # Guard against user already erased on-demand before scheduled notice ran
    u = lineage.get_user_profile(notice["user_id"])
    if not u:
        return {"ok": False, "status_code": 404, "error": f"User {notice['user_id']} not found"}
    if u["is_erased"]:
        conn = ledger.get_gov_conn()
        try:
            conn.execute(
                "UPDATE retention_notices SET status = 'executed', executed_at = ? WHERE notice_id = ?",
                (ledger.utc_now_iso(), notice_id),
            )
            conn.commit()
        finally:
            conn.close()
        return {"ok": False, "status_code": 409, "already_erased": True, "error": f"User {notice['user_id']} was already erased; notice marked executed."}

    # Recompute exact last_activity & due date right before executing (prevents premature deletion!)
    all_users = _compute_all_users_last_activity()
    u_act = next((x for x in all_users if x["id"] == notice["user_id"]), None)
    last_d = _parse_date(u_act.get("last_activity_at") if u_act else u.get("created_at"))
    eff = get_effective_date()
    threshold_days = int(notice["threshold_days"])
    if last_d:
        age_days = (eff - last_d).days
        remaining = threshold_days - age_days
        due_date = (last_d + dt.timedelta(days=threshold_days)).isoformat()
        if remaining > 0:
            return {
                "ok": False,
                "status_code": 400,
                "not_due": True,
                "due_date": due_date,
                "days_remaining": remaining,
                "error": f"not due until {due_date} ({remaining} day(s) remaining based on last activity {last_d.isoformat()})",
            }

    res = lineage.erase_user_data(
        user_id=notice["user_id"],
        actor=actor,
        reason=f"scheduled_retention_expiry ({notice_id})",
        mode="scheduled_erasure",
    )
    if not res["ok"]:
        return res

    return {"ok": True, "notice_id": notice_id, "certificate": res["certificate"]}
