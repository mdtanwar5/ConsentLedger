"""Multi-format data lineage scanner & cross-layer erasure engine.

Solves the real-world starter kit quirk: the same person appears in different formats
across SQLite tables, flat logs, and JSON exports/cache/backups/analytics:
  - Phone: 9999912402 | +91 99999 12402 | 099999-12402 | +91-9999912402
  - Email, Name, Street address, user_id
  - Free-text support tickets containing PII or sensitive family/health mentions

Hardened for:
  - Per-layer error isolation (one corrupt JSON file never blocks erasure of other stores)
  - Safe concurrent app.log tail preservation (re-reads appended bytes before atomic replace)
  - Word-boundary matching for names, addresses, and sensitive free-text phrases
  - Escaped SQL LIKE wildcards (%, _, \\)
"""
import datetime as dt
import glob
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import tempfile
import threading
import time

from . import config
from . import ledger

_erasure_lock = threading.Lock()

SENSITIVE_FREE_TEXT_TERMS = [
    "unwell", "sick", "hospital", "medical", "pregnant", "surgery", "doctor",
    "disease", "son is", "daughter is", "mother is", "father is", "child",
]


def normalize_phone_digits(phone: str | None) -> str:
    if not phone:
        return ""
    digits = re.sub(r"\D", "", str(phone))
    if len(digits) == 12 and digits.startswith("91"):
        digits = digits[2:]
    elif len(digits) == 11 and digits.startswith("0"):
        digits = digits[1:]
    return digits


def phone_variants(phone: str | None) -> list[str]:
    d = normalize_phone_digits(phone)
    if len(d) != 10:
        return [phone] if phone else []
    return list(dict.fromkeys([
        d,
        f"+91 {d[:5]} {d[5:]}",
        f"0{d[:5]}-{d[5:]}",
        f"+91-{d}",
        f"{d[:5]} {d[5:]}",
        f"{d[:5]}-{d[5:]}",
    ]))


def _atomic_write_text(path: str, content: str) -> None:
    d = os.path.dirname(path)
    fd, tmp_path = tempfile.mkstemp(prefix=".gov_tmp_", dir=d)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
        last_err = None
        for attempt in range(4):
            try:
                os.replace(tmp_path, path)
                return
            except PermissionError as err:
                last_err = err
                time.sleep(0.04 * (attempt + 1))
        if last_err:
            raise last_err
    except Exception:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
        raise


def _atomic_write_json(path: str, data) -> None:
    _atomic_write_text(path, json.dumps(data, indent=1, ensure_ascii=False))


def _escape_like(s: str) -> str:
    return str(s).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _shop_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(config.SHOP_DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def get_age(dob_str: str | None) -> int | None:
    if not dob_str or dob_str.startswith("[") or dob_str == "0000-00-00":
        return None
    try:
        dob = dt.date.fromisoformat(dob_str[:10])
        ref = config.REFERENCE_DATE
        return ref.year - dob.year - ((ref.month, ref.day) < (dob.month, dob.day))
    except Exception:
        return None


def is_erased_user_row(row: dict | None) -> bool:
    if not row:
        return False
    return str(row.get("name", "")).startswith("[ERASED-")


def get_user_profile(user_id: str) -> dict | None:
    conn = _shop_conn()
    try:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    finally:
        conn.close()
    if not row:
        return None
    d = dict(row)
    d["age"] = get_age(d.get("dob"))
    d["is_minor"] = (d["age"] is not None and d["age"] < 18)
    d["is_erased"] = is_erased_user_row(d)
    return d


def list_users_summary(search: str = "", limit: int = 80, only_minors: bool = False) -> list[dict]:
    conn = _shop_conn()
    try:
        raw_q = search.strip()
        if raw_q:
            like = f"%{_escape_like(raw_q)}%"
            digits = normalize_phone_digits(raw_q)
            phone_like = f"%{_escape_like(digits)}%" if len(digits) >= 4 else like
            rows = conn.execute(
                "SELECT id, name, email, phone, dob, city, created_at FROM users "
                "WHERE id LIKE ? ESCAPE '\\' OR name LIKE ? ESCAPE '\\' OR email LIKE ? ESCAPE '\\' "
                "OR city LIKE ? ESCAPE '\\' OR phone LIKE ? ESCAPE '\\' "
                "OR REPLACE(REPLACE(REPLACE(phone, ' ', ''), '-', ''), '+91', '') LIKE ? ESCAPE '\\' "
                "ORDER BY CASE WHEN id='user_402' THEN 0 ELSE 1 END, id ASC LIMIT ?",
                (like, like, like, like, phone_like, phone_like, limit if not only_minors else 500),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT id, name, email, phone, dob, city, created_at FROM users "
                "ORDER BY CASE WHEN id='user_402' THEN 0 ELSE 1 END, id ASC LIMIT ?",
                (limit if not only_minors else 500,),
            ).fetchall()
    finally:
        conn.close()
    out = []
    for r in rows:
        d = dict(r)
        d["age"] = get_age(d.get("dob"))
        d["is_minor"] = (d["age"] is not None and d["age"] < 18)
        d["is_erased"] = is_erased_user_row(d)
        if only_minors and not d["is_minor"]:
            continue
        out.append(d)
        if len(out) >= limit:
            break
    return out


def _collect_identifiers(user_id: str) -> dict:
    """Gather all known identifier strings for a user across live DB tables."""
    u = get_user_profile(user_id)
    if not u:
        return {"found": False, "user_id": user_id}
    phones = set()
    emails = set()
    names = set()
    addresses = set()

    if not u["is_erased"]:
        for v in phone_variants(u.get("phone")):
            phones.add(v)
        if u.get("email"):
            emails.add(u["email"])
        if u.get("name"):
            names.add(u["name"])
        if u.get("address"):
            addresses.add(u["address"])

    conn = _shop_conn()
    try:
        for r in conn.execute("SELECT ship_phone, ship_address FROM orders WHERE user_id = ?", (user_id,)).fetchall():
            if r["ship_phone"] and not str(r["ship_phone"]).startswith("["):
                for v in phone_variants(r["ship_phone"]):
                    phones.add(v)
            if r["ship_address"] and not str(r["ship_address"]).startswith("["):
                addresses.add(r["ship_address"])
    finally:
        conn.close()

    return {
        "found": True,
        "user_id": user_id,
        "user": u,
        "phones": sorted(phones),
        "phone_digits": normalize_phone_digits(u.get("phone")) if not u["is_erased"] else "",
        "emails": sorted(emails),
        "names": sorted(names),
        "addresses": sorted(addresses),
    }


def _word_boundary_match(needle: str, text: str, ignore_case: bool = False) -> bool:
    if not needle or not text:
        return False
    # Safe boundary regex: works even when needle begins/ends with digits or punctuation
    pat = r"(?<![A-Za-z0-9_])" + re.escape(needle) + r"(?![A-Za-z0-9_])"
    flags = re.IGNORECASE if ignore_case else 0
    return bool(re.search(pat, text, flags))


def _text_matches_user(text: str, ident: dict, allow_non_unique: bool = True) -> list[str]:
    """Return matched identifier types inside text with collision protection.

    - If text contains `user=<other_id>`, NEVER match a different user.
    - When `allow_non_unique=False`, require a unique ID (user_id, phone, or email).
    - Name/address matching uses word boundaries.
    - On lines with NO `user=` tag, require a second unique identifier (phone/email) before
      treating a name/address hit as belonging to this user (prevents duplicate-name collateral).
    """
    hits = []
    if not text:
        return hits

    uid_tag = re.search(r"\buser=(user_\d+)\b", text)
    if uid_tag and uid_tag.group(1) != ident["user_id"]:
        return []
    has_matching_uid_tag = bool(uid_tag and uid_tag.group(1) == ident["user_id"])

    unique_hits = []
    if re.search(r"\b" + re.escape(ident["user_id"]) + r"\b", text):
        unique_hits.append("user_id")
    for ph in ident["phones"]:
        if ph and ph in text:
            unique_hits.append(f"phone:{ph}")
    if ident["phone_digits"] and ident["phone_digits"] in re.sub(r"[\s\-]", "", text):
        if not any(h.startswith("phone:") for h in unique_hits):
            unique_hits.append("phone:normalized")
    for em in ident["emails"]:
        if em and em.lower() in text.lower():
            unique_hits.append("email")

    hits.extend(unique_hits)

    if allow_non_unique and (has_matching_uid_tag or bool(unique_hits)):
        for nm in ident["names"]:
            if _word_boundary_match(nm, text):
                hits.append("name")
        for ad in ident["addresses"]:
            if _word_boundary_match(ad, text):
                hits.append("address")

    return list(dict.fromkeys(hits))


def _check_sensitive_free_text(text: str) -> list[str]:
    low = (text or "").lower()
    return [term for term in SENSITIVE_FREE_TEXT_TERMS if re.search(r"\b" + re.escape(term) + r"\b", low)]


def _foreign_key_check(conn: sqlite3.Connection) -> tuple[bool, list]:
    issues = conn.execute("PRAGMA foreign_key_check").fetchall()
    return len(issues) == 0, [dict(x) for x in issues]


def _safe_error_layer(layer_id: str, storage_type: str, location: str, err: Exception) -> dict:
    return {
        "layer_id": layer_id,
        "storage_type": storage_type,
        "location": location,
        "records_with_pii": 0,
        "total_records": 0,
        "formats_found": [],
        "fields": [],
        "error": f"{type(err).__name__}: {str(err)[:180]}",
        "action_plan": "Layer scan failed (corrupt or unreadable file). Inspect manually and retry erasure.",
        "status": "error",
    }


def scan_user_lineage(user_id: str) -> dict:
    """Scan all 10 storage targets for every trace of user_id across mixed formats.

    Per-layer try/except guarantees one corrupt JSON file never aborts the whole scan.
    """
    ident = _collect_identifiers(user_id)
    if not ident["found"]:
        return {"found": False, "user_id": user_id, "error": f"User {user_id} not found"}

    u = ident["user"]
    layers: list[dict] = []
    sensitive_flags: list[dict] = []
    fk_ok = True
    fk_issues: list = []

    # SQLite layers (1–4)
    conn = _shop_conn()
    try:
        try:
            fk_ok, fk_issues = _foreign_key_check(conn)
        except Exception as exc:
            fk_ok, fk_issues = False, [{"error": str(exc)}]

        # Layer 1: users
        try:
            users_fields_with_pii = [
                k for k in ("name", "email", "phone", "dob", "address", "city", "pincode")
                if u.get(k)
                and not str(u.get(k)).startswith("[")
                and str(u.get(k)) not in ("0000-00-00", "000000")
                and not str(u.get(k)).endswith("@redacted.invalid")
            ]
            layers.append({
                "layer_id": "sqlite_users",
                "storage_type": "SQLite Database",
                "location": "shop.db → users",
                "records_with_pii": 1 if users_fields_with_pii else 0,
                "total_records": 1,
                "formats_found": [u["phone"]] if (not u["is_erased"] and u.get("phone")) else [],
                "fields": users_fields_with_pii,
                "action_plan": "Anonymise PII fields; preserve primary key tombstone so orders/tickets FKs never break.",
                "status": "contains_pii" if users_fields_with_pii else "erased",
            })
        except Exception as exc:
            layers.append(_safe_error_layer("sqlite_users", "SQLite Database", "shop.db → users", exc))

        # Layer 2: orders
        try:
            orders_rows = [dict(r) for r in conn.execute("SELECT * FROM orders WHERE user_id = ?", (user_id,)).fetchall()]
            orders_with_pii = [
                o for o in orders_rows
                if (o.get("ship_address") and not str(o["ship_address"]).startswith("["))
                or (o.get("ship_phone") and not str(o["ship_phone"]).startswith("["))
            ]
            order_phone_formats = sorted({o["ship_phone"] for o in orders_with_pii if o.get("ship_phone")})
            layers.append({
                "layer_id": "sqlite_orders",
                "storage_type": "SQLite Database",
                "location": "shop.db → orders",
                "records_with_pii": len(orders_with_pii),
                "total_records": len(orders_rows),
                "formats_found": order_phone_formats,
                "fields": ["ship_address", "ship_phone"] if orders_with_pii else [],
                "action_plan": "Anonymise ship_address & ship_phone; retain order id, item, amount, status, user_id for accounting.",
                "status": "contains_pii" if orders_with_pii else ("erased" if orders_rows else "clean"),
            })
        except Exception as exc:
            layers.append(_safe_error_layer("sqlite_orders", "SQLite Database", "shop.db → orders", exc))

        # Layer 3: tickets
        try:
            tickets_rows = [dict(r) for r in conn.execute("SELECT * FROM tickets WHERE user_id = ?", (user_id,)).fetchall()]
            tickets_with_pii = []
            for t in tickets_rows:
                msg = t.get("message") or ""
                matched = _text_matches_user(msg, ident)
                sens = _check_sensitive_free_text(msg)
                if sens:
                    sensitive_flags.append({"ticket_id": t["id"], "terms": sens, "message": msg})
                if not msg.startswith("[REDACTED") and (matched or sens or msg.strip()):
                    if matched or sens:
                        tickets_with_pii.append({"id": t["id"], "matched": matched, "sensitive_terms": sens})
            layers.append({
                "layer_id": "sqlite_tickets",
                "storage_type": "SQLite Database",
                "location": "shop.db → tickets",
                "records_with_pii": len(tickets_with_pii),
                "total_records": len(tickets_rows),
                "formats_found": [f"{len(sensitive_flags)} sensitive free-text flag(s)"] if sensitive_flags else [],
                "fields": ["message"] if tickets_with_pii else [],
                "sensitive_flags": sensitive_flags,
                "action_plan": "Redact PII & flagged sensitive free-text in message; preserve ticket id, user_id FK, and metadata.",
                "status": "contains_pii" if tickets_with_pii else ("erased" if tickets_rows else "clean"),
            })
        except Exception as exc:
            layers.append(_safe_error_layer("sqlite_tickets", "SQLite Database", "shop.db → tickets", exc))

        # Layer 4: marketing_list
        try:
            marketing_hits = []
            for r in conn.execute("SELECT rowid, * FROM marketing_list").fetchall():
                rd = dict(r)
                combined = f"{rd.get('email','')} {rd.get('phone','')}"
                if _text_matches_user(combined, ident, allow_non_unique=False):
                    marketing_hits.append(rd)
            layers.append({
                "layer_id": "sqlite_marketing",
                "storage_type": "SQLite Database",
                "location": "shop.db → marketing_list",
                "records_with_pii": len(marketing_hits),
                "total_records": len(marketing_hits),
                "formats_found": [m["phone"] for m in marketing_hits if m.get("phone")],
                "fields": ["email", "name", "phone", "segment"] if marketing_hits else [],
                "action_plan": "Hard delete matching row(s) — no foreign key dependents.",
                "status": "contains_pii" if marketing_hits else "erased",
            })
        except Exception as exc:
            layers.append(_safe_error_layer("sqlite_marketing", "SQLite Database", "shop.db → marketing_list", exc))
    finally:
        conn.close()

    # Layer 5: logs/app.log
    try:
        app_log_hits = 0
        app_log_formats = set()
        app_log_samples = []
        if os.path.exists(config.APP_LOG_PATH):
            with open(config.APP_LOG_PATH, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if "[REDACTED-" in line:
                        continue
                    m = _text_matches_user(line, ident)
                    if m:
                        app_log_hits += 1
                        for h in m:
                            if h.startswith("phone:"):
                                app_log_formats.add(h.replace("phone:", ""))
                        if len(app_log_samples) < 3:
                            app_log_samples.append(line.strip()[:160])
        layers.append({
            "layer_id": "flat_app_log",
            "storage_type": "Flat Log File",
            "location": "logs/app.log",
            "records_with_pii": app_log_hits,
            "total_records": app_log_hits,
            "formats_found": sorted(app_log_formats),
            "fields": ["name", "phone", "email", "address", "ip", "ticket_msg"] if app_log_hits else [],
            "samples": app_log_samples,
            "action_plan": "Rewrite matching lines in place to scrub name, email, phone variants, address, IP & ticket message.",
            "status": "contains_pii" if app_log_hits else "erased",
        })
    except Exception as exc:
        layers.append(_safe_error_layer("flat_app_log", "Flat Log File", "logs/app.log", exc))

    # Layer 6: JSON Exports
    try:
        export_hits = 0
        export_files = []
        export_formats = set()
        for jf in sorted(glob.glob(os.path.join(config.EXPORTS_DIR, "*.json"))):
            with open(jf, "r", encoding="utf-8", errors="replace") as f:
                data = json.load(f)
            if isinstance(data, list):
                c = 0
                for item in data:
                    if isinstance(item, dict) and item.get("user_id") == user_id:
                        has_pii = (
                            (item.get("ship_address") and not str(item["ship_address"]).startswith("["))
                            or (item.get("ship_phone") and not str(item["ship_phone"]).startswith("["))
                        )
                        if has_pii:
                            c += 1
                            if item.get("ship_phone"):
                                export_formats.add(item["ship_phone"])
                if c:
                    export_hits += c
                    export_files.append(os.path.basename(jf))
        layers.append({
            "layer_id": "json_exports",
            "storage_type": "JSON Export Layer",
            "location": "data/exports/orders_export_2026-11.json",
            "records_with_pii": export_hits,
            "total_records": export_hits,
            "formats_found": sorted(export_formats),
            "fields": ["ship_address", "ship_phone"] if export_hits else [],
            "files": export_files,
            "action_plan": "Anonymise ship_address & ship_phone in export JSON; retain non-personal order totals.",
            "status": "contains_pii" if export_hits else "erased",
        })
    except Exception as exc:
        layers.append(_safe_error_layer("json_exports", "JSON Export Layer", "data/exports/orders_export_2026-11.json", exc))

    # Layer 7: JSON Cache
    try:
        cache_hits = 0
        cache_files = []
        for jf in sorted(glob.glob(os.path.join(config.CACHE_DIR, "*.json"))):
            with open(jf, "r", encoding="utf-8", errors="replace") as f:
                data = json.load(f)
            if isinstance(data, dict) and user_id in data:
                cache_hits += 1
                cache_files.append(os.path.basename(jf))
        layers.append({
            "layer_id": "json_cache",
            "storage_type": "JSON Session Cache",
            "location": "data/cache/session_cache.json",
            "records_with_pii": cache_hits,
            "total_records": cache_hits,
            "formats_found": ["dict key: " + user_id] if cache_hits else [],
            "fields": ["name", "email", "cart"] if cache_hits else [],
            "files": cache_files,
            "action_plan": "Delete cached session entry for user immediately.",
            "status": "contains_pii" if cache_hits else "erased",
        })
    except Exception as exc:
        layers.append(_safe_error_layer("json_cache", "JSON Session Cache", "data/cache/session_cache.json", exc))

    # Layer 8: JSON Backups
    try:
        backup_hits = 0
        backup_files = []
        backup_formats = set()
        for jf in sorted(glob.glob(os.path.join(config.BACKUPS_DIR, "*.json"))):
            with open(jf, "r", encoding="utf-8", errors="replace") as f:
                data = json.load(f)
            if isinstance(data, list):
                c = 0
                for item in data:
                    if isinstance(item, dict) and item.get("id") == user_id and not str(item.get("name", "")).startswith("[ERASED-"):
                        c += 1
                        if item.get("phone"):
                            backup_formats.add(item["phone"])
                if c:
                    backup_hits += c
                    backup_files.append(os.path.basename(jf))
        layers.append({
            "layer_id": "json_backups",
            "storage_type": "JSON Backup Archive",
            "location": "data/backups/users_backup_2026-10-31.json",
            "records_with_pii": backup_hits,
            "total_records": backup_hits,
            "formats_found": sorted(backup_formats),
            "fields": ["name", "email", "phone", "dob", "address"] if backup_hits else [],
            "files": backup_files,
            "action_plan": "Anonymise user record inside local JSON backup snapshot.",
            "status": "contains_pii" if backup_hits else "erased",
        })
    except Exception as exc:
        layers.append(_safe_error_layer("json_backups", "JSON Backup Archive", "data/backups/users_backup_2026-10-31.json", exc))

    # Layer 9: JSON Analytics
    all_analytics_files = sorted(glob.glob(os.path.join(config.ANALYTICS_DIR, "*.json")))
    ana_loc = f"data/analytics/ ({len(all_analytics_files)} monthly files)"
    try:
        analytics_hits = 0
        analytics_files = []
        analytics_formats = set()
        parse_errors = []
        for jf in all_analytics_files:
            try:
                with open(jf, "r", encoding="utf-8", errors="replace") as f:
                    data = json.load(f)
            except Exception as exc:
                parse_errors.append(f"{os.path.basename(jf)}: {type(exc).__name__}")
                continue
            if isinstance(data, list):
                c = 0
                for item in data:
                    if isinstance(item, dict) and item.get("user") == user_id and not str(item.get("phone_hash_hint", "")).startswith("["):
                        c += 1
                        if item.get("phone_hash_hint"):
                            analytics_formats.add(item["phone_hash_hint"])
                if c:
                    analytics_hits += c
                    analytics_files.append(os.path.basename(jf))
        if parse_errors:
            layer_obj = {
                "layer_id": "json_analytics",
                "storage_type": "JSON Analytics Events",
                "location": ana_loc,
                "records_with_pii": analytics_hits,
                "total_records": analytics_hits,
                "formats_found": sorted(analytics_formats),
                "fields": ["phone_hash_hint (plaintext!)", "city"] if analytics_hits else [],
                "files": analytics_files,
                "error": f"Corrupt/unreadable file(s): {', '.join(parse_errors[:5])}",
                "action_plan": "Fix or remove corrupt analytics JSON file(s) and retry erasure.",
                "status": "error",
            }
        else:
            layer_obj = {
                "layer_id": "json_analytics",
                "storage_type": "JSON Analytics Events",
                "location": ana_loc,
                "records_with_pii": analytics_hits,
                "total_records": analytics_hits,
                "formats_found": sorted(analytics_formats),
                "fields": ["phone_hash_hint (plaintext!)", "city"] if analytics_hits else [],
                "files": analytics_files,
                "action_plan": "Pseudonymise user key & redact plaintext phone_hash_hint (note: seed field is NOT actually hashed!).",
                "status": "contains_pii" if analytics_hits else "clean",
            }
        layers.append(layer_obj)
    except Exception as exc:
        layers.append(_safe_error_layer("json_analytics", "JSON Analytics Events", ana_loc, exc))

    # Layer 10: Security access log (retained intact for forensic integrity)
    try:
        access_log_hits = 0
        access_log_samples = []
        if os.path.exists(config.ACCESS_LOG_PATH):
            with open(config.ACCESS_LOG_PATH, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if _text_matches_user(line, ident):
                        access_log_hits += 1
                        if len(access_log_samples) < 3:
                            access_log_samples.append(line.strip()[:160])
        layers.append({
            "layer_id": "flat_access_log",
            "storage_type": "Security Audit Log",
            "location": "logs/access.log",
            "records_with_pii": access_log_hits,
            "total_records": access_log_hits,
            "formats_found": [user_id] if access_log_hits else [],
            "fields": ["endpoint path reference"],
            "samples": access_log_samples,
            "action_plan": "RETAINED (forensic/security exception): immutable staff access trail kept intact (unredacted); documented in certificate.",
            "status": "retained_exception" if access_log_hits else "clean",
        })
    except Exception as exc:
        layers.append(_safe_error_layer("flat_access_log", "Security Audit Log", "logs/access.log", exc))

    erasable_hits = sum(
        l["records_with_pii"] for l in layers if l["layer_id"] != "flat_access_log"
    )
    error_layers = [l["location"] for l in layers if l["status"] == "error"]
    all_formats = sorted(set(ident["phones"]))
    return {
        "found": True,
        "user_id": user_id,
        "user": u,
        "identifiers_resolved": {
            "phone_variants_tracked": all_formats,
            "emails": ident["emails"],
            "names": ident["names"],
            "addresses": ident["addresses"],
        },
        "total_erasable_records": erasable_hits,
        "layers_with_pii": sum(1 for l in layers if l["status"] == "contains_pii"),
        "layers_with_errors": error_layers,
        "total_layers_scanned": len(layers),
        "fk_check_ok": fk_ok,
        "fk_issues": fk_issues,
        "layers": layers,
        "sensitive_free_text_flags": sensitive_flags,
        "disclaimer": config.GUIDANCE_DISCLAIMER,
    }


def _describe_phone_pattern(val: str) -> str:
    """Return a non-PII format label (never raw digits) for use in Erasure Receipts."""
    s = str(val or "").strip()
    if s.startswith("+91 "):
        return "+91 XXXXX XXXXX (spaced)"
    if s.startswith("+91-"):
        return "+91-XXXXXXXXXX (dashed)"
    if s.startswith("0") and "-" in s:
        return "0XXXXX-XXXXX (leading zero)"
    if re.fullmatch(r"\d{10}", s):
        return "XXXXXXXXXX (10-digit raw)"
    return "masked-phone-pattern"


def _scrub_app_log_line(line: str, ident: dict, token: str) -> str:
    """Replace PII inside a single app.log line while preserving timestamp/level/event structure."""
    out = line
    lookahead = r"(?=\s+(?:phone|email|total|address|ip|msg|order|ticket)=|\n|$)"
    out = re.sub(rf"name=.*?{lookahead}", f"name=[REDACTED-{token}]", out)
    out = re.sub(rf"phone=.*?{lookahead}", f"phone=[REDACTED-{token}]", out)
    out = re.sub(r"email=[^\s\"]+", f"email=[REDACTED-{token}]", out)
    out = re.sub(r"address=.*?(?=\s+(?:ip|msg|total|order|ticket)=|\n|$)", f"address=[REDACTED-{token}]", out)
    out = re.sub(r"ip=\d+\.\d+\.\d+\.\d+", f"ip=[REDACTED-{token}]", out)
    out = re.sub(r'msg="[^"]*"', f'msg="[REDACTED-{token}]"', out)
    for ph in ident["phones"]:
        if ph:
            out = out.replace(ph, f"[REDACTED-{token}]")
    for em in ident["emails"]:
        if em:
            out = re.sub(re.escape(em), f"[REDACTED-{token}]", out, flags=re.IGNORECASE)
    for nm in ident["names"]:
        if nm:
            out = re.sub(r"(?<![A-Za-z0-9_])" + re.escape(nm) + r"(?![A-Za-z0-9_])", f"[REDACTED-{token}]", out)
    for ad in ident["addresses"]:
        if ad:
            out = re.sub(r"(?<![A-Za-z0-9_])" + re.escape(ad) + r"(?![A-Za-z0-9_])", f"[REDACTED-{token}]", out)
    return out


def erase_user_data(
    user_id: str,
    actor: str = "privacy_officer",
    reason: str = "on_demand_erasure",
    mode: str = "erase_and_anonymise",
    simulate_partial_failure: bool = False,
) -> dict:
    """Thread-safe cross-layer erasure/anonymisation issuing a PII-free Erasure Receipt."""
    with _erasure_lock:
        return _erase_user_data_unlocked(user_id, actor, reason, mode, simulate_partial_failure)


def _erase_user_data_unlocked(
    user_id: str,
    actor: str = "privacy_officer",
    reason: str = "on_demand_erasure",
    mode: str = "erase_and_anonymise",
    simulate_partial_failure: bool = False,
) -> dict:
    ident = _collect_identifiers(user_id)
    if not ident["found"]:
        return {"ok": False, "status_code": 404, "error": f"User {user_id} not found"}

    pre_scan = scan_user_lineage(user_id)
    if ident["user"]["is_erased"] and pre_scan["total_erasable_records"] == 0 and not pre_scan.get("layers_with_errors"):
        return {
            "ok": False,
            "already_erased": True,
            "status_code": 409,
            "error": f"User {user_id} is already fully erased ({ident['user']['name']}) with 0 residual erasable records. No duplicate receipt issued.",
        }

    existing_m = re.match(r"\[ERASED-([A-F0-9]+)\]", str(ident["user"].get("name", "")))
    token = existing_m.group(1) if existing_m else hashlib.sha256(f"{user_id}:{secrets.token_hex(4)}".encode("utf-8")).hexdigest()[:8].upper()
    erased_label = f"[ERASED-{token}]"
    redacted_label = f"[REDACTED-{token}]"
    is_retry = bool(existing_m)

    matched_format_patterns = sorted({
        _describe_phone_pattern(v) for l in pre_scan["layers"]
        if l["layer_id"] != "flat_access_log"
        for v in l.get("formats_found", [])
        if any(ch.isdigit() for ch in str(v)) and "flag" not in str(v) and "user_" not in str(v)
    })

    actions = []
    failed_layer_names: list[str] = []
    fk_ok = True
    fk_issues = []

    # 1-4. SQLite layers (transaction safe)
    conn = _shop_conn()
    try:
        try:
            u_cur = conn.execute(
                """
                UPDATE users
                SET name = ?, email = ?, phone = ?, dob = '0000-00-00',
                    city = '[REDACTED]', pincode = '000000', address = ?
                WHERE id = ?
                """,
                (erased_label, f"erased-{token.lower()}@redacted.invalid", redacted_label, redacted_label, user_id),
            )
            actions.append({
                "layer": "shop.db → users",
                "operation": "anonymise_tombstone",
                "records_affected": u_cur.rowcount,
                "fields_erased": ["name", "email", "phone", "dob", "city", "pincode", "address"],
                "kept_intact": ["id (PK tombstone to preserve FK integrity)", "created_at"],
            })
        except Exception as exc:
            failed_layer_names.append("shop.db → users")
            actions.append({"layer": "shop.db → users", "operation": "FAILED_ERROR", "records_affected": 0, "fields_erased": [], "kept_intact": [str(exc)[:160]]})

        try:
            o_cur = conn.execute(
                "UPDATE orders SET ship_address = ?, ship_phone = ? WHERE user_id = ?",
                (redacted_label, redacted_label, user_id),
            )
            actions.append({
                "layer": "shop.db → orders",
                "operation": "anonymise_shipping_pii",
                "records_affected": o_cur.rowcount,
                "fields_erased": ["ship_address", "ship_phone"],
                "kept_intact": ["id", "user_id (FK)", "item", "amount", "status", "created_at"],
            })
        except Exception as exc:
            failed_layer_names.append("shop.db → orders")
            actions.append({"layer": "shop.db → orders", "operation": "FAILED_ERROR", "records_affected": 0, "fields_erased": [], "kept_intact": [str(exc)[:160]]})

        try:
            t_rows = conn.execute("SELECT id, message FROM tickets WHERE user_id = ?", (user_id,)).fetchall()
            t_updated = 0
            flagged_terms = []
            for tr in t_rows:
                msg_text = str(tr["message"] or "")
                already_sens = "[SENSITIVE-CONTEXT-REDACTED]" in msg_text
                sens = _check_sensitive_free_text(msg_text)
                if sens:
                    flagged_terms.extend(sens)
                note = " [SENSITIVE-CONTEXT-REDACTED]" if (sens or already_sens) else ""
                conn.execute(
                    "UPDATE tickets SET message = ? WHERE id = ?",
                    (f"[REDACTED-{token}]{note}", tr["id"]),
                )
                t_updated += 1
            actions.append({
                "layer": "shop.db → tickets",
                "operation": "redact_message_pii",
                "records_affected": t_updated,
                "fields_erased": ["message (including phone/email/address & sensitive context)"],
                "sensitive_terms_flagged": sorted(set(flagged_terms)),
                "kept_intact": ["id", "user_id (FK)", "subject", "created_at"],
            })
        except Exception as exc:
            failed_layer_names.append("shop.db → tickets")
            actions.append({"layer": "shop.db → tickets", "operation": "FAILED_ERROR", "records_affected": 0, "fields_erased": [], "kept_intact": [str(exc)[:160]]})

        try:
            m_rows = conn.execute("SELECT rowid, email, name, phone FROM marketing_list").fetchall()
            m_del = 0
            for mr in m_rows:
                if _text_matches_user(f"{mr['email']} {mr['phone']}", ident, allow_non_unique=False):
                    conn.execute("DELETE FROM marketing_list WHERE rowid = ?", (mr["rowid"],))
                    m_del += 1
            actions.append({
                "layer": "shop.db → marketing_list",
                "operation": "hard_delete",
                "records_affected": m_del,
                "fields_erased": ["email", "name", "phone", "segment"],
                "kept_intact": [],
            })
        except Exception as exc:
            failed_layer_names.append("shop.db → marketing_list")
            actions.append({"layer": "shop.db → marketing_list", "operation": "FAILED_ERROR", "records_affected": 0, "fields_erased": [], "kept_intact": [str(exc)[:160]]})

        conn.commit()
        fk_ok, fk_issues = _foreign_key_check(conn)
    finally:
        conn.close()

    # 5. Flat app.log scrubbing — preserves bytes appended concurrently by seed_app!
    try:
        log_rewritten = 0
        if os.path.exists(config.APP_LOG_PATH):
            with open(config.APP_LOG_PATH, "rb") as fb:
                raw_initial = fb.read()
            read_offset = len(raw_initial)
            lines = raw_initial.decode("utf-8", errors="replace").splitlines(keepends=True)
            new_lines = []
            for line in lines:
                if _text_matches_user(line, ident) and "[REDACTED-" not in line:
                    new_lines.append(_scrub_app_log_line(line, ident, token))
                    log_rewritten += 1
                else:
                    new_lines.append(line)
            if log_rewritten:
                # Re-check for any lines appended while we processed the file
                try:
                    cur_size = os.path.getsize(config.APP_LOG_PATH)
                    if cur_size > read_offset:
                        with open(config.APP_LOG_PATH, "rb") as fb2:
                            fb2.seek(read_offset)
                            tail_text = fb2.read().decode("utf-8", errors="replace")
                        for tline in tail_text.splitlines(keepends=True):
                            if _text_matches_user(tline, ident) and "[REDACTED-" not in tline:
                                new_lines.append(_scrub_app_log_line(tline, ident, token))
                                log_rewritten += 1
                            else:
                                new_lines.append(tline)
                except OSError:
                    pass
                _atomic_write_text(config.APP_LOG_PATH, "".join(new_lines))
        actions.append({
            "layer": "logs/app.log",
            "operation": "in_place_redaction",
            "records_affected": log_rewritten,
            "fields_erased": ["name", "phone (all formats)", "email", "address", "ip", "ticket msg"],
            "kept_intact": ["timestamp", "log level", "event type", "order/ticket IDs", "order total"],
        })
    except Exception as exc:
        failed_layer_names.append("logs/app.log")
        actions.append({"layer": "logs/app.log", "operation": "FAILED_ERROR", "records_affected": 0, "fields_erased": [], "kept_intact": [str(exc)[:160]]})

    # 6. JSON Exports
    try:
        exp_updated = 0
        for jf in sorted(glob.glob(os.path.join(config.EXPORTS_DIR, "*.json"))):
            with open(jf, "r", encoding="utf-8", errors="replace") as f:
                data = json.load(f)
            changed = False
            if isinstance(data, list):
                for item in data:
                    if isinstance(item, dict) and item.get("user_id") == user_id:
                        if item.get("ship_address") != redacted_label or item.get("ship_phone") != redacted_label:
                            item["ship_address"] = redacted_label
                            item["ship_phone"] = redacted_label
                            exp_updated += 1
                            changed = True
            if changed:
                _atomic_write_json(jf, data)
        actions.append({
            "layer": "data/exports/*.json",
            "operation": "anonymise_export_fields",
            "records_affected": exp_updated,
            "fields_erased": ["ship_address", "ship_phone"],
            "kept_intact": ["order_id", "user_id", "item", "amount", "status", "created_at"],
        })
    except Exception as exc:
        failed_layer_names.append("data/exports/orders_export_2026-11.json")
        actions.append({"layer": "data/exports/*.json", "operation": "FAILED_ERROR", "records_affected": 0, "fields_erased": [], "kept_intact": [str(exc)[:160]]})

    # 7. JSON Cache
    try:
        cache_deleted = 0
        for jf in sorted(glob.glob(os.path.join(config.CACHE_DIR, "*.json"))):
            with open(jf, "r", encoding="utf-8", errors="replace") as f:
                data = json.load(f)
            if isinstance(data, dict) and user_id in data:
                del data[user_id]
                cache_deleted += 1
                _atomic_write_json(jf, data)
        actions.append({
            "layer": "data/cache/session_cache.json",
            "operation": "hard_delete_key",
            "records_affected": cache_deleted,
            "fields_erased": ["name", "email", "cart"],
            "kept_intact": [],
        })
    except Exception as exc:
        failed_layer_names.append("data/cache/session_cache.json")
        actions.append({"layer": "data/cache/session_cache.json", "operation": "FAILED_ERROR", "records_affected": 0, "fields_erased": [], "kept_intact": [str(exc)[:160]]})

    # 8. JSON Backups
    if simulate_partial_failure:
        failed_layer_names.append("data/backups/users_backup_2026-10-31.json")
        actions.append({
            "layer": "data/backups/*.json",
            "operation": "FAILED_SKIPPED (simulated partial failure)",
            "records_affected": 0,
            "fields_erased": [],
            "kept_intact": ["Simulated store outage — backup file NOT scrubbed; requires retry."],
        })
    else:
        try:
            backup_updated = 0
            for jf in sorted(glob.glob(os.path.join(config.BACKUPS_DIR, "*.json"))):
                with open(jf, "r", encoding="utf-8", errors="replace") as f:
                    data = json.load(f)
                changed = False
                if isinstance(data, list):
                    for item in data:
                        if isinstance(item, dict) and item.get("id") == user_id and not str(item.get("name", "")).startswith("[ERASED-"):
                            item["name"] = erased_label
                            item["email"] = f"erased-{token.lower()}@redacted.invalid"
                            item["phone"] = redacted_label
                            item["dob"] = "0000-00-00"
                            item["city"] = "[REDACTED]"
                            item["pincode"] = "000000"
                            item["address"] = redacted_label
                            backup_updated += 1
                            changed = True
                if changed:
                    _atomic_write_json(jf, data)
            actions.append({
                "layer": "data/backups/*.json",
                "operation": "anonymise_backup_record",
                "records_affected": backup_updated,
                "fields_erased": ["name", "email", "phone", "dob", "city", "pincode", "address"],
                "kept_intact": ["id (tombstone)", "created_at"],
            })
        except Exception as exc:
            failed_layer_names.append("data/backups/users_backup_2026-10-31.json")
            actions.append({"layer": "data/backups/*.json", "operation": "FAILED_ERROR", "records_affected": 0, "fields_erased": [], "kept_intact": [str(exc)[:160]]})

    # 9. JSON Analytics (per-file isolation so one corrupt file still scrubs all healthy files!)
    analytics_updated = 0
    analytics_errors = []
    ana_files = sorted(glob.glob(os.path.join(config.ANALYTICS_DIR, "*.json")))
    for jf in ana_files:
        try:
            with open(jf, "r", encoding="utf-8", errors="replace") as f:
                data = json.load(f)
            changed = False
            if isinstance(data, list):
                for item in data:
                    if isinstance(item, dict) and item.get("user") == user_id:
                        item["user"] = f"anon_{token.lower()}"
                        item["phone_hash_hint"] = redacted_label
                        item["city"] = "[REDACTED]"
                        analytics_updated += 1
                        changed = True
            if changed:
                _atomic_write_json(jf, data)
        except Exception as exc:
            analytics_errors.append(f"{os.path.basename(jf)}: {type(exc).__name__}")
    if analytics_errors:
        failed_layer_names.append(f"data/analytics/ ({len(ana_files)} monthly files)")
        actions.append({
            "layer": "data/analytics/*.json",
            "operation": "FAILED_PARTIAL_ERROR",
            "records_affected": analytics_updated,
            "fields_erased": ["phone_hash_hint (was plaintext)", "city", "user link (healthy files only)"],
            "kept_intact": [f"Failed file(s): {', '.join(analytics_errors[:5])}"],
        })
    else:
        actions.append({
            "layer": "data/analytics/*.json",
            "operation": "pseudonymise_analytics_events",
            "records_affected": analytics_updated,
            "fields_erased": ["phone_hash_hint (was plaintext)", "city", "user link"],
            "kept_intact": ["event", "device", "ts"],
        })

    # 10. Access log — explicitly retained exception (unredacted forensic trail)
    access_retained = next(
        (l["records_with_pii"] for l in pre_scan["layers"] if l["layer_id"] == "flat_access_log"), 0
    )
    actions.append({
        "layer": "logs/access.log",
        "operation": "retained_audit_exception",
        "records_affected": access_retained,
        "fields_erased": [],
        "kept_intact": ["Immutable security & staff access log retained intact (unredacted) for forensic accountability."],
    })

    # Auto-withdraw all consents for erased subject
    gov = ledger.get_gov_conn()
    now_iso = ledger.utc_now_iso()
    try:
        for p in config.CONSENT_PURPOSES:
            gov.execute(
                """
                INSERT INTO consent_states (user_id, purpose_id, status, guardian_verified, updated_at, updated_by)
                VALUES (?, ?, 'withdrawn', 0, ?, ?)
                ON CONFLICT(user_id, purpose_id) DO UPDATE SET
                    status = 'withdrawn',
                    guardian_verified = 0,
                    updated_at = excluded.updated_at,
                    updated_by = excluded.updated_by
                """,
                (user_id, p["purpose_id"], now_iso, actor),
            )
        gov.commit()
    finally:
        gov.close()

    post_scan = scan_user_lineage(user_id)
    incomplete_layers = list(dict.fromkeys([
        *[l["location"] for l in post_scan["layers"] if l["status"] in ("contains_pii", "error")],
        *failed_layer_names,
    ]))
    verification_status = "COMPLETE" if (len(incomplete_layers) == 0 and fk_ok) else "INCOMPLETE"

    total_records_cleaned = sum(
        a["records_affected"] for a in actions
        if a["operation"] != "retained_audit_exception" and not a["operation"].startswith("FAILED_SKIPPED") and a["operation"] != "FAILED_ERROR"
    )
    receipt_nonce = secrets.token_hex(2).upper()
    cert_id = f"ERAS-{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%d%H%M%S')}-{token[:4]}{receipt_nonce}"
    if is_retry and mode == "on_demand":
        mode = "retry_completion"

    summary = {
        "cert_id": cert_id,
        "subject_id": user_id,
        "pseudonym_token": token,
        "reason": reason,
        "mode": mode,
        "issued_at": now_iso,
        "actor": actor,
        "verification_status": verification_status,
        "incomplete_layers": incomplete_layers,
        "residual_erasable_records": post_scan["total_erasable_records"],
        "phone_format_patterns_matched": matched_format_patterns,
        "personal_values_omitted": True,
        "total_records_erased_or_anonymised": total_records_cleaned,
        "fk_check_passed": fk_ok,
        "fk_issues": fk_issues,
        "layer_actions": actions,
        "limitations": config.SCOPE_LIMITATIONS,
        "disclaimer": config.GUIDANCE_DISCLAIMER,
    }

    evt = ledger.append_event(
        event_type="erasure_executed" if verification_status == "COMPLETE" else "erasure_incomplete",
        actor=actor,
        subject_id=user_id,
        summary=(
            f"Erasure receipt {cert_id} [{verification_status}] for {user_id}: "
            f"{total_records_cleaned} records cleaned (residual: {post_scan['total_erasable_records']}, FK: {'PASS' if fk_ok else 'FAIL'})."
        ),
        payload={
            "cert_id": cert_id,
            "reason": reason,
            "verification_status": verification_status,
            "incomplete_layers": incomplete_layers,
            "total_records_cleaned": total_records_cleaned,
            "fk_check_passed": fk_ok,
        },
    )

    sig = hmac.new(ledger.get_hmac_key(), f"{cert_id}:{evt['entry_hash']}".encode("utf-8"), hashlib.sha256).hexdigest()
    gov = ledger.get_gov_conn()
    try:
        gov.execute(
            """
            INSERT INTO erasure_certificates
                (cert_id, user_id, reason, mode, issued_at, actor, summary_json, fk_check_passed, ledger_seq, ledger_hash, hmac_sig)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (cert_id, user_id, reason, mode, now_iso, actor, json.dumps(summary), 1 if fk_ok else 0, evt["seq"], evt["entry_hash"], sig),
        )
        gov.execute("UPDATE consent_states SET last_ledger_seq = ? WHERE user_id = ?", (evt["seq"], user_id))
        if verification_status == "COMPLETE":
            gov.execute(
                "UPDATE retention_notices SET status = 'executed', executed_at = ?, cert_id = ? "
                "WHERE user_id = ? AND status != 'executed'",
                (now_iso, cert_id, user_id),
            )
        gov.commit()
    finally:
        gov.close()

    return {
        "ok": True,
        "certificate": {**summary, "ledger_seq": evt["seq"], "ledger_hash": evt["entry_hash"], "hmac_sig": sig},
        "post_scan": post_scan,
    }


def list_certificates() -> list[dict]:
    conn = ledger.get_gov_conn()
    try:
        rows = conn.execute("SELECT * FROM erasure_certificates ORDER BY issued_at DESC").fetchall()
    finally:
        conn.close()
    out = []
    for r in rows:
        d = dict(r)
        d["summary"] = json.loads(d.pop("summary_json"))
        d["fk_check_passed"] = bool(d["fk_check_passed"])
        out.append(d)
    return out


def get_certificate(cert_id: str) -> dict | None:
    conn = ledger.get_gov_conn()
    try:
        row = conn.execute("SELECT * FROM erasure_certificates WHERE cert_id = ?", (cert_id,)).fetchone()
    finally:
        conn.close()
    if not row:
        return None
    d = dict(row)
    d["summary"] = json.loads(d.pop("summary_json"))
    d["fk_check_passed"] = bool(d["fk_check_passed"])
    return d
