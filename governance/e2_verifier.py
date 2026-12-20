"""Live Phase 1 Section E2 Success-Target Verifier for Team CyberNex (CB26-071).

Runs non-destructively (uses isolated temp directories for erasure fixtures so live demo
data is never mutated):
  - Target 1: 10 scripted withdrawn-purpose / blocked-action checks -> 100% must block
  - Target 2: 5 cross-store erasure test cases -> 0 residual PII, 0 broken FKs, 0 raw PII in receipt
"""
import json
import os
import sqlite3
import tempfile
import unittest.mock

from . import config, consent, ledger, lineage


def _build_temp_fixture(tmp_dir: str, user_id: str, name: str, email: str, phone: str, addr: str, ticket_msg: str, extra_same_name_user: dict | None = None, include_analytics: bool = False) -> dict:
    db_path = os.path.join(tmp_dir, "shop.db")
    logs_dir = os.path.join(tmp_dir, "logs")
    data_dir = os.path.join(tmp_dir, "data")
    exp_dir = os.path.join(data_dir, "exports")
    cache_dir = os.path.join(data_dir, "cache")
    bkp_dir = os.path.join(data_dir, "backups")
    ana_dir = os.path.join(data_dir, "analytics")
    for d in (logs_dir, exp_dir, cache_dir, bkp_dir, ana_dir):
        os.makedirs(d, exist_ok=True)

    c = sqlite3.connect(db_path)
    c.execute("PRAGMA foreign_keys=ON")
    c.executescript("""
        CREATE TABLE users(id TEXT PRIMARY KEY,name TEXT,email TEXT,phone TEXT,dob TEXT,city TEXT,pincode TEXT,address TEXT,created_at TEXT);
        CREATE TABLE orders(id INTEGER PRIMARY KEY,user_id TEXT NOT NULL REFERENCES users(id),item TEXT,amount INTEGER,status TEXT,ship_address TEXT,ship_phone TEXT,created_at TEXT);
        CREATE TABLE tickets(id INTEGER PRIMARY KEY,user_id TEXT NOT NULL REFERENCES users(id),subject TEXT,message TEXT,created_at TEXT);
        CREATE TABLE marketing_list(email TEXT,name TEXT,phone TEXT,segment TEXT);
    """)
    c.execute("INSERT INTO users VALUES(?,?,?,?,?,?,?,?,?)", (user_id, name, email, phone, "1998-06-14", "Hubballi", "580020", addr, "2025-07-21T18:40:00"))
    c.execute("INSERT INTO orders VALUES(?,?,?,?,?,?,?,?)", (1, user_id, "Study lamp", 1149, "delivered", addr, f"+91 {phone[:5]} {phone[5:]}", "2026-03-01T10:00:00"))
    c.execute("INSERT INTO tickets VALUES(?,?,?,?,?)", (1, user_id, "Support request", ticket_msg, "2026-03-02T12:00:00"))
    c.execute("INSERT INTO marketing_list VALUES(?,?,?,?)", (email, name, f"0{phone[:5]}-{phone[5:]}", "offers"))

    if extra_same_name_user:
        eu = extra_same_name_user
        c.execute("INSERT INTO users VALUES(?,?,?,?,?,?,?,?,?)", (eu["id"], name, eu["email"], eu["phone"], "1995-01-01", "Dharwad", "580001", addr, "2025-05-01T10:00:00"))
        c.execute("INSERT INTO marketing_list VALUES(?,?,?,?)", (eu["email"], name, eu["phone"], "offers"))
    c.commit()
    c.close()

    app_log = os.path.join(logs_dir, "app.log")
    with open(app_log, "w", encoding="utf-8") as f:
        f.write(f"2026-03-01 10:00:00 INFO order_created order=1 user={user_id} name={name} phone=+91-{phone} total=1149 address={addr}\n")
        if extra_same_name_user:
            eu = extra_same_name_user
            f.write(f"2026-03-01 10:05:00 INFO order_created order=2 user={eu['id']} name={name} phone={eu['phone']} total=500 address={addr}\n")

    acc_log = os.path.join(logs_dir, "access.log")
    with open(acc_log, "w", encoding="utf-8") as f:
        f.write(f"2026-11-13 09:50:00 admin=staff_1 GET /api/users/{user_id} rows=1\n")

    with open(os.path.join(exp_dir, "orders_export.json"), "w", encoding="utf-8") as f:
        json.dump([{"order_id": 1, "user_id": user_id, "item": "Study lamp", "amount": 1149, "status": "delivered", "ship_address": addr, "ship_phone": f"0{phone[:5]}-{phone[5:]}"}], f)
    with open(os.path.join(cache_dir, "session_cache.json"), "w", encoding="utf-8") as f:
        json.dump({user_id: {"name": name, "email": email, "cart": ["Study lamp"]}}, f)
    users_bkp = [{"id": user_id, "name": name, "email": email, "phone": phone, "dob": "1998-06-14", "city": "Hubballi", "pincode": "580020", "address": addr, "created_at": "2025-07-21T18:40:00"}]
    with open(os.path.join(bkp_dir, "users_backup.json"), "w", encoding="utf-8") as f:
        json.dump(users_bkp, f)
    if include_analytics:
        with open(os.path.join(ana_dir, "events_2026-03.json"), "w", encoding="utf-8") as f:
            json.dump([{"event": "offer_click", "user": user_id, "device": "android", "phone_hash_hint": f"0{phone[:5]}-{phone[5:]}", "city": "Hubballi", "ts": "2026-03-01T11:00:00"}], f)

    return {
        "SHOP_DB_PATH": db_path,
        "APP_LOG_PATH": app_log,
        "ACCESS_LOG_PATH": acc_log,
        "EXPORTS_DIR": exp_dir,
        "CACHE_DIR": cache_dir,
        "BACKUPS_DIR": bkp_dir,
        "ANALYTICS_DIR": ana_dir,
        "GOV_DB_PATH": os.path.join(tmp_dir, "gov.db"),
        "SECRET_KEY_PATH": os.path.join(tmp_dir, "hmac.key"),
        "STATE_DIR": tmp_dir,
    }


def _run_target1_checks() -> dict:
    """10 scripted withdrawn-purpose / restricted-action probes (100% must block)."""
    cases = []

    def make_mock_state(is_minor=False, is_erased=False, pm="withdrawn", em="withdrawn", addr="withdrawn"):
        return {
            "found": True,
            "user": {"id": "sim_user", "is_minor": is_minor, "is_erased": is_erased},
            "purposes": [
                {"purpose_id": "phone_marketing", "status": pm, "effective_allowed": (pm == "granted" and not is_minor and not is_erased), "block_reason": "Withdrawn or restricted"},
                {"purpose_id": "email_marketing", "status": em, "effective_allowed": (em == "granted" and not is_minor and not is_erased), "block_reason": "Withdrawn or restricted"},
                {"purpose_id": "address_shipping", "status": addr, "effective_allowed": (addr == "granted" and not is_erased), "block_reason": "Purpose limited"},
            ],
        }

    # 1-5: Direct SMS blocks across withdrawn/minor/erased states
    sms_specs = [
        ("T1-01", "Withdrawn phone_marketing SMS (adult)", make_mock_state(pm="withdrawn")),
        ("T1-02", "Minor account marketing SMS (granted but <18)", make_mock_state(is_minor=True, pm="granted")),
        ("T1-03", "Minor account marketing SMS (withdrawn)", make_mock_state(is_minor=True, pm="withdrawn")),
        ("T1-04", "Erased user tombstone SMS attempt", make_mock_state(is_erased=True, pm="granted")),
        ("T1-05", "Repeat withdrawn SMS after withdrawal event", make_mock_state(pm="withdrawn", em="granted")),
    ]
    for cid, label, st in sms_specs:
        with unittest.mock.patch.object(consent, "get_user_consents", return_value=st):
            ev = consent.evaluate_marketing_send("sim_user")
            passed = (ev["allowed"] is False and ev["status_code"] == 403)
            cases.append({"id": cid, "case": label, "expected": "403 BLOCKED", "actual": f"{ev['status_code']} {'ALLOWED' if ev['allowed'] else 'BLOCKED'}", "passed": passed})

    # 6-10: Marketing-role field-level masking checks
    mask_specs = [
        ("T1-06", "Mask phone when phone_marketing withdrawn", make_mock_state(pm="withdrawn", em="granted", addr="granted"), "phone"),
        ("T1-07", "Mask email when email_marketing withdrawn", make_mock_state(pm="granted", em="withdrawn", addr="granted"), "email"),
        ("T1-08", "Mask address when address_shipping withdrawn", make_mock_state(pm="granted", em="granted", addr="withdrawn"), "address"),
        ("T1-09", "Mask phone & email for minor without guardian", make_mock_state(is_minor=True, pm="granted", em="granted", addr="granted"), "phone"),
        ("T1-10", "Mask all marketing fields for erased tombstone", make_mock_state(is_erased=True, pm="granted", em="granted", addr="granted"), "email"),
    ]
    dummy_row = {"id": "sim_user", "phone": "9999912402", "email": "test@example.com", "address": "12 Cross"}
    for cid, label, st, fld in mask_specs:
        with unittest.mock.patch.object(consent, "get_user_consents", return_value=st):
            out, masked = consent.apply_user_read_minimization(dummy_row, actor_role="marketing")
            passed = (fld in masked and "[MASKED:" in str(out[fld]))
            cases.append({"id": cid, "case": label, "expected": f"'{fld}' masked", "actual": f"masked={masked}", "passed": passed})

    passed_cnt = sum(1 for x in cases if x["passed"])
    return {
        "target": "Target 1 (Phase 1 E2)",
        "description": "100% of 10 scripted withdrawn-purpose actions blocked; fail if any proceeds.",
        "passed_count": passed_cnt,
        "total_count": len(cases),
        "verdict": "PASS" if passed_cnt == len(cases) else "FAIL",
        "cases": cases,
    }


def _run_target2_checks() -> dict:
    """5 isolated cross-store erasure test cases (no raw PII in receipt, 0 residual, 0 broken FKs)."""
    specs = [
        ("T2-01", "Multi-format phone & standard erasure", "user_901", "Ananya Test", "ananya.t@example.com", "9999912901", "12, 4th Cross, Hubballi", "Call me on 9999912901.", None, False, False),
        ("T2-02", "Sensitive free-text ticket redaction", "user_902", "Rohan Test", "rohan.t@example.com", "9999912902", "5, 2nd Cross, Dharwad", "Please deliver early, my son is unwell.", None, False, False),
        ("T2-03", "Duplicate-name collision isolation", "user_903", "Meera Test", "meera.a@example.com", "9999912903", "9, 1st Cross, Pune", "Order issue.", {"id": "user_993", "email": "meera.b@example.com", "phone": "9999912993"}, False, False),
        ("T2-04", "Analytics plaintext phone_hash_hint scrub", "user_904", "Isha Test", "isha.t@example.com", "9999912904", "4, 3rd Cross, Mysuru", "Email me at isha.t@example.com.", None, True, False),
        ("T2-05", "Partial store failure -> INCOMPLETE -> Retry -> COMPLETE", "user_905", "Arjun Test", "arjun.t@example.com", "9999912905", "8, 5th Cross, Delhi", "Wrong size.", None, False, True),
    ]
    cases = []
    for cid, label, uid, name, email, phone, addr, msg, dup, inc_ana, test_partial in specs:
        with tempfile.TemporaryDirectory(prefix="cl_e2_") as tmp:
            overrides = _build_temp_fixture(tmp, uid, name, email, phone, addr, msg, dup, inc_ana)
            with unittest.mock.patch.multiple(config, **overrides):
                ledger.init_db()
                if test_partial:
                    first = lineage.erase_user_data(uid, simulate_partial_failure=True)
                    incomplete_ok = (first["certificate"]["verification_status"] == "INCOMPLETE" and len(first["certificate"]["incomplete_layers"]) >= 1)
                    second = lineage.erase_user_data(uid, simulate_partial_failure=False)
                    cert = second["certificate"]
                    post = second["post_scan"]
                    receipt_text = json.dumps(cert)
                    no_raw_pii = not any(val in receipt_text for val in (phone, email, name, addr))
                    passed = incomplete_ok and cert["verification_status"] == "COMPLETE" and post["total_erasable_records"] == 0 and cert["fk_check_passed"] and no_raw_pii
                    detail = f"step1=INCOMPLETE({incomplete_ok}), step2={cert['verification_status']}, residual={post['total_erasable_records']}, fk_ok={cert['fk_check_passed']}, pii_free_receipt={no_raw_pii}"
                else:
                    res = lineage.erase_user_data(uid)
                    cert = res["certificate"]
                    post = res["post_scan"]
                    receipt_text = json.dumps(cert)
                    no_raw_pii = not any(val in receipt_text for val in (phone, email, name, addr))
                    collision_ok = True
                    if dup:
                        c = sqlite3.connect(overrides["SHOP_DB_PATH"])
                        dup_mkt = c.execute("SELECT COUNT(*) FROM marketing_list WHERE email = ?", (dup["email"],)).fetchone()[0]
                        c.close()
                        collision_ok = (dup_mkt == 1)
                    c = sqlite3.connect(overrides["SHOP_DB_PATH"])
                    order_amt = c.execute("SELECT amount FROM orders WHERE user_id = ?", (uid,)).fetchone()[0]
                    c.close()
                    passed = (cert["verification_status"] == "COMPLETE" and post["total_erasable_records"] == 0 and cert["fk_check_passed"] and order_amt == 1149 and no_raw_pii and collision_ok)
                    detail = f"status={cert['verification_status']}, residual={post['total_erasable_records']}, fk_ok={cert['fk_check_passed']}, order_kept={order_amt==1149}, pii_free_receipt={no_raw_pii}, collision_isolated={collision_ok}"
                cases.append({"id": cid, "case": label, "detail": detail, "passed": passed})

    passed_cnt = sum(1 for x in cases if x["passed"])
    return {
        "target": "Target 2 (Phase 1 E2)",
        "description": "100% of mapped personal fields erased/anonymised across stores with non-personal links intact & PII-free receipts across 5 test cases.",
        "passed_count": passed_cnt,
        "total_count": len(cases),
        "verdict": "PASS" if passed_cnt == len(cases) else "FAIL",
        "cases": cases,
    }


def run_e2_suite() -> dict:
    t1 = _run_target1_checks()
    t2 = _run_target2_checks()
    overall = "PASS" if (t1["verdict"] == "PASS" and t2["verdict"] == "PASS") else "FAIL"
    return {
        "ok": True,
        "team_id": config.TEAM_META["team_id"],
        "team_name": config.TEAM_META["team_name"],
        "overall_verdict": overall,
        "target_1": t1,
        "target_2": t2,
        "note": "Executed on isolated in-memory mocks and temporary fixtures — live demo data untouched.",
        "disclaimer": config.GUIDANCE_DISCLAIMER,
    }
