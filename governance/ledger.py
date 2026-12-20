"""Tamper-evident hash-chained and HMAC-SHA256 signed audit ledger.

Every consent grant/withdrawal, blocked action, erasure step, certificate issuance,
retention notice, setting change, and breach incident is appended to an SQLite chain:
    entry_hash = SHA256(prev_hash || canonical_json(entry_fields))
    hmac_sig   = HMAC-SHA256(secret_key, entry_hash)
An external signed checkpoint (governance_state/ledger_head.json) records {seq, entry_hash, count}
so deleting tail rows (truncation) is also detected during verification.

Honest caveat: governance_state/hmac.key lives beside governance.db on disk in this offline
prototype; anyone with full disk write access can re-sign both the DB and checkpoint.
"""
import datetime as dt
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading

from . import config

_lock = threading.Lock()
_key_lock = threading.Lock()
_token_lock = threading.Lock()


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _ensure_state_dir() -> None:
    os.makedirs(config.STATE_DIR, exist_ok=True)


def _atomic_write_secret(path: str, content: str) -> None:
    _ensure_state_dir()
    tmp_path = path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        f.write(content)
    try:
        os.chmod(tmp_path, 0o600)
    except OSError:
        pass
    os.replace(tmp_path, path)


def get_hmac_key() -> bytes:
    with _key_lock:
        _ensure_state_dir()
        if not os.path.exists(config.SECRET_KEY_PATH):
            key = secrets.token_hex(32)
            _atomic_write_secret(config.SECRET_KEY_PATH, key)
            return bytes.fromhex(key)
        with open(config.SECRET_KEY_PATH, "r", encoding="utf-8") as f:
            raw = f.read().strip()
        if len(raw) < 64:
            raise ValueError("Invalid HMAC key length in governance_state/hmac.key")
        return bytes.fromhex(raw)


def get_admin_token() -> str:
    """Return the persistent local admin API token (32 random bytes hex, chmod 0600)."""
    with _token_lock:
        _ensure_state_dir()
        if not os.path.exists(config.ADMIN_TOKEN_PATH):
            tok = secrets.token_hex(32)
            _atomic_write_secret(config.ADMIN_TOKEN_PATH, tok)
            return tok
        with open(config.ADMIN_TOKEN_PATH, "r", encoding="utf-8") as f:
            tok = f.read().strip()
        if len(tok) < 32:
            tok = secrets.token_hex(32)
            _atomic_write_secret(config.ADMIN_TOKEN_PATH, tok)
        return tok


def get_gov_conn() -> sqlite3.Connection:
    _ensure_state_dir()
    conn = sqlite3.connect(config.GOV_DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=30000")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def _checkpoint_sig(seq: int, entry_hash: str, count: int) -> str:
    key = get_hmac_key()
    msg = f"{seq}:{entry_hash}:{count}".encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def _write_checkpoint(seq: int, entry_hash: str, count: int) -> None:
    sig = _checkpoint_sig(seq, entry_hash, count)
    payload = {
        "seq": int(seq),
        "entry_hash": str(entry_hash),
        "count": int(count),
        "hmac_sig": sig,
        "updated_at": utc_now_iso(),
    }
    _atomic_write_secret(config.LEDGER_HEAD_PATH, json.dumps(payload, indent=1))


def _read_checkpoint() -> dict | None:
    if not os.path.exists(config.LEDGER_HEAD_PATH):
        return None
    try:
        with open(config.LEDGER_HEAD_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            return {"_corrupt": True, "error": "Checkpoint JSON is not an object"}
        return data
    except Exception as exc:
        return {"_corrupt": True, "error": str(exc)}


def init_db() -> None:
    with _lock:
        get_hmac_key()
        get_admin_token()
        conn = get_gov_conn()
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript("""
            CREATE TABLE IF NOT EXISTS audit_ledger (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                subject_id TEXT,
                actor TEXT NOT NULL,
                summary TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL,
                hmac_sig TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS consent_states (
                user_id TEXT NOT NULL,
                purpose_id TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('granted', 'withdrawn')),
                guardian_verified INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL,
                updated_by TEXT NOT NULL,
                last_ledger_seq INTEGER,
                PRIMARY KEY (user_id, purpose_id)
            );

            CREATE TABLE IF NOT EXISTS erasure_certificates (
                cert_id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                reason TEXT NOT NULL,
                mode TEXT NOT NULL,
                issued_at TEXT NOT NULL,
                actor TEXT NOT NULL,
                summary_json TEXT NOT NULL,
                fk_check_passed INTEGER NOT NULL,
                ledger_seq INTEGER NOT NULL,
                ledger_hash TEXT NOT NULL,
                hmac_sig TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS retention_state (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS retention_notices (
                notice_id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                layer TEXT NOT NULL,
                policy_key TEXT NOT NULL,
                record_age_days INTEGER NOT NULL,
                threshold_days INTEGER NOT NULL,
                scheduled_erasure_date TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('pending', 'notified', 'executed', 'dismissed')),
                created_at TEXT NOT NULL,
                executed_at TEXT,
                cert_id TEXT,
                message TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS breach_incidents (
                incident_id TEXT PRIMARY KEY,
                detected_at TEXT NOT NULL,
                source TEXT NOT NULL,
                severity TEXT NOT NULL,
                rule_triggered TEXT NOT NULL,
                actor TEXT NOT NULL,
                endpoint TEXT NOT NULL,
                target_table TEXT,
                rows_exposed INTEGER NOT NULL,
                unique_users_count INTEGER NOT NULL,
                minors_affected_count INTEGER NOT NULL,
                user_402_exposed INTEGER NOT NULL,
                fields_exposed_json TEXT NOT NULL,
                affected_users_json TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open',
                plain_alert_json TEXT NOT NULL,
                regulator_draft_json TEXT NOT NULL,
                ledger_seq INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS proxy_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                method TEXT NOT NULL,
                path TEXT NOT NULL,
                actor TEXT NOT NULL,
                subject_id TEXT,
                status_code INTEGER NOT NULL,
                decision TEXT NOT NULL,
                reason TEXT,
                rows_count INTEGER NOT NULL DEFAULT 0
            );
            """)
            conn.commit()
            # Initialize checkpoint file once when missing (never overwrite an existing checkpoint!)
            if not os.path.exists(config.LEDGER_HEAD_PATH):
                row = conn.execute("SELECT seq, entry_hash FROM audit_ledger ORDER BY seq DESC LIMIT 1").fetchone()
                cnt = conn.execute("SELECT COUNT(*) AS c FROM audit_ledger").fetchone()["c"]
                if row:
                    _write_checkpoint(row["seq"], row["entry_hash"], cnt)
                else:
                    _write_checkpoint(0, "0" * 64, 0)
        finally:
            conn.close()


def _compute_hash(prev_hash: str, timestamp: str, event_type: str, subject_id, actor: str, summary: str, payload_json: str) -> str:
    canonical = json.dumps(
        {
            "prev_hash": prev_hash,
            "timestamp": timestamp,
            "event_type": event_type,
            "subject_id": subject_id or "",
            "actor": actor,
            "summary": summary,
            "payload": payload_json,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _sign(entry_hash: str) -> str:
    key = get_hmac_key()
    return hmac.new(key, entry_hash.encode("utf-8"), hashlib.sha256).hexdigest()


def append_event(event_type: str, actor: str, summary: str, payload: dict, subject_id: str | None = None) -> dict:
    """Append a tamper-evident entry to the hash-chained audit ledger and update external checkpoint."""
    payload_json = json.dumps(payload, sort_keys=True, ensure_ascii=False)
    timestamp = utc_now_iso()
    with _lock:
        conn = get_gov_conn()
        try:
            row = conn.execute("SELECT seq, entry_hash FROM audit_ledger ORDER BY seq DESC LIMIT 1").fetchone()
            prev_hash = row["entry_hash"] if row else "0" * 64
            entry_hash = _compute_hash(prev_hash, timestamp, event_type, subject_id, actor, summary, payload_json)
            sig = _sign(entry_hash)
            cur = conn.execute(
                """
                INSERT INTO audit_ledger
                    (timestamp, event_type, subject_id, actor, summary, payload_json, prev_hash, entry_hash, hmac_sig)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (timestamp, event_type, subject_id, actor, summary, payload_json, prev_hash, entry_hash, sig),
            )
            seq = int(cur.lastrowid)
            total_count = int(conn.execute("SELECT COUNT(*) FROM audit_ledger").fetchone()[0])
            conn.commit()
            _write_checkpoint(seq, entry_hash, total_count)
        finally:
            conn.close()
    return {
        "seq": seq,
        "timestamp": timestamp,
        "event_type": event_type,
        "subject_id": subject_id,
        "actor": actor,
        "summary": summary,
        "payload": payload,
        "prev_hash": prev_hash,
        "entry_hash": entry_hash,
        "hmac_sig": sig,
    }


def list_events(limit: int = 100, event_type: str | None = None, subject_id: str | None = None) -> list[dict]:
    conn = get_gov_conn()
    try:
        clauses, params = [], []
        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type)
        if subject_id:
            clauses.append("subject_id = ?")
            params.append(subject_id)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(min(max(limit, 1), 500))
        rows = conn.execute(
            f"SELECT * FROM audit_ledger{where} ORDER BY seq DESC LIMIT ?",
            tuple(params),
        ).fetchall()
    finally:
        conn.close()
    out = []
    for r in rows:
        d = dict(r)
        raw_payload = d.pop("payload_json")
        try:
            d["payload"] = json.loads(raw_payload)
        except Exception:
            d["payload"] = {"raw": raw_payload}
        out.append(d)
    return out


def verify_chain() -> dict:
    """Recompute every hash link, HMAC signature, and external checkpoint comparison.

    Guaranteed never to raise on malformed rows, deleted tail rows, or non-ASCII signatures.
    """
    try:
        conn = get_gov_conn()
        try:
            rows = conn.execute("SELECT * FROM audit_ledger ORDER BY seq ASC").fetchall()
        finally:
            conn.close()
        key = get_hmac_key()
    except Exception as exc:
        return {
            "valid": False,
            "total_entries": 0,
            "broken_entries": [{"seq": 0, "timestamp": utc_now_iso(), "issues": [f"Verification error: {exc}"]}],
            "tail_truncated": False,
            "checkpoint_mismatch": True,
            "head_hash": "0" * 64,
            "verified_at": utc_now_iso(),
            "algorithm": "SHA-256 hash chain + HMAC-SHA256 signature + external signed checkpoint",
            "error": str(exc),
            "disclaimer": config.GUIDANCE_DISCLAIMER,
        }

    expected_prev = "0" * 64
    broken = []
    for r in rows:
        seq = None
        ts = ""
        try:
            seq = r["seq"]
            ts = r["timestamp"]
            calc_hash = _compute_hash(
                r["prev_hash"], r["timestamp"], r["event_type"],
                r["subject_id"], r["actor"], r["summary"], r["payload_json"],
            )
            calc_sig = hmac.new(key, calc_hash.encode("utf-8"), hashlib.sha256).hexdigest()
            issues = []
            if r["prev_hash"] != expected_prev:
                issues.append("prev_hash mismatch (broken chain link or deleted row)")
            if r["entry_hash"] != calc_hash:
                issues.append("entry_hash mismatch (payload/metadata tampered)")
            stored_sig_bytes = str(r["hmac_sig"] if r["hmac_sig"] is not None else "").encode("utf-8", errors="surrogateescape")
            if not hmac.compare_digest(stored_sig_bytes, calc_sig.encode("utf-8")):
                issues.append("hmac_sig invalid (forged, malformed, non-ASCII, or re-hashed without key)")
            if issues:
                broken.append({"seq": seq, "timestamp": ts, "issues": issues})
            expected_prev = r["entry_hash"]
        except Exception as exc:
            broken.append({"seq": seq, "timestamp": ts, "issues": [f"row verification error: {exc}"]})

    tail_truncated = False
    checkpoint_mismatch = False
    actual_count = len(rows)
    actual_seq = int(rows[-1]["seq"]) if rows else 0
    actual_head = str(rows[-1]["entry_hash"]) if rows else "0" * 64

    cp = _read_checkpoint()
    if cp is not None:
        try:
            if cp.get("_corrupt"):
                checkpoint_mismatch = True
                broken.append({"seq": actual_seq, "timestamp": utc_now_iso(), "issues": [f"checkpoint unreadable: {cp.get('error')}"]})
            else:
                cp_seq = int(cp.get("seq", -1))
                cp_hash = str(cp.get("entry_hash", ""))
                cp_count = int(cp.get("count", -1))
                cp_sig = str(cp.get("hmac_sig", "")).encode("utf-8", errors="surrogateescape")
                expected_cp_sig = _checkpoint_sig(cp_seq, cp_hash, cp_count).encode("utf-8")
                if not hmac.compare_digest(cp_sig, expected_cp_sig):
                    checkpoint_mismatch = True
                    broken.append({"seq": cp_seq, "timestamp": utc_now_iso(), "issues": ["checkpoint HMAC invalid (tampered ledger_head.json)"]})
                elif actual_count < cp_count or actual_seq < cp_seq:
                    tail_truncated = True
                    checkpoint_mismatch = True
                    broken.append({
                        "seq": actual_seq,
                        "timestamp": utc_now_iso(),
                        "issues": [f"tail_truncated: ledger has {actual_count} rows (tip #{actual_seq}), checkpoint expects {cp_count} rows (tip #{cp_seq})"],
                    })
                elif actual_count != cp_count or actual_seq != cp_seq or actual_head != cp_hash:
                    checkpoint_mismatch = True
                    broken.append({
                        "seq": actual_seq,
                        "timestamp": utc_now_iso(),
                        "issues": [f"checkpoint_mismatch: ledger tip #{actual_seq} ({actual_count} rows) != checkpoint #{cp_seq} ({cp_count} rows)"],
                    })
        except Exception as exc:
            checkpoint_mismatch = True
            broken.append({"seq": actual_seq, "timestamp": utc_now_iso(), "issues": [f"checkpoint error: {exc}"]})
    elif rows:
        checkpoint_mismatch = True
        broken.append({"seq": actual_seq, "timestamp": utc_now_iso(), "issues": ["checkpoint missing (ledger_head.json deleted)"]})

    return {
        "valid": len(broken) == 0,
        "total_entries": actual_count,
        "broken_entries": broken,
        "tail_truncated": tail_truncated,
        "checkpoint_mismatch": checkpoint_mismatch,
        "head_hash": actual_head,
        "checkpoint": {k: cp.get(k) for k in ("seq", "count", "entry_hash")} if (cp and not cp.get("_corrupt")) else None,
        "verified_at": utc_now_iso(),
        "algorithm": "SHA-256 hash chain + HMAC-SHA256 signature + external signed checkpoint",
        "disclaimer": config.GUIDANCE_DISCLAIMER,
    }


def simulate_tamper_check(seq: int | None = None) -> dict:
    """Non-destructive proof: mutates a copy of one real ledger row in memory to show detection."""
    conn = get_gov_conn()
    try:
        if seq is not None:
            row = conn.execute("SELECT * FROM audit_ledger WHERE seq = ?", (seq,)).fetchone()
        else:
            row = conn.execute("SELECT * FROM audit_ledger ORDER BY seq DESC LIMIT 1").fetchone()
    finally:
        conn.close()
    if not row:
        return {"ok": False, "error": "Ledger is empty"}
    tampered_summary = row["summary"] + " [ALTERED]"
    recomputed = _compute_hash(
        row["prev_hash"], row["timestamp"], row["event_type"],
        row["subject_id"], row["actor"], tampered_summary, row["payload_json"],
    )
    key = get_hmac_key()
    recomputed_sig = hmac.new(key, recomputed.encode("utf-8"), hashlib.sha256).hexdigest()
    stored_sig_bytes = str(row["hmac_sig"] if row["hmac_sig"] is not None else "").encode("utf-8", errors="surrogateescape")
    return {
        "ok": True,
        "note": "Non-destructive verification test performed in memory (live ledger unchanged).",
        "tested_seq": row["seq"],
        "original_summary": row["summary"],
        "tampered_summary": tampered_summary,
        "stored_entry_hash": row["entry_hash"],
        "recomputed_hash_after_tamper": recomputed,
        "hash_mismatch_detected": recomputed != row["entry_hash"],
        "signature_mismatch_detected": not hmac.compare_digest(stored_sig_bytes, recomputed_sig.encode("utf-8")),
        "verdict": "TAMPER DETECTED" if recomputed != row["entry_hash"] else "UNEXPECTED MATCH",
    }
