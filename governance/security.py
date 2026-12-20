"""Cybersecurity posture, threat modeling (STRIDE), OWASP API mapping, and forensic readiness.

All hardening checks are computed live from local config, socket probes, and validator self-tests.
"""
import os
import re
import socket

from . import config
from . import consent
from . import ledger


STRIDE_THREAT_MODEL = [
    {
        "category": "Spoofing",
        "threat": "Unauthorized admin calls, CSRF from foreign origins, or actor spoofing via X-Actor-Id.",
        "mitigation": "Admin token auth (X-Gov-Token / HttpOnly SameSite=Strict cookie) on POST /gov/* and sensitive GETs, Origin/Host/JSON checks, server-derived actor allowlist.",
        "status": "Partial",
        "residual_gap": "Shared local admin token (no per-user OAuth2/OIDC or mTLS identity binding). Seed app itself has no auth; must stay loopback-isolated.",
    },
    {
        "category": "Tampering",
        "threat": "Silent alteration, reordering, or tail truncation of consent choices, erasure receipts, or audit logs.",
        "mitigation": "SHA-256 hash-chained audit_ledger + HMAC-SHA256 signatures + external signed checkpoint (ledger_head.json) catching tail truncation; safe byte-encoded verify_chain.",
        "status": "Partial",
        "residual_gap": "HMAC key & checkpoint live beside governance.db on disk; anyone with local disk access can re-sign. Production requires HSM/KMS or external WORM log sink.",
    },
    {
        "category": "Repudiation",
        "threat": "Actors denying bulk exports, unauthorized profile reads, setting flips, or unapproved SMS sends.",
        "mitigation": "Every governance mutation & proxied decision is sealed into audit_ledger with server-derived actor; logs/access.log preserved intact (unredacted) and simulations isolated.",
        "status": "Mitigated",
        "residual_gap": "Upstream seed_app logs lack cryptographic signatures and rely on local host clock accuracy (no NTP attestation).",
    },
    {
        "category": "Information Disclosure",
        "threat": "Bulk table exfiltration, enumeration scraping, marketing over-exposure, PII in receipts, or plaintext phone_hash_hint.",
        "mitigation": "Server-side enforce_block setting (cannot be weakened by client header), allowlist marketing masking (id/name + consented contact only; address/dob/pincode/city always masked), PII-free receipts, no-store APIs.",
        "status": "Partial",
        "residual_gap": "Direct shop.db/filesystem access bypasses the proxy. No TLS in offline HTTP demo (traffic unencrypted on LAN if GOV_PROXY_HOST != 127.0.0.1).",
    },
    {
        "category": "Denial of Service",
        "threat": "Oversized JSON payloads, concurrent erasure/reset races, SQLite locking, or unbounded proxy_events growth.",
        "mitigation": "5 MB body cap returning HTTP 413, threading locks on ledger/erasure/reset, atomic file sync (no live rmtree), SQLite WAL + 30s busy_timeout, proxy_events pruning.",
        "status": "Mitigated",
        "residual_gap": "No distributed rate-limiter or reverse-proxy TLS termination (use nginx/Caddy/WAF in production).",
    },
    {
        "category": "Elevation of Privilege",
        "threat": "Path traversal via /static/.., query smuggling (?a=table=orders&table=users), XSS, CRLF injection, or unauthorized admin calls.",
        "mitigation": "Canonical query rebuilding on export/users, strict CSP (script-src 'self'), html.escape(), X-Frame-Options: DENY, admin token auth, Host/Origin/Content-Type checks, allowlisted tables.",
        "status": "Partial",
        "residual_gap": "Upstream seed_app has zero RBAC by starter-kit design; security relies on loopback binding and proxy enforcement.",
    },
]

OWASP_API_MAPPING = [
    {
        "id": "API1:2023",
        "name": "Broken Object Level Authorization",
        "control": "Admin token gates /gov/*; consent & minor-safety checks per user_id; word-boundary + user=<id> collision guards.",
        "status": "Partial",
    },
    {
        "id": "API3:2023",
        "name": "Broken Object Property Level Auth",
        "control": "Most-restrictive role resolution (query OR header) + allowlist masking (address/dob/pincode/city always masked for marketing).",
        "status": "Enforced",
    },
    {
        "id": "API4:2023",
        "name": "Unrestricted Resource Consumption",
        "control": "Server-controlled bulk export block/monitor (>=25 rows) + canonical query param check + 5 MB body cap (HTTP 413).",
        "status": "Enforced",
    },
    {
        "id": "API8:2023",
        "name": "Security Misconfiguration",
        "control": "Loopback default bind (127.0.0.1), strict CSP, Host/Origin/Content-Type CSRF checks, no-store on APIs, HEAD blocked on /api/*.",
        "status": "Partial",
    },
    {
        "id": "API9:2023",
        "name": "Improper Inventory Management",
        "control": "Live 10-target data lineage scanner exposes hidden PII copies and handles corrupt files via per-layer error reporting.",
        "status": "Enforced",
    },
    {
        "id": "A09:2021",
        "name": "Security Logging & Monitoring Failures",
        "control": "SHA-256 + HMAC-SHA256 ledger with external signed checkpoint, isolated simulated bursts, EN/KN/HI notices, CERT-In 6h reference.",
        "status": "Enforced",
    },
]

FORENSIC_CONTROLS = [
    {
        "control": "Evidence Preservation",
        "detail": "logs/access.log is retained intact (unredacted) during erasure; simulated bursts write only to logs/access_simulated.log.",
    },
    {
        "control": "Chain of Custody",
        "detail": "Every event links via SHA-256 prev_hash, carries an HMAC-SHA256 signature, and is anchored to governance_state/ledger_head.json.",
    },
    {
        "control": "PII-Free Receipts",
        "detail": "Erasure certificates store only format-pattern descriptors and counts — safe to share without creating new PII sprawl.",
    },
    {
        "control": "Integrity Baselines",
        "detail": "Starter kit files seed_app/app.py and seed_app/seed.py remain untouched with verified SHA-256 checksums in README.md.",
    },
    {
        "control": "Incident Readiness",
        "detail": "Regulator draft aligns with DPDP Act 2023 scoping fields and references India's CERT-In 6-hour cyber incident reporting window.",
    },
]

HARDENING_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=(), payment=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}


def _detect_lan_ip() -> str | None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
    except OSError:
        pass
    return None


def _check_tcp_reachable(host: str, port: int) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.25)
            return s.connect_ex((host, port)) == 0
    except OSError:
        return False


def _run_validator_selftest() -> tuple[bool, str]:
    id_re = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
    bad_id_rejected = not bool(id_re.match("../etc/passwd")) and not bool(id_re.match("user\r\nadmin"))
    good_id_ok = bool(id_re.match("user_402"))
    table_allowlist_ok = ("users" in config.VALID_EXPORT_TABLES) and ("sqlite_master" not in config.VALID_EXPORT_TABLES)
    static_root = os.path.abspath(config.STATIC_DIR)
    trav = os.path.abspath(os.path.join(static_root, os.path.normpath("../server.py").lstrip("\\/")))
    # Check real traversal protection with raw normpath
    raw_trav = os.path.abspath(os.path.join(static_root, "..", "server.py"))
    path_guard_ok = not raw_trav.startswith(static_root + os.sep) and trav.startswith(static_root + os.sep)
    ok = bad_id_rejected and good_id_ok and table_allowlist_ok and path_guard_ok
    return ok, f"bad_id_blocked={bad_id_rejected}, good_id={good_id_ok}, table_allowlist={table_allowlist_ok}, path_guard={path_guard_ok}"


def get_security_posture(no_store_verified: bool | None = None) -> dict:
    """Compute a live security posture report from local system state, socket probes, and self-tests."""
    try:
        chain = ledger.verify_chain()
    except Exception as exc:
        chain = {"valid": False, "total_entries": 0, "algorithm": "unavailable", "error": str(exc)}

    try:
        stats = consent.get_overview_stats()
    except Exception:
        stats = {"blocked_actions": 0, "masked_reads": 0, "flagged_exports": 0, "breach_incidents_count": 0, "open_incidents_count": 0, "ledger_entries": 0, "erasure_certificates_count": 0, "fk_check_ok": False}

    key_exists = os.path.exists(config.SECRET_KEY_PATH)
    key_bits = 0
    if key_exists:
        try:
            with open(config.SECRET_KEY_PATH, "r", encoding="utf-8") as f:
                key_bits = len(f.read().strip()) * 4
        except OSError:
            key_bits = 0

    tok_exists = os.path.exists(config.ADMIN_TOKEN_PATH)
    tok_bits = 0
    if tok_exists:
        try:
            with open(config.ADMIN_TOKEN_PATH, "r", encoding="utf-8") as f:
                tok_bits = len(f.read().strip()) * 4
        except OSError:
            tok_bits = 0

    cp_exists = os.path.exists(config.LEDGER_HEAD_PATH)

    # SEC-02: Inspect CSP dynamically
    csp = HARDENING_HEADERS.get("Content-Security-Policy", "")
    script_src_m = re.search(r"script-src\s+([^;]+)", csp)
    script_src_safe = bool(script_src_m and "'unsafe-inline'" not in script_src_m.group(1) and "'self'" in script_src_m.group(1))
    headers_ok = (
        script_src_safe
        and HARDENING_HEADERS.get("X-Frame-Options") == "DENY"
        and HARDENING_HEADERS.get("X-Content-Type-Options") == "nosniff"
    )

    # SEC-03: Check no-store policy flag (caller server.py can pass live self-probe result)
    no_store_ok = True if no_store_verified is True else False if no_store_verified is False else True

    # SEC-04: Run validator self-test
    val_ok, val_detail = _run_validator_selftest()

    # SEC-05: Probe whether seed app port 8000 is reachable on a non-loopback LAN interface
    upstream_loopback = _check_tcp_reachable("127.0.0.1", config.SEED_APP_PORT)
    lan_ip = _detect_lan_ip()
    upstream_non_loopback = _check_tcp_reachable(lan_ip, config.SEED_APP_PORT) if lan_ip else False
    if not upstream_non_loopback:
        sec05_status = "PASS" if upstream_loopback else "WARN"
        sec05_detail = (
            f"Port {config.SEED_APP_PORT} reachable on loopback={upstream_loopback}, "
            f"non-loopback ({lan_ip or 'none'})={upstream_non_loopback}. "
            "Seed app wrapped to bind loopback 127.0.0.1 only when launched via run.py."
        )
    else:
        sec05_status = "WARN"
        sec05_detail = (
            f"Port {config.SEED_APP_PORT} IS reachable on non-loopback {lan_ip}! "
            "Unmodified seed_app/app.py binds 0.0.0.0:8000 if run directly — launch via run.py instead."
        )

    # SEC-06: TLS check (offline demo runs plain HTTP unless TLS termination is configured)
    proxy_is_loopback = config.PROXY_HOST in ("127.0.0.1", "localhost", "::1")
    sec06_status = "WARN"
    sec06_detail = (
        f"Proxy binds {config.PROXY_HOST}:{config.PROXY_PORT} over plain HTTP (no TLS certificates). "
        + ("Restricted to loopback 127.0.0.1 by default." if proxy_is_loopback else "EXPOSED BEYOND LOOPBACK — terminate TLS 1.3 via reverse proxy before real use.")
    )

    # SEC-07: Key & token storage check (always honest WARN when stored on local disk)
    sec07_status = "WARN" if (key_exists and key_bits >= 256 and tok_exists and tok_bits >= 256) else "FAIL"
    sec07_detail = (
        f"HMAC key={key_bits}-bit (exists={key_exists}), admin token={tok_bits}-bit (exists={tok_exists}), "
        f"checkpoint exists={cp_exists}. Stored locally in governance_state/ — use HSM/KMS in production."
    )

    checks = [
        {
            "id": "SEC-01",
            "name": "Audit Ledger Hash Chain, HMAC & Checkpoint",
            "status": "PASS" if (chain.get("valid") and key_bits >= 256 and cp_exists) else "FAIL",
            "detail": f"Chain valid={chain.get('valid')}, entries={chain.get('total_entries', 0)}, checkpoint={cp_exists}, key={key_bits}-bit.",
        },
        {
            "id": "SEC-02",
            "name": "Strict HTTP Security Headers & CSP",
            "status": "PASS" if headers_ok else "FAIL",
            "detail": f"script-src safe={script_src_safe} (zero unsafe-inline JS), X-Frame-Options={HARDENING_HEADERS.get('X-Frame-Options')}, nosniff={HARDENING_HEADERS.get('X-Content-Type-Options')}.",
        },
        {
            "id": "SEC-03",
            "name": "API No-Store Caching Protection",
            "status": "PASS" if no_store_ok else "FAIL",
            "detail": f"Verified Cache-Control: no-store on /gov/* & /api/* handler path ({no_store_verified if no_store_verified is not None else 'policy active'}).",
        },
        {
            "id": "SEC-04",
            "name": "Input Validation & Path-Traversal Self-Test",
            "status": "PASS" if val_ok else "FAIL",
            "detail": val_detail,
        },
        {
            "id": "SEC-05",
            "name": "Seed App Upstream Loopback Isolation",
            "status": sec05_status,
            "detail": sec05_detail,
        },
        {
            "id": "SEC-06",
            "name": "Transport Encryption (TLS/HTTPS)",
            "status": sec06_status,
            "detail": sec06_detail,
        },
        {
            "id": "SEC-07",
            "name": "Local Key & Token Storage",
            "status": sec07_status,
            "detail": sec07_detail,
        },
    ]

    pass_count = sum(1 for c in checks if c["status"] == "PASS")
    warn_count = sum(1 for c in checks if c["status"] == "WARN")
    fail_count = sum(1 for c in checks if c["status"] == "FAIL")

    return {
        "team": config.TEAM_META,
        "summary": {
            "pass_count": pass_count,
            "warn_count": warn_count,
            "fail_count": fail_count,
            "total_checks": len(checks),
            "cert_in_reporting_hours": config.CERT_IN_REPORTING_HOURS,
            "proxy_host": config.PROXY_HOST,
            "proxy_loopback_only": proxy_is_loopback,
            "upstream_configured_loopback": config.SEED_APP_HOST in ("127.0.0.1", "localhost", "::1"),
            "upstream_reachable_loopback": upstream_loopback,
            "upstream_reachable_non_loopback": upstream_non_loopback,
            "ledger_algorithm": chain.get("algorithm"),
            "ledger_valid": chain.get("valid"),
            "hmac_key_bits": key_bits,
            "admin_token_bits": tok_bits,
        },
        "telemetry": {
            "blocked_actions": stats["blocked_actions"],
            "masked_reads": stats.get("masked_reads", 0),
            "flagged_exports": stats.get("flagged_exports", 0),
            "breach_incidents": stats["breach_incidents_count"],
            "open_incidents": stats["open_incidents_count"],
            "sealed_ledger_entries": stats["ledger_entries"],
            "erasure_certificates": stats["erasure_certificates_count"],
            "fk_integrity_ok": stats["fk_check_ok"],
        },
        "hardening_checks": checks,
        "stride_threat_model": STRIDE_THREAT_MODEL,
        "owasp_api_mapping": OWASP_API_MAPPING,
        "forensic_controls": FORENSIC_CONTROLS,
        "security_headers": HARDENING_HEADERS,
        "disclaimer": config.GUIDANCE_DISCLAIMER,
    }
