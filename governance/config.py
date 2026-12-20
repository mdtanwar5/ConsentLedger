"""Configuration, purpose schema, thresholds, and mandatory guidance notices."""
import os
import datetime as dt

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SEED_APP_DIR = os.path.join(ROOT_DIR, "seed_app")
SHOP_DB_PATH = os.path.join(SEED_APP_DIR, "shop.db")
LOGS_DIR = os.path.join(SEED_APP_DIR, "logs")
APP_LOG_PATH = os.path.join(LOGS_DIR, "app.log")
ACCESS_LOG_PATH = os.path.join(LOGS_DIR, "access.log")
SIMULATED_ACCESS_LOG_PATH = os.path.join(LOGS_DIR, "access_simulated.log")
DATA_DIR = os.path.join(SEED_APP_DIR, "data")
ANALYTICS_DIR = os.path.join(DATA_DIR, "analytics")
EXPORTS_DIR = os.path.join(DATA_DIR, "exports")
CACHE_DIR = os.path.join(DATA_DIR, "cache")
BACKUPS_DIR = os.path.join(DATA_DIR, "backups")

STATE_DIR = os.path.join(ROOT_DIR, "governance_state")
GOV_DB_PATH = os.path.join(STATE_DIR, "governance.db")
SNAPSHOT_DIR = os.path.join(STATE_DIR, "snapshot")
SECRET_KEY_PATH = os.path.join(STATE_DIR, "hmac.key")
ADMIN_TOKEN_PATH = os.path.join(STATE_DIR, "admin.token")
LEDGER_HEAD_PATH = os.path.join(STATE_DIR, "ledger_head.json")
STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")

SEED_APP_HOST = os.environ.get("SEED_APP_HOST", "127.0.0.1")
SEED_APP_PORT = int(os.environ.get("SEED_APP_PORT", "8000"))
# Secure-by-default loopback bind; set GOV_PROXY_HOST=0.0.0.0 explicitly for LAN testing.
PROXY_HOST = os.environ.get("GOV_PROXY_HOST", "127.0.0.1")
PROXY_PORT = int(os.environ.get("GOV_PROXY_PORT", "8080"))
ALLOWED_HOSTS_ENV = os.environ.get("GOV_ALLOWED_HOSTS", "")

MAX_REQUEST_BODY_BYTES = 5 * 1024 * 1024
ALLOWED_UI_ACTORS = ("user_self_service", "staff_assisted", "privacy_officer")
ALLOWED_INCIDENT_STATUSES = ("open", "contained", "reported_draft", "closed")

JUDGING_USER_ID = "user_402"
REFERENCE_DATE = dt.date(2026, 12, 20)

# Team CyberNex Phase 1 Identity & Scope Lock metadata (CB26-071)
TEAM_META = {
    "team_id": "CB26-071",
    "team_name": "CyberNex",
    "product_name": "ConsentLedger",
    "tagline": "Drop-in purpose-control, cybersecurity hardening, and data-rights dashboard with verifiable erasure receipts and forensic incident guidance.",
    "members": [
        "Mohammad Aman Tanwar",
        "Tanmay Deb",
        "Raunak Manish Pujari",
        "S. Shivanee",
    ],
}

# Phase 1 Commitment Table (F1-F6) mapped to Phase 2 live implementation & Scope Lock decisions
SCOPE_LOCK_COMMITMENTS = [
    {
        "id": "F1",
        "feature": "Purpose choices",
        "priority": "Must",
        "phase1_plan": "Grant and withdraw separately (no bundled consent)",
        "phase2_built": "7 unbundled field-to-purpose toggles (optional default withdrawn; core required locked; guardian verification API for minors)",
        "status": "Delivered",
    },
    {
        "id": "F2",
        "feature": "Action check",
        "priority": "Must",
        "phase1_plan": "Withdraw; related app action blocked",
        "phase2_built": "HTTP reverse proxy blocks POST /api/marketing/send/<id> (403, zero app.log write), blocks minors without guardian approval, allowlist-masks marketing reads",
        "status": "Delivered",
    },
    {
        "id": "F3",
        "feature": "Mapped erasure",
        "priority": "Must",
        "phase1_plan": "Erase across 2 mapped stores; links valid",
        "phase2_built": "Upgraded from 2 simulated stores to all 10 real seed_app targets (SQLite x4, logs x2, JSON x4) + multi-format phones + per-layer error/INCOMPLETE handling + PRAGMA foreign_key_check",
        "status": "Exceeded",
    },
    {
        "id": "F4",
        "feature": "Receipt + log",
        "priority": "Must",
        "phase1_plan": "Receipt (no personal values!) and tamper-evident change history",
        "phase2_built": "Signed PII-free Erasure Receipt + COMPLETE/INCOMPLETE status + SHA-256 hash-chained & HMAC-SHA256 signed ledger with external signed checkpoint",
        "status": "Delivered",
    },
    {
        "id": "F5",
        "feature": "Incident view",
        "priority": "Must",
        "phase1_plan": "Draft from supplied incident event",
        "phase2_built": "Server-controlled bulk export blocking/monitoring + access.log burst detector + isolated simulated bursts + EN/KN/HI notices + printable Regulator Draft",
        "status": "Exceeded",
    },
    {
        "id": "F6",
        "feature": "Dashboard polish",
        "priority": "Should",
        "phase1_plan": "All views visible together",
        "phase2_built": "Unified 7-tab accessible dashboard (token auth, CSRF/Origin/Host guards, keyboard focus, ARIA tabs, skip link, assisted mode) + live Phase 1 E2 Target verifier",
        "status": "Delivered",
    },
]

STACK_DEVIATION_NOTE = (
    "Scope Lock Adaptation (Phase 1 H1 -> Phase 2): Phase 1 proposed a Node/Express adapter when the seed app "
    "schema was unknown. At Phase 2 reveal, seed_app/README.txt specified 'Python 3 only. No internet, no extra packages.' "
    "We adapted to a pure Python 3 stdlib HTTP reverse proxy + vanilla JS/HTML/CSS UI so ConsentLedger runs 100% offline "
    "with zero dependency installs while keeping seed_app/app.py completely unmodified."
)

# Unbundled field-to-purpose registry. Each entry is granted or withdrawn independently.
CONSENT_PURPOSES = [
    {
        "purpose_id": "phone_marketing",
        "field": "phone",
        "label": "Marketing SMS Offers",
        "description": "Use your mobile number to send festive discounts and promotional SMS messages.",
        "category": "marketing",
        "blocks_action": "POST /api/marketing/send/<id>",
        "legal_basis_note": "Explicit, revocable consent (unbundled; default withdrawn)",
        "required_for_core": False,
        "retention_days": 180,
    },
    {
        "purpose_id": "email_marketing",
        "field": "email",
        "label": "Promotional Emails",
        "description": "Use your email address for newsletters, new arrival alerts, and marketing segments.",
        "category": "marketing",
        "blocks_action": "GET /api/users/<id>?purpose=marketing (email masking)",
        "legal_basis_note": "Explicit, revocable consent (unbundled; default withdrawn)",
        "required_for_core": False,
        "retention_days": 180,
    },
    {
        "purpose_id": "analytics_profile",
        "field": "city, device, events",
        "label": "Usage Analytics & Telemetry",
        "description": "Record browsing events, device type, and city for product improvement metrics.",
        "category": "analytics",
        "blocks_action": "Analytics event attribution",
        "legal_basis_note": "Explicit, revocable consent (unbundled; default withdrawn)",
        "required_for_core": False,
        "retention_days": 90,
    },
    {
        "purpose_id": "phone_delivery",
        "field": "phone",
        "label": "Order Delivery Updates",
        "description": "Share your phone number with delivery coordination strictly for active shipments.",
        "category": "service",
        "blocks_action": "Delivery SMS coordination",
        "legal_basis_note": "Required for active order fulfillment (cannot withdraw; erase data instead)",
        "required_for_core": True,
        "retention_days": 365,
    },
    {
        "purpose_id": "email_service",
        "field": "email",
        "label": "Order Receipts & Support",
        "description": "Send invoices, refund updates, and respond to support tickets you open.",
        "category": "service",
        "blocks_action": "Support replies & receipt emails",
        "legal_basis_note": "Required for order invoices & support (cannot withdraw; erase data instead)",
        "required_for_core": True,
        "retention_days": 365,
    },
    {
        "purpose_id": "address_shipping",
        "field": "address",
        "label": "Order Shipping Address",
        "description": "Store your street address and pincode solely to ship placed orders.",
        "category": "service",
        "blocks_action": "Physical order dispatch (always hidden from marketing)",
        "legal_basis_note": "Required for physical order dispatch (cannot withdraw; erase data instead)",
        "required_for_core": True,
        "retention_days": 365,
    },
    {
        "purpose_id": "dob_age_check",
        "field": "dob",
        "label": "Age Verification & Minor Safety",
        "description": "Check date of birth to flag accounts under 18 so marketing is blocked without guardian approval.",
        "category": "safety",
        "blocks_action": "Minor safety gating on promotional actions",
        "legal_basis_note": "Required safety verification check (always hidden from marketing)",
        "required_for_core": True,
        "retention_days": 365,
    },
]

PURPOSE_MAP = {p["purpose_id"]: p for p in CONSENT_PURPOSES}

# Retention policy defaults (all 8 evaluated live in governance/retention.py)
RETENTION_POLICIES = {
    "session_cache": {"label": "Session Cache", "days": 30, "advance_notice_days": 7},
    "marketing_list": {"label": "Marketing List", "days": 180, "advance_notice_days": 14},
    "analytics_events": {"label": "Analytics Event Logs", "days": 90, "advance_notice_days": 14},
    "app_log": {"label": "Application Flat Logs", "days": 180, "advance_notice_days": 14},
    "inactive_user_pii": {"label": "Inactive User Profile PII", "days": 365, "advance_notice_days": 30},
    "backup_archive": {"label": "Local JSON Backup", "days": 365, "advance_notice_days": 30},
    "exports_archive": {"label": "Orders Export Archive", "days": 365, "advance_notice_days": 30},
    "orders_non_personal": {"label": "Order Accounting Ledger (Non-PII)", "days": 2555, "advance_notice_days": 30},
}

# Breach detection & incident response thresholds
BREACH_BULK_EXPORT_ROW_THRESHOLD = 25
BREACH_ENUM_WINDOW_MINUTES = 10
BREACH_ENUM_UNIQUE_USERS_THRESHOLD = 15
BREACH_OFF_HOURS_START = 22  # 22:00
BREACH_OFF_HOURS_END = 6     # 06:00
CERT_IN_REPORTING_HOURS = 6  # India CERT-In cyber incident reporting window (guidance reference)
VALID_EXPORT_TABLES = ("users", "orders", "tickets")
PROXY_EVENT_MAX_ROWS = 500

# Table field sensitivity classification for breach scoping
TABLE_FIELDS = {
    "users": ["id", "name", "email", "phone", "dob", "city", "pincode", "address", "created_at"],
    "orders": ["id", "user_id", "item", "amount", "status", "ship_address", "ship_phone", "created_at"],
    "tickets": ["id", "user_id", "subject", "message", "created_at"],
    "marketing_list": ["email", "name", "phone", "segment"],
}

SENSITIVE_PII_FIELDS = {"name", "email", "phone", "dob", "address", "ship_address", "ship_phone", "message"}

# Mandatory honesty & guidance notices (never claim legal compliance!)
GUIDANCE_DISCLAIMER = (
    "GUIDANCE ONLY — This output is operational governance guidance generated from local system "
    "signals. It is NOT legal advice, and this system never claims an organisation is 'legally compliant'."
)

SCOPE_LIMITATIONS = [
    "Third-party copies: Data already transmitted to external SMS/email gateways, couriers, payment processors, or ad networks cannot be erased by this engine.",
    "Direct database bypass: Queries or exports run directly against shop.db or filesystem files outside the governance proxy bypass consent gating and live breach blocking. (When launched via run.py, seed_app port 8000 is wrapped to bind loopback 127.0.0.1 only.)",
    "Immutable/offline backups: External snapshots, cloud buckets, printed shipping labels, and staff downloads saved outside the mounted seed_app paths are outside visibility.",
    "Audit log preservation: Security access logs (logs/access.log) are retained intact (unredacted) for incident forensics rather than deleted.",
    "Free-text sensitivity: Rule-based PII scanning detects structured formats (phone variants, email, name, address) and word-boundary health/family phrases; arbitrary sensitive details in free-text tickets are flagged for human review rather than assumed exhaustively redacted.",
    "Local cryptographic key & token: HMAC signing key (governance_state/hmac.key), ledger checkpoint (ledger_head.json), and admin token (admin.token) live beside governance.db — anyone with local disk access can read them and re-sign rows. Production deployments require an HSM/KMS and external WORM log sink.",
    "No TLS or SSO in offline demo: Local HTTP prototype uses a shared admin token (cookie/X-Gov-Token) rather than TLS 1.3, OAuth2/OIDC, or per-user RBAC. Seed app itself has no authentication.",
    "Synthetic data only: All records, identities, phone numbers, and emails in this prototype are synthetic. Regulator drafts require human legal review before any real submission.",
]
