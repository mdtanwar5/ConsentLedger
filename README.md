# ConsentLedger

**Drop-in privacy governance, cybersecurity hardening, and forensic incident dashboard with verifiable erasure receipts.**

Built by **Team CyberNex (`CB26-071`)** for **CodeBharat 2026 · Phase 2 · PS 6 (The Consent Paradox)**.

**Team Members:** Mohammad Aman Tanwar · Tanmay Deb · Raunak Manish Pujari · S. Shivanee

**Stack:** Python 3 standard library · Vanilla HTML/CSS/JS · SQLite (WAL) · 100% offline · Zero external packages · `seed_app/app.py` and `seed_app/seed.py` unmodified

> **Guidance Notice:** Every output produced by ConsentLedger is operational privacy & cybersecurity governance **guidance** generated from local signals on synthetic practice data. It is **not** legal advice and never claims an organisation is "legally compliant".

---

## Contents

- [Setup Instructions](#setup-instructions)
- [Updated System Architecture](#updated-system-architecture)
- [Cybersecurity & Forensic Perspective](#cybersecurity--forensic-perspective)
- [5-Minute Demo Walkthrough](#5-minute-demo-walkthrough)
- [Phase 1 → Phase 2 Scope Lock](#phase-1--phase-2-scope-lock)
- [Core Capabilities](#core-capabilities)
- [Desktop & Mobile UI Optimization](#desktop--mobile-ui-optimization)
- [API Reference](#api-reference)
- [Project Structure & Starter-Kit Integrity](#project-structure--starter-kit-integrity)
- [Troubleshooting](#troubleshooting)
- [Honest Scope & Limitations](#honest-scope--limitations)

---

## Setup Instructions

Requires **Python 3.10+** only — no virtual environment, no `pip install`, no Node.js, and no internet connection.

### 1. Check Python

**Windows (PowerShell):**
```powershell
python --version
```

**macOS / Linux:**
```bash
python3 --version
```

### 2. Run ConsentLedger (Single Command)

**Windows (PowerShell):**
```powershell
cd path\to\ps6_seed_app
python run.py
```

**macOS / Linux:**
```bash
cd path/to/ps6_seed_app
python3 run.py
```

`run.py` automatically:
1. Starts the unmodified `seed_app/app.py` via a loopback-only wrapper on `http://127.0.0.1:8000` (if not already running).
2. Creates a clean baseline snapshot in `governance_state/snapshot/` on first boot.
3. Initializes the SQLite governance store (`governance.db` with WAL mode & 30s busy timeout), generates a 256-bit local HMAC key (`hmac.key`), an external signed ledger checkpoint (`ledger_head.json`), and a 256-bit admin token (`admin.token`), and runs initial `access.log` and retention scans.
4. Starts ConsentLedger's hardened reverse proxy and responsive web dashboard on `http://127.0.0.1:8080` (loopback-only by default).

### 3. Open the App (Desktop & Mobile)

| Surface | URL |
|---|---|
| Dashboard & Governance API (this PC) | `http://127.0.0.1:8080/` (or `http://localhost:8080/` — auto-sets HttpOnly session cookie on loopback) |
| Mobile / LAN (opt-in only: set `GOV_PROXY_HOST=0.0.0.0`) | `http://<PC-LAN-IP>:8080/` (prompts for `governance_state/admin.token`) |
| Proxied Seed App API | `http://127.0.0.1:8080/api/...` |
| Security Posture JSON | `http://127.0.0.1:8080/gov/security/posture` |
| Unmodified Seed App Upstream (loopback-only via `run.py`) | `http://127.0.0.1:8000/` |

Default account pinned for judging: **`user_402` (Ananya Kulkarni)** — optional marketing purposes default **withdrawn** for all users; for `user_402` only, an explicit ledger-recorded `demo_fixture` grant enables the 200 → withdraw → 403 walkthrough.

> **LAN / Mobile note:** By default `GOV_PROXY_HOST=127.0.0.1` so the proxy is only reachable locally. To test from a phone on the same Wi-Fi, start with `GOV_PROXY_HOST=0.0.0.0` (a warning is printed) and sign in on mobile using the token in `governance_state/admin.token`.

### 4. Optional Environment Variables

| Variable | Default | Purpose |
|---|---|---|
| `SEED_APP_HOST` | `127.0.0.1` | Host where unmodified `seed_app/app.py` is wrapped to listen |
| `SEED_APP_PORT` | `8000` | Port for unmodified `seed_app/app.py` |
| `GOV_PROXY_HOST` | `127.0.0.1` | Bind interface for ConsentLedger proxy & UI (set `0.0.0.0` explicitly for LAN) |
| `GOV_PROXY_PORT` | `8080` | Port for ConsentLedger proxy & UI |
| `GOV_ALLOWED_HOSTS` | *(empty)* | Optional comma-separated extra `Host` header allowlist entries |

**PowerShell example (custom port):**
```powershell
$env:GOV_PROXY_PORT="9090"
python run.py
```

**Bash example (custom port):**
```bash
GOV_PROXY_PORT=9090 python3 run.py
```

### 5. Running from the Portable Package

Run `python make_package.py` to rebuild a clean `ConsentLedger_CyberNex_CB26-071.zip` (automatically excludes `governance_state/`, `__pycache__/`, `*.pyc`, `*.key`, `*.token`, `*.db-wal`, `*.db-shm`, and `access_simulated.log`). Extract to any folder with Python 3 and run `python run.py`. Fresh keys, token, and database are generated automatically on first boot.

---

## Updated System Architecture

ConsentLedger implements a **defense-in-depth reverse proxy architecture** in front of the intentionally insecure starter shopping app (`seed_app/app.py`). Every request traverses security hardening, input validation, policy enforcement, and tamper-evident audit sealing before reaching upstream data or storage.

```mermaid
flowchart LR
    Client["Desktop, Mobile & API Clients"] --> Edge["HTTP Security Layer (:8080)<br/>CSP (no unsafe-inline JS) · No-Store · Gzip<br/>ID/Table Allowlists · CRLF Filter · 5 MB Cap"]

    subgraph Engine["governance/ (Pure Python 3 Stdlib)"]
        Edge --> Gate["Consent Gate & Masking<br/>(consent.py)"]
        Edge --> Breach["Breach & Burst Monitor<br/>(breach.py)"]
        Edge --> Lineage["Locked Lineage & Erasure<br/>(lineage.py)"]
        Edge --> Ret["Retention Clock<br/>(retention.py)"]
        Edge --> Sec["Security Posture & STRIDE<br/>(security.py)"]
        Edge --> E2["Isolated 15-Check Verifier<br/>(e2_verifier.py)"]

        Gate --> Ledger["SHA-256 + HMAC-SHA256 Ledger<br/>(ledger.py · 256-bit key)"]
        Breach --> Ledger
        Lineage --> Ledger
        Ret --> Ledger
    end

    Gate -->|"Permitted requests only"| Seed["seed_app/app.py (:8000, unmodified)"]
    Breach -->|"Monitor (200) or Block (403 pre-upstream)"| Seed
    Lineage --> Stores["10 Real Data Targets<br/>shop.db · logs · exports · cache · backups · analytics"]
    Breach --> Stores
    Ledger --> State["governance_state/<br/>governance.db (WAL) · hmac.key · snapshot/"]
```

### Request Enforcement & Forensic Flow

```mermaid
sequenceDiagram
    participant U as Client / Browser
    participant P as ConsentLedger (:8080)
    participant L as Audit Ledger (SHA-256 + HMAC)
    participant S as seed_app (:8000, unmodified)

    U->>P: POST /api/marketing/send/user_402
    P->>P: Validate user_id, sanitize X-Actor-Id
    P->>P: Check consent + minor (<18) + tombstone
    alt Consent withdrawn / Minor / Erased
        P->>L: Append action_blocked (hash-chained + HMAC)
        P-->>U: 403 Forbidden (zero upstream call, zero app.log write)
    else Explicitly granted & adult & active
        P->>S: Forward POST /api/marketing/send/user_402
        S-->>P: 200 OK (app.log updated)
        P->>L: Append action_allowed (hash-chained + HMAC)
        P-->>U: 200 OK + guidance headers
    end
```

### Stack Adaptation Note (Phase 1 Section H1)

Phase 1 proposed a **Node/Express** adapter before the starter kit schema was revealed. When Phase 2 revealed `seed_app/README.txt` (`"Needs: Python 3 only. No internet, no extra packages."`), the implementation was adapted to a **pure Python 3 stdlib `ThreadingHTTPServer` reverse proxy (with `daemon_threads = True`, `allow_reuse_address = True`, and gzip static/JSON compression) + vanilla HTML/CSS/JS frontend**. This keeps execution 100% offline with zero installs while leaving `seed_app/app.py` and `seed_app/seed.py` completely untouched.

---

## Cybersecurity & Forensic Perspective

ConsentLedger treats privacy governance and cybersecurity as tightly coupled problems: **you cannot honor consent or erasure without integrity, access control, monitoring, and forensic chain of custody.**

### 1. Defense-in-Depth Hardening (`governance/server.py` + `governance/security.py`)

| Control | Implementation |
|---|---|
| **Authentication & CSRF Defense** | Random 256-bit `governance_state/admin.token` (`X-Gov-Token` or `HttpOnly; SameSite=Strict` cookie), `Content-Type: application/json` (`415`), `Origin`/`Host` validation (`403`), `Host` allowlist |
| **Strict Content Security Policy** | `script-src 'self'` with **zero** `'unsafe-inline'` scripts (all UI & printable reports use delegated listeners / zero inline JS) |
| **Browser Security Headers** | `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin` |
| **Sensitive Caching Protection** | `Cache-Control: no-store, max-age=0` on all `/gov/*` and `/api/*` responses |
| **Input & Query-Smuggling Defense** | Canonical query rebuilding on `/api/admin/export` & `/api/users/<id>` (rejects extra/duplicate `table` params), allowlisted export tables, regex-bounded IDs, `ESCAPE '\'` LIKE queries, server-derived actor allowlist, 5 MB body cap (`413`) |
| **Concurrency & Availability** | Thread locks on ledger writes, erasure, and demo reset (`_erasure_lock`), SQLite WAL mode + 30s `busy_timeout`, atomic file sync (no live `rmtree`), `app.log` concurrent-append preservation, bounded `proxy_events` (`500` rows) |
| **Reverse-Tabnabbing Prevention** | `rel="noopener noreferrer"` on every external/new-tab receipt, JSON, and draft report link |
| **Error Boundary Hygiene** | Top-level `try/except` in request handlers, safe byte-encoded `verify_chain()`, and per-layer lineage/erasure error isolation |

### 2. STRIDE Threat Model (Live in the **Security** Tab)

- **Spoofing** *(Partial)* — Admin token auth (`X-Gov-Token` / `HttpOnly; SameSite=Strict` cookie), CSRF Origin/Host/JSON checks, and server-derived actor allowlist; still uses a shared local token rather than per-user OAuth2/OIDC or mTLS.
- **Tampering** *(Partial)* — SHA-256 hash-chained `audit_ledger` + HMAC-SHA256 signatures + external signed checkpoint (`ledger_head.json`) catching tail truncation; key & checkpoint reside beside `governance.db` on disk.
- **Repudiation** *(Mitigated)* — Every governance mutation & proxied decision is sealed into `audit_ledger` with server-derived actor; `logs/access.log` preserved intact (unredacted) and simulations isolated to `access_simulated.log`.
- **Information Disclosure** *(Partial)* — Server-side `enforce_block` setting (client header can only make it stricter), allowlist marketing masking (`id`, `name`, plus consented `phone`/`email` only; `address`, `dob`, `pincode`, `city` always masked), PII-free receipts, `no-store` APIs; no TLS in offline HTTP demo.
- **Denial of Service** *(Mitigated)* — 5 MB body cap (`413`), thread locks, atomic file sync, SQLite WAL + busy timeout, bounded `proxy_events` table, and daemon threads.
- **Elevation of Privilege** *(Partial)* — Canonical query rebuilding, strict CSP, `html.escape()`, `X-Frame-Options: DENY`, admin token auth, Host/Origin/Content-Type checks, table allowlisting; upstream `seed_app` has no RBAC by starter-kit design.

### 3. OWASP API Security Top 10 & Regulatory Readiness

- **API1:2023 (BOLA):** *(Partial)* Admin token gates `/gov/*`; consent & minor-safety checks per `user_id`; word-boundary + `user=<id>` collision guards.
- **API3:2023 (BOPLA):** *(Enforced)* Most-restrictive role resolution (query OR header) + allowlist masking (`address`, `dob`, `pincode`, `city` always masked for marketing).
- **API4:2023 (Unrestricted Resource Consumption):** *(Enforced)* Server-controlled bulk export block/monitor (`>= 25` rows) + canonical query check + 5 MB body cap (`413`).
- **API8:2023 (Security Misconfiguration):** *(Partial)* Loopback default bind (`127.0.0.1`), strict CSP, Host/Origin/Content-Type CSRF checks, `no-store` API caching, `HEAD` blocked (`405`) on `/api/*`.
- **API9:2023 (Improper Inventory Management):** *(Enforced)* Live 10-target lineage scanner exposes hidden PII copies and reports corrupt files per-layer without aborting erasure.
- **A09:2021 (Logging & Monitoring Failures):** *(Enforced)* Hash-chained audit ledger with external signed checkpoint, isolated simulated bursts, **India DPDP Act 2023** breach draft fields, and **CERT-In 6-hour cyber incident reporting window** reference inside regulator drafts.

### 4. Digital Forensics Readiness

- **Evidence preservation:** `logs/access.log` is explicitly retained intact (unredacted) during user erasure; simulated lookup bursts write only to `logs/access_simulated.log` and are labeled `SIMULATED`.
- **Chain of custody:** Every event carries `prev_hash`, `entry_hash` (`SHA-256`), and `hmac_sig` (`HMAC-SHA256`), anchored to `governance_state/ledger_head.json` to detect tail truncation, verifiable offline via `GET /gov/ledger/verify`.
- **Zero-PII audit artifacts:** Erasure receipts contain only counts and phone format-pattern descriptors — safe to share with auditors without expanding the PII footprint.
- **Honest deployment warnings:** The **Security** tab actively probes live state (`SEC-01`..`SEC-07`), including whether port `8000` is reachable on a non-loopback interface (`SEC-05`), plain HTTP without TLS (`SEC-06`), and local disk key/token storage (`SEC-07`).

---

## 5-Minute Demo Walkthrough

All steps start with **`user_402` (Ananya Kulkarni)** selected in the account bar.

1. **Home** — Review the personal greeting, 4 quick-action tiles, KPI summary, live proxy activity table, and honest boundaries card. Note the **Verified** audit chain indicator in the top bar.
2. **Privacy** — Click **Send test SMS** (`200 OK`, line appended to `logs/app.log`). Click **Stop** on *Marketing SMS Offers*. Click **Send test SMS** again (`403 BLOCKED`, zero new line in `logs/app.log`). Click **Check marketing view** to verify field masking. Toggle **Under 18 only** in the account bar to test automatic minor safety blocking!
3. **Your data** — Inspect all **10 storage locations** (`24` erasable records across `9` active targets + `1` forensic exception in `logs/access.log`) and flagged sensitive free-text tickets.
   - Click **Test partial failure** to simulate a skipped backup file and generate an **`INCOMPLETE`** receipt.
   - Click **Finish cleaning** (or **Delete personal data**) to complete residual cleanup, verify `PRAGMA foreign_key_check` passes, and click **Open private receipt** (PII-free, safe under strict CSP).
   - Use **Jump +6 months** / **Jump +1 year** to preview the simulated retention expiry clock and advance notices.
4. **Alerts** — Try **Bulk export (users)** first in monitor mode (`200 FLAGGED_BREACH`), then toggle **Preventive block mode (403)** and run it again to block **before** `seed_app/app.py` executes! Run **Rapid lookup burst**, switch notices between **English**, **ಕನ್ನಡ (Kannada)**, and **हिन्दी (Hindi)**, and open the printable **Draft report**.
5. **Security** — Review live hardening checks (`SEC-01`..`SEC-07`), STRIDE threat model, OWASP API Top 10 mapping, forensic controls, and active HTTP security headers. Click **Export posture JSON** for the full machine-readable report.
6. **Activity** — Filter ledger events, click **Verify integrity** to validate the SHA-256 chain & HMAC-SHA256 signatures, and click **Test tamper check** for a non-destructive single-entry tamper simulation.
7. **About** — Review F1–F6 Phase 1 → Phase 2 deliverables, the updated defense-in-depth architecture diagram, and run **Run all 15 checks** (automated Phase 1 Section E2 verifier).
8. **Reset demo** (top bar) — Restores `seed_app` files from `governance_state/snapshot/` for repeat demos while preserving the audit ledger history with a `demo_reset` entry.

---

## Phase 1 → Phase 2 Scope Lock

| ID | Feature | Priority | Phase 1 Plan | Phase 2 Delivered | Status |
|---|---|---|---|---|---|
| **F1** | Purpose choices | Must | Grant and withdraw separately | 7 unbundled field-to-purpose switches, equal-ease Allow/Stop buttons, Staff-Assisted mode, and Under-18 account filter | Delivered |
| **F2** | Action check | Must | Withdraw; related action blocked | Reverse proxy blocks `POST /api/marketing/send/<id>` (`403`, zero `app.log` write), auto-blocks minors (<18), case-insensitive marketing read masking | Delivered |
| **F3** | Mapped erasure | Must | Erase across 2 mapped stores; links valid | All **10 real `seed_app` targets** (SQLite x4, logs x2, JSON x4), multi-format phone matching, duplicate-name collision isolation, thread-safe lock, `INCOMPLETE` partial-failure + retry, and `PRAGMA foreign_key_check` | Exceeded |
| **F4** | Receipt + log | Must | Receipt (no personal values) + change log | Signed PII-free erasure receipts, `COMPLETE` / `INCOMPLETE` status, SHA-256 hash-chained & 256-bit HMAC-SHA256 signed ledger | Delivered |
| **F5** | Incident view | Must | Draft from supplied incident event | Live bulk export detector + **pre-upstream 403 block toggle** + improved cluster-based enumeration detector + EN / KN / HI alerts + DPDP / CERT-In Regulator Draft | Exceeded |
| **F6** | Dashboard polish | Should | Views visible together | Unified **7-tab** responsive & accessible dashboard (strict CSP, ARIA tablist + arrow keys, hash routing) + **Cybersecurity Posture view** + live E2 verifier | Exceeded |

---

## Core Capabilities

### 1. Unbundled Consent & Minor Safety (`governance/consent.py`)

Seven independent field-to-purpose switches (no bundled "Agree to all"): `phone_marketing`, `email_marketing`, `analytics_profile`, `phone_delivery`, `email_service`, `address_shipping`, and `dob_age_check`. Accounts under 18 (**45 minors** in `shop.db`, reference date `2026-12-20`) and erased tombstone accounts are automatically blocked from marketing actions even if consent is toggled on.

### 2. Multi-Format Lineage & PII-Free Erasure (`governance/lineage.py`)

- Tracks mixed phone variants (`9999912402`, `+91 99999 12402`, `099999-12402`, `+91-9999912402`), email, name, address, phone search in the UI dropdown, plaintext `phone_hash_hint`, and sensitive free-text phrases in tickets (preserving `[SENSITIVE-CONTEXT-REDACTED]` across retries).
- Collision-safe matching (`user=<other_id>` log guard and `allow_non_unique=False` on `marketing_list`).
- Windows-safe atomic file replacement with retry backoff and `_erasure_lock` serialization.
- Retains `logs/access.log` as a documented forensic exception.
- Returns HTTP `409 Conflict` if erasing an already clean account.

### 3. Scheduled Retention Clock (`governance/retention.py`)

Simulates policy-driven expiry relative to `2026-12-20` (clamped `[0, 36500]` days) with advance notices across 8 data categories and accurate forward/rewind ledger logging.

### 4. Breach Detection & Multilingual Alerts (`governance/breach.py`)

- Bulk export rule (`>= 25` rows) supporting both **Monitor mode (`200 FLAGGED_BREACH`)** and **Preventive block mode (`403 BLOCKED` pre-upstream)**.
- Sliding-window enumeration detector (`>= 15` unique users / `10` min) with cluster-end deduplication so repeated bursts in the same hour are still caught.
- Timezone-aware UTC ±120s deduplication, off-hours severity escalation (`22:00–06:00`), CRLF-sanitized simulation input, EN / KN / HI plain-language notices, and printable DPDP Act 2023 + CERT-In 6-hour regulator draft.

### 5. Tamper-Evident Audit Ledger (`governance/ledger.py`)

SHA-256 hash chain + 256-bit HMAC-SHA256 signatures with thread-safe key generation (`chmod 0600` on POSIX), WAL mode, 30s `busy_timeout`, `try/finally` connection hygiene, and non-destructive tamper verification.

### 6. Automated Phase 1 E2 Verifier (`governance/e2_verifier.py`)

Runs **15 non-destructive checks** in isolated temporary fixtures (`Target 1`: `10/10` blocked/masked action probes, `Target 2`: `5/5` cross-store erasure, collision isolation, analytics scrubbing, and partial-failure retry cases).

---

## Desktop & Mobile UI Optimization

Built in pure CSS & vanilla JS (`governance/static/`) with zero external CDNs or web fonts:

- **Desktop (`> 960px`):** Sticky `66px` top bar with 7 compact tabs, live audit chain status chip, balanced 4-column quick-action grid, and full data tables.
- **Tablet (`961px–1120px`):** Automatic 2-column action grid and compact nav spacing so zero tabs wrap or overflow.
- **Mobile (`<= 960px` / `<= 640px` / `<= 390px` / `<= 340px`):** Fixed bottom tab bar with `env(safe-area-inset-bottom)` safe-area handling, compact 2×2 quick-action grid, full-width account selector with `16px` inputs to prevent iOS Safari auto-zoom, stacked mobile card tables (`mobile-cards` + `data-label`) on every table including Retention Notices, Affected Users, and Security tables, `40px+` tap targets, and fluid responsive SVG architecture diagram.
- **Performance & Accessibility:** Server-side **gzip compression** for JSON/HTML/CSS/JS payloads (`>= 1 KB`), always-changing glowing `<canvas>` background with frosted glass cards (keeping `.masthead` blur-free on mobile so the fixed bottom nav stays anchored), skip-to-content link, full ARIA `tablist` / `tabpanel` semantics with `ArrowLeft` / `ArrowRight` / `Home` / `End` keyboard switching, URL hash routing (`#security`, `#breach`, etc.), double-click button protection, and `prefers-reduced-motion` support.

---

## API Reference

### Proxied Seed App Endpoints (`/api/...`)

| Method | Path | Governance Behaviour |
|---|---|---|
| `GET` | `/api/users/<id>` | Validates ID; canonical forward (drops extra query params); most-restrictive role (query OR header); allowlist masking (`address`, `dob`, `pincode`, `city` always masked for marketing) |
| `GET` | `/api/orders/<id>` | Validates ID; canonical logged passthrough to unmodified upstream |
| `GET` | `/api/admin/export?table=users\|orders\|tickets` | Rejects duplicate/extra query params (`400`); server-controlled `enforce_block` (header can only make stricter); consistent `>= 25` rows threshold; `HEAD` returns `405` |
| `POST` | `/api/marketing/send/<id>` | Enforces `phone_marketing` consent, minor safety, and tombstone checks (`403` blocks upstream write) |

### Governance & Security Endpoints (`/gov/...`)

> All `POST /gov/*` (except `/gov/auth/login` & `logout`) and sensitive `GET /gov/*` endpoints require `X-Gov-Token` or the `HttpOnly; SameSite=Strict` cookie (auto-set on loopback `GET /`). All `POST /gov/*` require `Content-Type: application/json` (`415`) and matching `Origin` (`403`).

| Method | Path | Description |
|---|---|---|
| `GET` | `/gov/auth/status` | Check session authentication and loopback status |
| `POST` | `/gov/auth/login` | Exchange `admin.token` (`{token}`) for an `HttpOnly; SameSite=Strict` cookie |
| `POST` | `/gov/auth/logout` | Clear session cookie |
| `GET` | `/gov/settings` | Read server-side `enforce_block` setting |
| `POST` | `/gov/settings/enforce-block` | Persist server-side `enforce_block` (`{enabled: bool}`, ledger-logged) |
| `GET` | `/gov/overview` | Stats, resilient ledger chain health, `enforce_block`, team metadata, F1–F6 matrix |
| `GET` | `/gov/security/posture` | Live cybersecurity posture (`SEC-01`..`SEC-07`), STRIDE, OWASP API Top 10, headers |
| `GET` | `/gov/users?q=<query>&minors=0\|1` | Search accounts (escaped LIKE + normalized phone) with minor & erasure flags *(auth)* |
| `GET` | `/gov/consent/<user_id>` | Purpose states, `demo_fixture` / `explicit` source, guardian flag *(auth)* |
| `POST` | `/gov/consent/<user_id>` | Grant or withdraw an optional purpose (no-op unchanged; `409` on core required) *(auth)* |
| `POST` | `/gov/consent/<user_id>/guardian` | Set/revoke guardian approval for a minor account (`400` for adults) *(auth)* |
| `GET` | `/gov/lineage/<user_id>` | Live scan across all 10 targets with per-layer error isolation *(auth)* |
| `POST` | `/gov/erasure/<user_id>` | Thread-safe erasure (continues past corrupt layers, marks `INCOMPLETE`) *(auth)* |
| `GET` | `/gov/certificates` | List saved PII-free erasure certificates *(auth)* |
| `GET` | `/gov/certificates/<cert_id>` | Fetch single certificate JSON *(auth)* |
| `GET` | `/gov/certificates/<cert_id>/print` | Printable HTML erasure receipt (strict CSP safe) *(auth)* |
| `GET` | `/gov/retention` | Simulated clock, all **8 evaluated policies**, and all user inactivity notices *(auth)* |
| `POST` | `/gov/retention/advance` | Advance/rewind simulated clock (`days`, clamped `[0, 36500]`) *(auth)* |
| `POST` | `/gov/retention/scan` | Re-scan all non-erased users by `last_activity` and queue notices *(auth)* |
| `POST` | `/gov/retention/execute/<notice_id>` | Execute a **due** retention notice (`400` if not due yet) *(auth)* |
| `GET` | `/gov/breaches` | List detected security incidents (including `simulated` flag) *(auth)* |
| `GET` | `/gov/breaches/<incident_id>` | Fetch single incident JSON with EN/KN/HI alerts *(auth)* |
| `GET` | `/gov/breaches/<incident_id>/report` | Printable HTML Regulator Incident Report Draft *(auth)* |
| `POST` | `/gov/breaches/scan` | Re-scan `logs/access.log` (read-only, shared `>= 25` threshold) *(auth)* |
| `POST` | `/gov/breaches/simulate-enumeration` | Run isolated simulated burst (`access_simulated.log`; real log untouched) *(auth)* |
| `POST` | `/gov/breaches/<incident_id>/status` | Update incident status with server-derived actor *(auth)* |
| `GET` | `/gov/ledger?limit=120&event_type=&subject_id=` | Query hash-chained audit ledger entries *(auth)* |
| `GET` | `/gov/ledger/verify` | Verify SHA-256 chain, HMAC-SHA256 signatures, and external checkpoint |
| `POST` | `/gov/ledger/tamper-test` | Non-destructive tamper detection simulation *(auth)* |
| `GET` | `/gov/logs/app-tail?user_id=<id>` | Tail recent `logs/app.log` entries for proof *(auth)* |
| `GET` | `/gov/proxy-events` | Recent live proxy decisions (latest 40; capped at 500 stored) *(auth)* |
| `POST` | `/gov/verify/e2-targets` | Run the 15-check Phase 1 Section E2 suite *(auth)* |
| `POST` | `/gov/demo/reset` | Atomic snapshot restore (no live `rmtree`) + full bootstrap parity scans *(auth)* |

### Known Limitations

- **Local key, checkpoint & token storage:** `governance_state/hmac.key`, `ledger_head.json`, and `admin.token` live beside `governance.db` on disk; anyone with local disk access can read them and re-sign rows.
- **No TLS in offline demo:** Runs plain HTTP (loopback-only by default; terminate TLS 1.3 via reverse proxy before non-loopback production use).
- **Seed app has no RBAC:** `seed_app/app.py` itself has no authentication; protection relies on `run.py` wrapping port `8000` to `127.0.0.1` and routing traffic through ConsentLedger.
- **Access log retained unredacted:** `logs/access.log` is preserved intact for forensic accountability.

### Quick Verification Commands

```powershell
$tok = (Get-Content governance_state/admin.token).Trim()
$hdr = @{ "X-Gov-Token" = $tok; "Content-Type" = "application/json" }

# Run the 15-check Phase 1 E2 verifier
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8080/gov/verify/e2-targets -Headers $hdr -Body "{}"

# Enable server-side bulk export blocking (persisted)
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8080/gov/settings/enforce-block -Headers $hdr -Body '{"enabled":true}'

# Verify export is blocked WITHOUT any client header (returns HTTP 403)
curl.exe -i "http://127.0.0.1:8080/api/admin/export?table=users"

# Verify marketing-role allowlist masking (address, dob, pincode, city always masked)
curl.exe -i -H "X-Actor-Role: staff" "http://127.0.0.1:8080/api/users/user_402?purpose=marketing"
```

---

## Project Structure & Starter-Kit Integrity

```text
.
├── run.py                          # Single-command launcher (seed_app + ConsentLedger)
├── README.md                       # Setup, architecture, cybersecurity & API docs
├── governance/
│   ├── __init__.py
│   ├── config.py                   # Team meta, purposes, policies, thresholds
│   ├── server.py                   # Hardened ThreadingHTTPServer reverse proxy, gzip, CSP, API routes
│   ├── security.py                 # Live hardening checks, STRIDE, OWASP API Top 10, forensic posture
│   ├── consent.py                  # Unbundled purpose state, minor gating, read minimization
│   ├── lineage.py                  # Thread-safe 10-target scanner, tombstone erasure, receipts
│   ├── retention.py                # Simulated retention clock & advance notice queue
│   ├── breach.py                   # Bulk export & cluster burst detector, EN/KN/HI alerts, CERT-In ref
│   ├── ledger.py                   # SHA-256 hash chain + 256-bit HMAC-SHA256 signing & tamper test
│   ├── e2_verifier.py              # Isolated 15-check Phase 1 Section E2 test suite
│   ├── snapshot.py                 # Baseline snapshot backup & repeatable demo reset
│   └── static/
│       ├── index.html              # 7-tab accessible dashboard (zero inline JS)
│       ├── styles.css              # Responsive desktop/tablet/mobile stylesheet
│       └── app.js                  # Event-delegated, busy-guarded vanilla JS controller
├── seed_app/                       # Unmodified CodeBharat 2026 PS 6 starter kit
│   ├── app.py                      # Untouched (SHA-256 verified below)
│   ├── seed.py                     # Untouched (SHA-256 verified below)
│   ├── README.txt
│   ├── shop.db                     # 500 users (45 minors), 1,037 orders, 191 tickets, 361 marketing rows
│   ├── logs/                       # app.log, access.log
│   └── data/                       # analytics/ (11 files), backups/, cache/, exports/
└── governance_state/               # Created at runtime (governance.db, hmac.key, snapshot/)
```

### Starter-Kit Integrity Checksums

| File | Bytes | SHA-256 |
|---|---|---|
| `seed_app/app.py` | `2275` | `4d2e138f3db7a4ce809eb064cdaac0192f4f7a3db9578056157f48f5e7430a18` |
| `seed_app/seed.py` | `6303` | `c33ca2a966b90a054913b4bd1371cdc0439fffff8b916578e088de942a40ba3b` |

Verify locally in PowerShell:

```powershell
Get-FileHash seed_app/app.py, seed_app/seed.py -Algorithm SHA256
```

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| `python` not recognized on Windows | Try `py -3 run.py`, or reinstall Python 3 with **"Add Python to PATH"** checked. |
| Port `8080` or `8000` already in use | Set `$env:GOV_PROXY_PORT="9090"` (or `GOV_PROXY_PORT=9090` on Linux/macOS) before running `run.py`, or stop the previous process. |
| Phone on Wi-Fi cannot reach `:8080` | Confirm both devices share the same non-guest Wi-Fi and allow inbound TCP `8080` in your firewall. |
| `502 Seed app unreachable` | Check that `seed_app/app.py` started cleanly on `127.0.0.1:8000` or restart `python run.py`. |
| Want a fresh start after demoing | Click **Reset demo** in the top bar (preserves audit ledger chain with a `demo_reset` entry). |

---

## Honest Scope & Limitations

- **Third-party copies:** Data already transmitted to external SMS/email gateways, couriers, payment processors, or ad networks cannot be erased by this engine.
- **Direct database / port `8000` bypass:** Queries or exports run directly against `shop.db`, filesystem files, or `seed_app/app.py` (`:8000`, which binds `0.0.0.0` per unmodified starter-kit rules) bypass consent gating, security headers, and live breach blocking. Production must isolate upstream behind a private network/firewall.
- **No TLS or real IdP in offline demo:** Local prototype runs over HTTP with simulated `X-Actor-Id` headers. Production deployments require TLS 1.3 termination, OAuth2/OIDC or mTLS identity binding, and rate limiting.
- **Immutable / offline backups:** External snapshots, cloud buckets, printed shipping labels, and staff downloads saved outside `seed_app/` paths are outside visibility.
- **Audit log preservation:** Security access logs (`logs/access.log`) are retained in restricted form for forensic incident reconstruction rather than deleted.
- **Free-text sensitivity:** Rule-based scanning detects structured formats and known sensitive phrases; arbitrary sensitive details in free-text tickets are flagged for human review rather than assumed exhaustively redacted.
- **Local cryptographic key:** HMAC signing keys are stored locally in `governance_state/hmac.key` for prototype verification; production deployments require an HSM or KMS.
- **Synthetic data only:** All records, identities, phone numbers, and emails in this prototype are synthetic. Regulator drafts require human legal/DPO review before any real submission.
