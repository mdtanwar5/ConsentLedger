"""Drop-in HTTP reverse proxy middleware + Governance Engine API + Dashboard server.

Sits in front of the UNMODIFIED seed_app/app.py (default http://127.0.0.1:8000):
  - Dashboard & Governance API: http://127.0.0.1:8080/ (default loopback-only)
  - Proxied Seed App API:       http://127.0.0.1:8080/api/...

Zero external dependencies (Python 3 standard library only).
"""
import gzip
import hmac
import html
import http.client
import http.cookies
import json
import mimetypes
import os
import re
import socket
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import breach, config, consent, e2_verifier, ledger, lineage, retention, security, snapshot

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_COOKIE_NAME = "gov_token"


def _sanitize_actor(raw: str | None, default: str = "admin_session") -> str:
    val = re.sub(r"[^A-Za-z0-9_.-]", "_", str(raw or "").strip())[:64]
    return val or default


def _is_valid_id(val: str | None) -> bool:
    return bool(val and _SAFE_ID_RE.match(val))


def _safe_json_loads(raw: bytes, default):
    if not raw:
        return default
    try:
        return json.loads(raw.decode("utf-8"))
    except Exception:
        return default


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


def _allowed_hosts() -> set[str]:
    hosts = {"localhost", "127.0.0.1", "::1", "[::1]"}
    if config.PROXY_HOST and config.PROXY_HOST not in ("0.0.0.0", "::"):
        hosts.add(config.PROXY_HOST.lower())
    lan_ip = _detect_lan_ip()
    if lan_ip and config.PROXY_HOST in ("0.0.0.0", "::"):
        hosts.add(lan_ip.lower())
    elif lan_ip:
        # Also allow detected LAN IP only when explicitly listening beyond loopback
        pass
    for extra in config.ALLOWED_HOSTS_ENV.split(","):
        h = extra.strip().lower()
        if h:
            hosts.add(h)
    return hosts


def _extract_host_only(host_header: str) -> str:
    h = (host_header or "").strip().lower()
    if h.startswith("["):
        end = h.find("]")
        return h[: end + 1] if end != -1 else h
    return h.split(":", 1)[0]


def get_enforce_block() -> bool:
    """Server-side bulk-export enforcement mode stored in retention_state."""
    conn = ledger.get_gov_conn()
    try:
        row = conn.execute("SELECT value FROM retention_state WHERE key = 'enforce_block'").fetchone()
        return bool(row and str(row["value"]).lower() in ("1", "true", "yes"))
    finally:
        conn.close()


def set_enforce_block(enabled: bool, actor: str) -> dict:
    val = "true" if enabled else "false"
    conn = ledger.get_gov_conn()
    try:
        conn.execute(
            "INSERT INTO retention_state (key, value) VALUES ('enforce_block', ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (val,),
        )
        conn.commit()
    finally:
        conn.close()
    evt = ledger.append_event(
        event_type="setting_updated",
        actor=_sanitize_actor(actor),
        summary=f"Bulk export preventive block mode set to {'ENABLED (HTTP 403)' if enabled else 'DISABLED (Monitor HTTP 200)'}.",
        payload={"setting": "enforce_block", "enabled": bool(enabled)},
    )
    return {"ok": True, "enforce_block": bool(enabled), "ledger_seq": evt["seq"]}


def _record_proxy_event(method: str, path: str, actor: str, subject_id: str | None, status_code: int, decision: str, reason: str, rows_count: int = 0) -> None:
    conn = ledger.get_gov_conn()
    try:
        conn.execute(
            """
            INSERT INTO proxy_events (timestamp, method, path, actor, subject_id, status_code, decision, reason, rows_count)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (ledger.utc_now_iso(), method, path[:240], _sanitize_actor(actor), subject_id, status_code, decision, str(reason or "")[:300], rows_count),
        )
        conn.execute(
            "DELETE FROM proxy_events WHERE id NOT IN (SELECT id FROM proxy_events ORDER BY id DESC LIMIT ?)",
            (config.PROXY_EVENT_MAX_ROWS,),
        )
        conn.commit()
    finally:
        conn.close()


def _forward_to_seed_app(method: str, path_with_query: str, body: bytes = b"") -> tuple[int, bytes, str]:
    """Forward request to the unmodified seed_app/app.py."""
    conn = http.client.HTTPConnection(config.SEED_APP_HOST, config.SEED_APP_PORT, timeout=10)
    try:
        headers = {"Content-Length": str(len(body))} if body else {}
        conn.request(method, path_with_query, body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        ctype = resp.getheader("Content-Type", "application/json")
        return resp.status, raw, ctype
    finally:
        conn.close()


def _render_certificate_html(cert: dict) -> str:
    s = cert["summary"]
    rows_html = ""
    for a in s["layer_actions"]:
        erased = html.escape(", ".join(a.get("fields_erased", [])) or "—")
        kept = html.escape(", ".join(a.get("kept_intact", [])) or "—")
        rows_html += (
            f"<tr><td><strong>{html.escape(a['layer'])}</strong></td>"
            f"<td><code>{html.escape(a['operation'])}</code></td>"
            f"<td style='text-align:center'>{a['records_affected']}</td>"
            f"<td>{erased}</td><td>{kept}</td></tr>"
        )
    lims = "".join(f"<li>{html.escape(x)}</li>" for x in s["limitations"])
    patterns = s.get("phone_format_patterns_matched", [])
    variants = html.escape(", ".join(patterns) if patterns else "None detected (already redacted or no phone stored)")
    v_status = s.get("verification_status", "COMPLETE")
    v_badge_style = "background:#dcfce7;color:#166534" if v_status == "COMPLETE" else "background:#fee2e2;color:#991b1b"
    inc_layers = s.get("incomplete_layers", [])
    incomplete_html = (
        f"<div style='background:#fee2e2;border:1px solid #dc2626;padding:10px 14px;border-radius:8px;margin-bottom:14px;font-size:13px'>"
        f"<strong>INCOMPLETE ERASURE — RETRY REQUIRED:</strong> Residual/error detected in: <code>{html.escape(', '.join(inc_layers))}</code>. "
        f"This receipt intentionally does NOT certify completion.</div>"
        if inc_layers else ""
    )
    fk_badge = "PASS — 0 broken foreign keys" if cert["fk_check_passed"] else "FAIL — Review required"
    fk_badge_style = "background:#dcfce7;color:#166534" if cert["fk_check_passed"] else "background:#fee2e2;color:#991b1b"
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Erasure Receipt {html.escape(cert['cert_id'])}</title>
<style>
body{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;max-width:920px;margin:28px auto;padding:0 24px;color:#0f172a;line-height:1.5}}
.banner{{background:#fef3c7;border:1px solid #f59e0b;padding:12px 16px;border-radius:8px;font-size:13px;margin-bottom:20px}}
.header{{display:flex;justify-content:space-between;align-items:flex-start;border-bottom:2px solid #0f172a;padding-bottom:14px;margin-bottom:20px}}
.badge{{display:inline-block;padding:4px 10px;border-radius:99px;font-size:12px;font-weight:700;margin-left:4px}}
.grid{{display:grid;grid-template-columns:repeat(2,1fr);gap:12px;margin-bottom:20px}}
.card{{background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:12px 14px}}
.label{{font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:#64748b;font-weight:600}}
table{{width:100%;border-collapse:collapse;font-size:13px;margin:12px 0 22px}}
th,td{{border:1px solid #e2e8f0;padding:8px 10px;text-align:left;vertical-align:top}}
th{{background:#f1f5f9}}
code{{font-size:12px;background:#f1f5f9;padding:1px 4px;border-radius:4px}}
.sig{{font-family:monospace;font-size:11px;word-break:break-all;background:#f1f5f9;padding:10px;border-radius:6px}}
@media print{{.no-print{{display:none}}}}
</style></head><body>
<div class="banner"><strong>{html.escape(config.GUIDANCE_DISCLAIMER)}</strong></div>
{incomplete_html}
<div class="header">
  <div><h1 style="margin:0;font-size:24px">Verifiable Erasure Receipt &amp; Certificate</h1>
  <p style="margin:4px 0 0;color:#475569">ConsentLedger · Team {html.escape(config.TEAM_META['team_name'])} ({html.escape(config.TEAM_META['team_id'])})</p></div>
  <div style="text-align:right"><div class="label">Receipt ID</div><div style="font-weight:700;font-size:15px">{html.escape(cert['cert_id'])}</div>
  <span class="badge" style="{v_badge_style}">{html.escape(v_status)}</span>
  <span class="badge" style="{fk_badge_style}">FK: {html.escape(fk_badge)}</span></div>
</div>
<div class="grid">
  <div class="card"><div class="label">Data Principal (Subject)</div><div><strong>{html.escape(cert['user_id'])}</strong> · Pseudonym token <code>{html.escape(s['pseudonym_token'])}</code></div></div>
  <div class="card"><div class="label">Issued At (UTC)</div><div>{html.escape(cert['issued_at'])} · Actor: {html.escape(cert['actor'])}</div></div>
  <div class="card"><div class="label">Reason / Mode</div><div>{html.escape(cert['reason'])} ({html.escape(cert['mode'])})</div></div>
  <div class="card"><div class="label">Records Cleaned / Residual</div><div><strong>{s['total_records_erased_or_anonymised']}</strong> cleaned · <strong>{s.get('residual_erasable_records', 0)}</strong> residual</div></div>
</div>
<p style="font-size:13px"><strong>Phone format patterns resolved (no personal values stored):</strong> {variants}<br>
<span style="color:#475569;font-size:12px">Privacy guarantee: Raw personal values (phone numbers, emails, names, street addresses) are intentionally omitted from this receipt.</span></p>
<h2 style="font-size:16px">Layer-by-Layer Action Proof</h2>
<table><thead><tr><th>Storage Layer</th><th>Operation</th><th>Count</th><th>Fields Erased / Redacted</th><th>Kept Intact (Non-PII / Integrity)</th></tr></thead>
<tbody>{rows_html}</tbody></table>
<h2 style="font-size:16px">Cryptographic Anchor</h2>
<div class="sig">Ledger Seq: #{cert['ledger_seq']}<br>Ledger Entry Hash (SHA-256): {html.escape(cert['ledger_hash'])}<br>Certificate Signature (HMAC-SHA256): {html.escape(cert['hmac_sig'])}</div>
<h2 style="font-size:16px;margin-top:22px">Honest Scope &amp; Limitations (What This Tool Cannot Cover)</h2>
<ul style="font-size:13px;color:#334155">{lims}</ul>
<p class="no-print" style="margin-top:20px;font-size:12px;color:#475569">Use your browser's Print command (<code>Ctrl+P</code> / <code>Cmd+P</code>) to print or save this receipt as PDF.</p>
</body></html>"""


def _render_regulator_report_html(inc: dict) -> str:
    d = inc["regulator_draft"]
    si = d["scope_and_impact"]
    containment = "".join(f"<li>{html.escape(x)}</li>" for x in d["immediate_containment_actions"])
    next_steps = "".join(f"<li>{html.escape(x)}</li>" for x in d["recommended_next_steps"])
    lims = "".join(f"<li>{html.escape(x)}</li>" for x in d["honest_scope_limitations"])
    sim_banner = (
        "<div class='banner' style='background:#fef3c7;border-color:#d97706'><strong>SIMULATED DRILL — NOT A REAL INCIDENT.</strong> "
        "This event was triggered in simulation mode without modifying <code>logs/access.log</code>.</div>"
        if inc.get("simulated") else ""
    )
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Regulator Incident Report Draft {html.escape(inc['incident_id'])}</title>
<style>
body{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;max-width:920px;margin:28px auto;padding:0 24px;color:#0f172a;line-height:1.5}}
.banner{{background:#fee2e2;border:1px solid #dc2626;padding:12px 16px;border-radius:8px;font-size:13px;margin-bottom:20px}}
.grid{{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin:16px 0}}
.card{{background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:12px 14px}}
.label{{font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:#64748b;font-weight:600}}
h1{{margin:0 0 6px;font-size:22px}} h2{{font-size:16px;margin-top:22px;border-bottom:1px solid #e2e8f0;padding-bottom:4px}}
pre{{background:#f8fafc;border:1px solid #e2e8f0;padding:12px;border-radius:6px;white-space:pre-wrap;font-size:13px}}
@media print{{.no-print{{display:none}}}}
</style></head><body>
{sim_banner}
<div class="banner"><strong>{html.escape(d['status'])}</strong><br>{html.escape(d['disclaimer'])}</div>
<h1>{html.escape(d['document_type'])}</h1>
<p style="color:#475569;margin-top:0">ConsentLedger · Team {html.escape(config.TEAM_META['team_name'])} ({html.escape(config.TEAM_META['team_id'])}) · Incident ID: <strong>{html.escape(inc['incident_id'])}</strong> · Severity: <strong>{html.escape(inc['severity'])}</strong> · Detected: {html.escape(inc['detected_at'])}</p>
<div class="grid">
  <div class="card"><div class="label">Individuals Exposed</div><div style="font-size:24px;font-weight:700">{si['unique_individuals_affected']}</div></div>
  <div class="card"><div class="label">Minors (&lt;18) Affected</div><div style="font-size:24px;font-weight:700;color:#dc2626">{si['minors_affected_under_18']}</div></div>
  <div class="card"><div class="label">user_402 Exposed?</div><div style="font-size:24px;font-weight:700">{'YES' if si['judging_subject_user_402_exposed'] else 'NO'}</div></div>
</div>
<h2>1. Incident Summary</h2>
<p>{html.escape(d['summary_of_incident'])}</p>
<p><strong>Triggering Rule:</strong> {html.escape(d['triggering_rule'])}<br>
<strong>Exposed Personal Data Fields:</strong> {html.escape(', '.join(si['personal_data_fields_exposed']))}<br>
<strong>Ledger Anchor Sequence:</strong> #{inc['ledger_seq']}</p>
<h2>2. Immediate Containment Actions</h2><ul>{containment}</ul>
<h2>3. Recommended Next Steps</h2><ul>{next_steps}</ul>
<h2>4. Plain-Language Notice Draft (English)</h2>
<pre>{html.escape(inc['plain_alert']['en']['body'])}</pre>
<h2>5. Scope Limitations</h2><ul>{lims}</ul>
<p class="no-print" style="margin-top:20px;font-size:12px;color:#475569">Use your browser's Print command (<code>Ctrl+P</code> / <code>Cmd+P</code>) to print or save this draft report as PDF.</p>
</body></html>"""


class GovernanceHandler(BaseHTTPRequestHandler):
    def _is_loopback_client(self) -> bool:
        addr = (self.client_address[0] if self.client_address else "")
        return addr in ("127.0.0.1", "::1", "::ffff:127.0.0.1")

    def _check_host(self) -> bool:
        host_hdr = self.headers.get("Host", "")
        if not host_hdr:
            return False
        host_only = _extract_host_only(host_hdr)
        return host_only in _allowed_hosts()

    def _check_origin(self) -> bool:
        origin = self.headers.get("Origin")
        if not origin:
            return True
        parsed_o = urllib.parse.urlparse(origin)
        host_hdr = (self.headers.get("Host") or "").strip().lower()
        return parsed_o.netloc.lower() == host_hdr

    def _get_supplied_token(self) -> str:
        hdr = (self.headers.get("X-Gov-Token") or "").strip()
        if hdr:
            return hdr
        cookie_hdr = self.headers.get("Cookie", "")
        if cookie_hdr:
            try:
                c = http.cookies.SimpleCookie()
                c.load(cookie_hdr)
                m = c.get(_COOKIE_NAME)
                if m:
                    return m.value.strip()
            except Exception:
                pass
        return ""

    def _is_authenticated(self) -> bool:
        supplied = self._get_supplied_token()
        if not supplied:
            return False
        expected = ledger.get_admin_token()
        return hmac.compare_digest(
            supplied.encode("utf-8", errors="surrogateescape"),
            expected.encode("utf-8"),
        )

    def _require_auth(self) -> bool:
        if self._is_authenticated():
            return True
        self._send_json(401, {
            "error": "Authentication required. Provide X-Gov-Token header or sign in via the dashboard.",
            "auth_required": True,
        })
        return False

    def _resolve_actor(self, body: dict, default_mode: str = "admin_session") -> tuple[str | None, str | None]:
        """Derive actor server-side; optional UI mode must be a valid string in ALLOWED_UI_ACTORS."""
        if "actor" not in body:
            return default_mode, None
        raw = body.get("actor")
        if not isinstance(raw, str):
            return None, "Field 'actor' must be a string."
        raw_clean = raw.strip()
        if not raw_clean:
            return None, "Field 'actor' must be a non-empty string."
        if raw_clean not in config.ALLOWED_UI_ACTORS:
            return None, f"Field 'actor' must be one of: {', '.join(config.ALLOWED_UI_ACTORS)}."
        return _sanitize_actor(raw_clean), None

    def _add_security_headers(self, no_store: bool = False) -> None:
        for k, v in security.HARDENING_HEADERS.items():
            self.send_header(k, v)
        if no_store:
            self.send_header("Cache-Control", "no-store, max-age=0")
            self.send_header("Pragma", "no-cache")

    def _maybe_gzip(self, raw: bytes, content_type: str) -> tuple[bytes, bool]:
        accept = self.headers.get("Accept-Encoding", "")
        if "gzip" in accept and len(raw) >= 1024 and content_type.startswith(("text/", "application/json", "application/javascript", "application/x-javascript")):
            return gzip.compress(raw, compresslevel=5), True
        return raw, False

    def _send_json(self, code: int, obj, extra_headers: dict | None = None, set_cookie: str | None = None) -> None:
        raw = json.dumps(obj, indent=1, ensure_ascii=False).encode("utf-8")
        raw, compressed = self._maybe_gzip(raw, "application/json")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        if compressed:
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Vary", "Accept-Encoding")
        self.send_header("X-Gov-Guidance-Only", "true")
        self._add_security_headers(no_store=True)
        if set_cookie:
            self.send_header("Set-Cookie", set_cookie)
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, str(v))
        self.end_headers()
        if not getattr(self, "_head_only", False):
            self.wfile.write(raw)

    def _send_html(self, code: int, html_text: str) -> None:
        raw = html_text.encode("utf-8")
        raw, compressed = self._maybe_gzip(raw, "text/html")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        if compressed:
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Vary", "Accept-Encoding")
        self.send_header("X-Gov-Guidance-Only", "true")
        self._add_security_headers(no_store=True)
        self.end_headers()
        if not getattr(self, "_head_only", False):
            self.wfile.write(raw)

    def _send_static(self, rel_path: str, set_auth_cookie: bool = False) -> None:
        decoded = urllib.parse.unquote(rel_path)
        static_root = os.path.abspath(config.STATIC_DIR)
        safe = os.path.normpath(decoded).lstrip("\\/")
        full = os.path.abspath(os.path.join(static_root, safe))
        if not full.startswith(static_root + os.sep) or not os.path.isfile(full):
            return self._send_json(404, {"error": "Static file not found"})
        ctype, _ = mimetypes.guess_type(full)
        ctype = ctype or "application/octet-stream"
        with open(full, "rb") as f:
            data = f.read()
        data, compressed = self._maybe_gzip(data, ctype)
        self.send_response(200)
        self.send_header("Content-Type", ctype + ("; charset=utf-8" if ctype.startswith(("text/", "application/javascript")) else ""))
        self.send_header("Cache-Control", "no-cache")
        if set_auth_cookie:
            tok = ledger.get_admin_token()
            self.send_header("Set-Cookie", f"{_COOKIE_NAME}={tok}; HttpOnly; SameSite=Strict; Path=/")
        if compressed:
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Vary", "Accept-Encoding")
        self._add_security_headers(no_store=False)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if not getattr(self, "_head_only", False):
            self.wfile.write(data)

    def _drain_body(self, length: int) -> None:
        remaining = min(max(length, 0), config.MAX_REQUEST_BODY_BYTES + 65536)
        while remaining > 0:
            chunk = self.rfile.read(min(remaining, 65536))
            if not chunk:
                break
            remaining -= len(chunk)

    def _read_json_body(self, require_json_ct: bool = True) -> tuple[dict | None, int | None, str | None]:
        if require_json_ct:
            ct = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
            if ct != "application/json":
                try:
                    raw_len = int(self.headers.get("Content-Length", "0") or "0")
                except (ValueError, TypeError):
                    raw_len = 0
                if raw_len > 0:
                    self._drain_body(raw_len)
                return None, 415, "Content-Type must be application/json."

        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
        except (ValueError, TypeError):
            return None, 400, "Invalid Content-Length header."

        if length < 0:
            return None, 400, "Invalid negative Content-Length."
        if length > config.MAX_REQUEST_BODY_BYTES:
            self._drain_body(length)
            self.close_connection = True
            return None, 413, f"Request body exceeds limit ({config.MAX_REQUEST_BODY_BYTES} bytes)."
        if length == 0:
            return {}, None, None

        raw = self.rfile.read(length)
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except Exception:
            return None, 400, "Malformed JSON body."
        if not isinstance(parsed, dict):
            return None, 400, "JSON body must be an object."
        return parsed, None, None

    def _handle_proxy_get(self, parsed: urllib.parse.ParseResult, parts: list[str]) -> None:
        actor = _sanitize_actor(self.headers.get("X-Actor-Id", "staff_demo"), default="staff_demo")
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

        # GET /api/admin/export?table=... -> canonical query + server-controlled block mode!
        if parts == ["api", "admin", "export"]:
            # Reject duplicate 'table' params or ANY extra query parameters (prevents query smuggling vs seed_app!)
            if set(qs.keys()) - {"table"} or len(qs.get("table", [])) > 1:
                _record_proxy_event("GET", parsed.path, actor, None, 400, "BLOCKED", "Query parameter smuggling / extra params rejected", 0)
                return self._send_json(400, {"error": "Export accepts at most one 'table' parameter and no extra parameters."})
            table = str(qs.get("table", ["users"])[0]).strip().lower()
            if table not in config.VALID_EXPORT_TABLES:
                _record_proxy_event("GET", parsed.path, actor, None, 400, "BLOCKED", f"Disallowed export table requested: {table[:32]}", 0)
                return self._send_json(400, {"error": "Invalid export table. Allowed: users, orders, tickets."})

            # Server-side enforcement setting; client header can only make it STRICTER, never looser!
            server_block = get_enforce_block()
            header_block = (self.headers.get("X-Gov-Enforce-Block", "").strip().lower() == "true")
            block_mode = server_block or header_block
            canonical_path = f"/api/admin/export?table={table}"

            if block_mode:
                scope = breach._scope_table_exposure(table)
                if breach.is_bulk_export_rows(scope["rows_count"]):
                    inc = breach.record_incident(
                        source="live_proxy_blocked",
                        rule_triggered=f"bulk_export_blocked (>={config.BREACH_BULK_EXPORT_ROW_THRESHOLD} rows)",
                        severity="CRITICAL" if scope["minors_count"] > 0 or scope["rows_count"] >= 100 else "HIGH",
                        actor=actor,
                        endpoint=f"GET {canonical_path}",
                        target_table=table,
                        scope=scope,
                    )
                    _record_proxy_event("GET", canonical_path, actor, None, 403, "BLOCKED", f"Bulk export blocked BEFORE upstream ({inc['incident_id']})", 0)
                    return self._send_json(403, {
                        "blocked": True,
                        "enforce_block_source": "server_setting" if server_block else "request_header",
                        "reason": f"Bulk export of '{table}' ({scope['rows_count']} rows) blocked BEFORE hitting upstream seed app.",
                        "incident_id": inc["incident_id"],
                        "disclaimer": config.GUIDANCE_DISCLAIMER,
                    }, extra_headers={"X-Gov-Breach-Incident": inc["incident_id"]})

            try:
                status, raw, ctype = _forward_to_seed_app("GET", canonical_path)
            except Exception as e:
                return self._send_json(502, {"error": f"Seed app unreachable at {config.SEED_APP_HOST}:{config.SEED_APP_PORT}: {e}"})
            if status == 200:
                rows = _safe_json_loads(raw, [])
                row_list = rows if isinstance(rows, list) else []
                inc = breach.evaluate_live_export(
                    actor=actor,
                    endpoint=f"GET {canonical_path}",
                    table=table,
                    rows_returned=row_list,
                )
                _record_proxy_event("GET", canonical_path, actor, None, 200, "FLAGGED_BREACH" if inc else "ALLOWED", f"Exported {len(row_list)} rows", len(row_list))
                extra = {"X-Gov-Breach-Incident": inc["incident_id"]} if inc else {}
                return self._send_json(200, rows, extra_headers=extra)
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self._add_security_headers(no_store=True)
            self.end_headers()
            self.wfile.write(raw)
            return

        # GET /api/users/<id> -> Canonical forwarding + most-restrictive role + allowlist masking
        if parts[:2] == ["api", "users"] and len(parts) == 3:
            uid = parts[2]
            if not _is_valid_id(uid):
                return self._send_json(400, {"error": "Invalid user ID format."})
            header_role = str(self.headers.get("X-Actor-Role", "")).strip().lower()
            query_purpose = str(qs.get("purpose", [""])[0]).strip().lower()
            # Most-restrictive wins: if EITHER header OR query indicates marketing, mask!
            if header_role == "marketing" or query_purpose == "marketing":
                effective_role = "marketing"
            else:
                effective_role = header_role or query_purpose or "staff"

            # Canonical path drops unknown query params before forwarding upstream
            canonical_path = f"/api/users/{uid}"
            try:
                status, raw, _ = _forward_to_seed_app("GET", canonical_path)
            except Exception as e:
                return self._send_json(502, {"error": f"Seed app unreachable: {e}"})
            if status == 200:
                obj = _safe_json_loads(raw, {})
                if isinstance(obj, dict) and obj:
                    obj, masked = consent.apply_user_read_minimization(obj, actor_role=effective_role)
                    _record_proxy_event("GET", canonical_path, actor, uid, 200, "MASKED" if masked else "ALLOWED", f"role={effective_role}, masked={masked}", 1)
                    extra = {"X-Gov-Masked-Fields": ",".join(masked)} if masked else {}
                    return self._send_json(200, obj, extra_headers=extra)
                return self._send_json(200, {})
            return self._send_json(status, {"error": "upstream error"})

        # GET /api/orders/<id> -> Canonical passthrough
        if parts[:2] == ["api", "orders"] and len(parts) == 3:
            uid = parts[2]
            if not _is_valid_id(uid):
                return self._send_json(400, {"error": "Invalid user ID format."})
            canonical_path = f"/api/orders/{uid}"
            try:
                status, raw, _ = _forward_to_seed_app("GET", canonical_path)
            except Exception as e:
                return self._send_json(502, {"error": f"Seed app unreachable: {e}"})
            obj = _safe_json_loads(raw, [])
            _record_proxy_event("GET", canonical_path, actor, uid, status, "ALLOWED", "Non-marketing order lookup", len(obj) if isinstance(obj, list) else 1)
            return self._send_json(status, obj)

        return self._send_json(404, {"error": "Unknown proxied endpoint"})

    def _handle_proxy_post(self, parsed: urllib.parse.ParseResult, parts: list[str]) -> None:
        actor = _sanitize_actor(self.headers.get("X-Actor-Id", "marketing_service"), default="marketing_service")
        if parts[:3] == ["api", "marketing", "send"] and len(parts) == 4:
            uid = parts[3]
            if not _is_valid_id(uid):
                return self._send_json(400, {"error": "Invalid user ID format."})
            # Check Origin & body cap if body present
            try:
                raw_len = int(self.headers.get("Content-Length", "0") or "0")
            except (ValueError, TypeError):
                raw_len = 0
            if raw_len > config.MAX_REQUEST_BODY_BYTES:
                self._drain_body(raw_len)
                self.close_connection = True
                return self._send_json(413, {"error": "Request body too large."})
            if raw_len > 0:
                ct = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
                if ct != "application/json":
                    self._drain_body(raw_len)
                    return self._send_json(415, {"error": "Content-Type must be application/json."})
                self._drain_body(raw_len)

            decision = consent.evaluate_marketing_send(uid)
            canonical_path = f"/api/marketing/send/{uid}"
            if not decision["allowed"]:
                evt = ledger.append_event(
                    event_type="action_blocked",
                    actor=actor,
                    subject_id=uid,
                    summary=f"BLOCKED POST {canonical_path} — {decision['reason']}",
                    payload={"endpoint": canonical_path, **decision},
                )
                _record_proxy_event("POST", canonical_path, actor, uid, decision["status_code"], "BLOCKED", decision["reason"], 0)
                return self._send_json(decision["status_code"], {
                    "blocked": True,
                    "endpoint": canonical_path,
                    "user_id": uid,
                    "purpose_id": decision["purpose_id"],
                    "reason": decision["reason"],
                    "ledger_seq": evt["seq"],
                    "ledger_hash": evt["entry_hash"],
                    "disclaimer": config.GUIDANCE_DISCLAIMER,
                })

            try:
                status, raw, _ = _forward_to_seed_app("POST", canonical_path)
            except Exception as e:
                return self._send_json(502, {"error": f"Seed app unreachable: {e}"})
            obj = _safe_json_loads(raw, {})
            src = decision.get("consent_source", "explicit")
            evt = ledger.append_event(
                event_type="action_allowed",
                actor=actor,
                subject_id=uid,
                summary=f"ALLOWED POST {canonical_path} — phone_marketing consent active ({src}).",
                payload={"endpoint": canonical_path, "consent_source": src, "upstream_status": status},
            )
            _record_proxy_event("POST", canonical_path, actor, uid, status, "ALLOWED", decision["reason"], 1)
            return self._send_json(status, {
                "blocked": False,
                "consent_source": src,
                "upstream_response": obj,
                "ledger_seq": evt["seq"],
                "ledger_hash": evt["entry_hash"],
                "disclaimer": config.GUIDANCE_DISCLAIMER,
            })

        return self._send_json(404, {"error": "Unknown proxied POST endpoint"})

    def do_HEAD(self) -> None:
        self._head_only = True
        try:
            if not self._check_host():
                return self._send_json(403, {"error": "Forbidden Host header."})
            parsed = urllib.parse.urlparse(self.path)
            parts = [p for p in parsed.path.strip("/").split("/") if p]
            # HEAD must NEVER trigger /api/* side effects or upstream calls!
            if parts and parts[0] == "api":
                return self._send_json(405, {"error": "Method HEAD not allowed on /api/* endpoints."}, extra_headers={"Allow": "GET, POST"})
            self._do_GET_inner(is_head=True)
        except Exception as exc:
            print(f"[HEAD error] {self.path}: {exc}")
            self._send_json(500, {"error": "Internal governance server error."})
        finally:
            self._head_only = False

    def do_GET(self) -> None:
        self._head_only = False
        try:
            if not self._check_host():
                return self._send_json(403, {"error": "Forbidden Host header."})
            self._do_GET_inner(is_head=False)
        except Exception as exc:
            print(f"[GET error] {self.path}: {exc}")
            self._send_json(500, {"error": "Internal governance server error."})

    def _safe_verify_chain(self) -> dict:
        try:
            return ledger.verify_chain()
        except Exception as exc:
            return {"valid": False, "total_entries": 0, "broken_entries": [], "error": str(exc), "algorithm": "error"}

    def _do_GET_inner(self, is_head: bool = False) -> None:
        parsed = urllib.parse.urlparse(self.path)
        parts = [p for p in parsed.path.strip("/").split("/") if p]
        qs = urllib.parse.parse_qs(parsed.query)

        if not parts:
            # Automatically set HttpOnly SameSite=Strict cookie when opened from loopback PC
            return self._send_static("index.html", set_auth_cookie=self._is_loopback_client() and not is_head)
        if parts == ["favicon.ico"]:
            self.send_response(204)
            self._add_security_headers(no_store=False)
            self.end_headers()
            return
        if parts[0] == "static":
            return self._send_static("/".join(parts[1:]))
        if parts[0] == "api":
            return self._handle_proxy_get(parsed, parts)

        if parts[0] == "gov":
            if parts == ["gov", "auth", "status"]:
                return self._send_json(200, {
                    "authenticated": self._is_authenticated(),
                    "is_loopback": self._is_loopback_client(),
                })
            if parts == ["gov", "overview"]:
                return self._send_json(200, {
                    "stats": consent.get_overview_stats(),
                    "chain": self._safe_verify_chain(),
                    "enforce_block": get_enforce_block(),
                    "judging_user_id": config.JUDGING_USER_ID,
                    "disclaimer": config.GUIDANCE_DISCLAIMER,
                    "limitations": config.SCOPE_LIMITATIONS,
                    "purposes_count": len(config.CONSENT_PURPOSES),
                    "retention_effective_date": retention.get_effective_date().isoformat(),
                    "team": config.TEAM_META,
                    "scope_lock_commitments": config.SCOPE_LOCK_COMMITMENTS,
                    "stack_deviation_note": config.STACK_DEVIATION_NOTE,
                    "security_headers": list(security.HARDENING_HEADERS.keys()),
                })
            if parts == ["gov", "settings"]:
                return self._send_json(200, {"enforce_block": get_enforce_block()})
            if parts == ["gov", "security", "posture"]:
                return self._send_json(200, security.get_security_posture(no_store_verified=True))
            if parts == ["gov", "ledger", "verify"]:
                return self._send_json(200, self._safe_verify_chain())

            # Sensitive GET endpoints require authentication!
            if parts == ["gov", "users"]:
                if not self._require_auth():
                    return
                q = qs.get("q", [""])[0]
                only_minors = qs.get("minors", ["0"])[0] in ("1", "true")
                return self._send_json(200, {"users": lineage.list_users_summary(search=q, only_minors=only_minors)})
            if parts[:2] == ["gov", "consent"] and len(parts) == 3:
                if not self._require_auth():
                    return
                res = consent.get_user_consents(parts[2])
                return self._send_json(200 if res["found"] else 404, res)
            if parts[:2] == ["gov", "lineage"] and len(parts) == 3:
                if not self._require_auth():
                    return
                res = lineage.scan_user_lineage(parts[2])
                return self._send_json(200 if res["found"] else 404, res)
            if parts == ["gov", "certificates"]:
                if not self._require_auth():
                    return
                return self._send_json(200, {"certificates": lineage.list_certificates(), "disclaimer": config.GUIDANCE_DISCLAIMER})
            if len(parts) == 3 and parts[:2] == ["gov", "certificates"]:
                if not self._require_auth():
                    return
                cert = lineage.get_certificate(parts[2])
                return self._send_json(200 if cert else 404, cert or {"error": "Certificate not found"})
            if len(parts) == 4 and parts[:2] == ["gov", "certificates"] and parts[3] == "print":
                if not self._require_auth():
                    return
                cert = lineage.get_certificate(parts[2])
                if not cert:
                    return self._send_json(404, {"error": "Certificate not found"})
                return self._send_html(200, _render_certificate_html(cert))
            if parts == ["gov", "retention"]:
                if not self._require_auth():
                    return
                return self._send_json(200, retention.get_retention_status())
            if parts == ["gov", "breaches"]:
                if not self._require_auth():
                    return
                return self._send_json(200, {"incidents": breach.list_incidents(), "disclaimer": config.GUIDANCE_DISCLAIMER})
            if len(parts) == 3 and parts[:2] == ["gov", "breaches"]:
                if not self._require_auth():
                    return
                inc = breach.get_incident(parts[2])
                return self._send_json(200 if inc else 404, inc or {"error": "Incident not found"})
            if len(parts) == 4 and parts[:2] == ["gov", "breaches"] and parts[3] == "report":
                if not self._require_auth():
                    return
                inc = breach.get_incident(parts[2])
                if not inc:
                    return self._send_json(404, {"error": "Incident not found"})
                return self._send_html(200, _render_regulator_report_html(inc))
            if parts == ["gov", "ledger"]:
                if not self._require_auth():
                    return
                try:
                    limit = int(qs.get("limit", ["120"])[0])
                except (ValueError, TypeError):
                    return self._send_json(400, {"error": "Invalid 'limit' query parameter; must be an integer."})
                et = qs.get("event_type", [None])[0] or None
                sid = qs.get("subject_id", [None])[0] or None
                return self._send_json(200, {
                    "entries": ledger.list_events(limit=limit, event_type=et, subject_id=sid),
                    "disclaimer": config.GUIDANCE_DISCLAIMER,
                })
            if parts == ["gov", "logs", "app-tail"]:
                if not self._require_auth():
                    return
                uid = qs.get("user_id", [""])[0]
                lines = []
                if os.path.exists(config.APP_LOG_PATH):
                    with open(config.APP_LOG_PATH, "r", encoding="utf-8", errors="replace") as f:
                        all_lines = f.readlines()
                    if uid:
                        pat = re.compile(r"\b" + re.escape(uid) + r"\b")
                        lines = [l.strip() for l in all_lines if pat.search(l)][-15:]
                    else:
                        lines = [l.strip() for l in all_lines[-20:]]
                return self._send_json(200, {"lines": lines})
            if parts == ["gov", "proxy-events"]:
                if not self._require_auth():
                    return
                conn = ledger.get_gov_conn()
                try:
                    rows = [dict(r) for r in conn.execute("SELECT * FROM proxy_events ORDER BY id DESC LIMIT 40").fetchall()]
                finally:
                    conn.close()
                return self._send_json(200, {"events": rows})

        return self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        self._head_only = False
        try:
            if not self._check_host():
                return self._send_json(403, {"error": "Forbidden Host header."})
            if not self._check_origin():
                return self._send_json(403, {"error": "Cross-origin POST rejected (Origin/Host mismatch)."})
            self._do_POST_inner()
        except Exception as exc:
            print(f"[POST error] {self.path}: {exc}")
            self._send_json(500, {"error": "Internal governance server error."})

    def _do_POST_inner(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        parts = [p for p in parsed.path.strip("/").split("/") if p]

        if parts and parts[0] == "api":
            return self._handle_proxy_post(parsed, parts)

        if not parts or parts[0] != "gov":
            return self._send_json(404, {"error": "Not found"})

        # Login & logout endpoints require JSON + Origin/Host checks (already enforced above)
        if parts == ["gov", "auth", "login"]:
            body, err_code, err_msg = self._read_json_body(require_json_ct=True)
            if err_code:
                return self._send_json(err_code, {"error": err_msg})
            supplied = body.get("token")
            if not isinstance(supplied, str) or not supplied.strip():
                return self._send_json(400, {"error": "Field 'token' must be a non-empty string."})
            expected = ledger.get_admin_token()
            if not hmac.compare_digest(supplied.strip().encode("utf-8", errors="surrogateescape"), expected.encode("utf-8")):
                return self._send_json(401, {"error": "Invalid admin token."})
            return self._send_json(
                200,
                {"ok": True, "authenticated": True},
                set_cookie=f"{_COOKIE_NAME}={expected}; HttpOnly; SameSite=Strict; Path=/",
            )

        if parts == ["gov", "auth", "logout"]:
            body, err_code, err_msg = self._read_json_body(require_json_ct=True)
            if err_code:
                return self._send_json(err_code, {"error": err_msg})
            return self._send_json(
                200,
                {"ok": True, "authenticated": False},
                set_cookie=f"{_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0",
            )

        # ALL other POST /gov/* require valid Content-Type: application/json AND admin token!
        body, err_code, err_msg = self._read_json_body(require_json_ct=True)
        if err_code:
            return self._send_json(err_code, {"error": err_msg})

        if not self._require_auth():
            return

        if parts == ["gov", "settings", "enforce-block"]:
            enabled = body.get("enabled")
            if not isinstance(enabled, bool):
                return self._send_json(400, {"error": "Field 'enabled' must be a boolean."})
            actor, a_err = self._resolve_actor(body, default_mode="privacy_officer")
            if a_err:
                return self._send_json(400, {"error": a_err})
            return self._send_json(200, set_enforce_block(enabled, actor=actor))

        if parts[:2] == ["gov", "consent"] and len(parts) == 3:
            purpose_id = body.get("purpose_id")
            status = body.get("status")
            if not isinstance(purpose_id, str) or not isinstance(status, str):
                return self._send_json(400, {"error": "Fields 'purpose_id' and 'status' must be strings."})
            actor, a_err = self._resolve_actor(body, default_mode="user_self_service")
            if a_err:
                return self._send_json(400, {"error": a_err})
            res = consent.set_consent(
                user_id=parts[2],
                purpose_id=purpose_id,
                status=status,
                actor=actor,
            )
            return self._send_json(200 if res["ok"] else res.get("status_code", 400), res)

        if parts[:2] == ["gov", "consent"] and len(parts) == 4 and parts[3] == "guardian":
            verified = body.get("verified")
            if not isinstance(verified, bool):
                return self._send_json(400, {"error": "Field 'verified' must be a boolean."})
            actor, a_err = self._resolve_actor(body, default_mode="privacy_officer")
            if a_err:
                return self._send_json(400, {"error": a_err})
            res = consent.set_guardian_verified(user_id=parts[2], verified=verified, actor=actor)
            return self._send_json(200 if res["ok"] else res.get("status_code", 400), res)

        if parts[:2] == ["gov", "erasure"] and len(parts) == 3:
            actor, a_err = self._resolve_actor(body, default_mode="privacy_officer")
            if a_err:
                return self._send_json(400, {"error": a_err})
            reason = body.get("reason", "on_demand_erasure")
            if not isinstance(reason, str):
                return self._send_json(400, {"error": "Field 'reason' must be a string."})
            sim_partial = body.get("simulate_partial_failure", False)
            if not isinstance(sim_partial, bool):
                return self._send_json(400, {"error": "Field 'simulate_partial_failure' must be a boolean."})
            res = lineage.erase_user_data(
                user_id=parts[2],
                actor=actor,
                reason=reason[:120],
                mode="on_demand",
                simulate_partial_failure=sim_partial,
            )
            code = 200 if res["ok"] else res.get("status_code", 404)
            return self._send_json(code, res)

        if parts == ["gov", "verify", "e2-targets"]:
            return self._send_json(200, e2_verifier.run_e2_suite())

        if parts == ["gov", "retention", "advance"]:
            days = body.get("days", 30)
            if isinstance(days, bool) or not isinstance(days, int):
                return self._send_json(400, {"error": "Invalid 'days' value; must be an integer."})
            actor, a_err = self._resolve_actor(body, default_mode="privacy_officer")
            if a_err:
                return self._send_json(400, {"error": a_err})
            return self._send_json(200, retention.advance_clock(days, actor=actor))

        if parts == ["gov", "retention", "scan"]:
            actor, a_err = self._resolve_actor(body, default_mode="privacy_officer")
            if a_err:
                return self._send_json(400, {"error": a_err})
            return self._send_json(200, retention.scan_and_queue_notices(actor=actor))

        if len(parts) == 4 and parts[:3] == ["gov", "retention", "execute"]:
            actor, a_err = self._resolve_actor(body, default_mode="privacy_officer")
            if a_err:
                return self._send_json(400, {"error": a_err})
            res = retention.execute_due_notice(parts[3], actor=actor)
            return self._send_json(200 if res["ok"] else res.get("status_code", 400), res)

        if parts == ["gov", "breaches", "scan"]:
            return self._send_json(200, breach.scan_access_log())

        if parts == ["gov", "breaches", "simulate-enumeration"]:
            return self._send_json(200, breach.simulate_enumeration_spike())

        if len(parts) == 4 and parts[:2] == ["gov", "breaches"] and parts[3] == "status":
            status = body.get("status")
            if not isinstance(status, str):
                return self._send_json(400, {"error": "Field 'status' must be a string."})
            actor, a_err = self._resolve_actor(body, default_mode="privacy_officer")
            if a_err:
                return self._send_json(400, {"error": a_err})
            res = breach.update_incident_status(parts[2], status, actor=actor)
            return self._send_json(200 if res["ok"] else res.get("status_code", 400), res)

        if parts == ["gov", "ledger", "tamper-test"]:
            raw_seq = body.get("seq")
            seq = None
            if raw_seq is not None:
                if isinstance(raw_seq, bool) or not isinstance(raw_seq, int):
                    return self._send_json(400, {"error": "Invalid 'seq'; must be an integer."})
                seq = raw_seq
            return self._send_json(200, ledger.simulate_tamper_check(seq))

        if parts == ["gov", "demo", "reset"]:
            actor, a_err = self._resolve_actor(body, default_mode="privacy_officer")
            if a_err:
                return self._send_json(400, {"error": a_err})
            res = snapshot.restore_snapshot(actor=actor)
            if res["ok"]:
                _run_post_bootstrap_scans()
            return self._send_json(200 if res["ok"] else 500, res)

        return self._send_json(404, {"error": "Not found"})

    def log_message(self, fmt: str, *args) -> None:
        pass


def _run_post_bootstrap_scans() -> None:
    """Shared initialization & demo-reset post-steps so state parity is exact."""
    consent.ensure_default_consents(config.JUDGING_USER_ID)
    breach.scan_access_log()
    retention.scan_and_queue_notices()


def bootstrap() -> None:
    """Initialize snapshot backup, governance DB, keys/token, ledger genesis & scans."""
    ledger.init_db()
    snapshot.ensure_snapshot()
    if not ledger.list_events(limit=1):
        ledger.append_event(
            event_type="engine_initialized",
            actor="system",
            subject_id=config.JUDGING_USER_ID,
            summary="ConsentLedger drop-in governance engine attached to seed_app (unmodified app.py).",
            payload={
                "seed_app_upstream": f"http://{config.SEED_APP_HOST}:{config.SEED_APP_PORT}",
                "proxy_host": config.PROXY_HOST,
                "proxy_port": config.PROXY_PORT,
                "judging_user": config.JUDGING_USER_ID,
                "disclaimer": config.GUIDANCE_DISCLAIMER,
            },
        )
    _run_post_bootstrap_scans()


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def serve() -> None:
    bootstrap()
    print(f"Admin token file:  {config.ADMIN_TOKEN_PATH}")
    print(f"Governance Engine & Dashboard running on http://{config.PROXY_HOST}:{config.PROXY_PORT}")
    print(f"Proxying unmodified seed_app on http://{config.SEED_APP_HOST}:{config.SEED_APP_PORT}")
    httpd = ReusableThreadingHTTPServer((config.PROXY_HOST, config.PROXY_PORT), GovernanceHandler)
    httpd.serve_forever()


if __name__ == "__main__":
    serve()
