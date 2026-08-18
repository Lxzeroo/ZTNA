"""
Admin portal, live metrics and alerting (Phase 2 -- GAP-04/05/06).

Until this pass every administrative action was a CLI
(tools/manage_devices.py, tools/revoke_token.py, ...) and the only
dashboard was a static HTML file regenerated on demand. This service is
the management plane: a small web portal whose actions call the SAME
module functions the CLIs wrap, sharing the state backend with the IdP,
Gateway and resources -- plus a derived metrics endpoint (JSON for the
portal, Prometheus text for scrapers) and heuristic alerting.

Security model, stated plainly:
  * Sessions are random 32-byte bearer tokens stored server-side in the
    state backend (namespace "admin_sessions", SHA-256 keys, TTL
    ZTNA_ADMIN_SESSION_TTL) -- revocable, no gateway interplay, nothing
    cryptographically minted that could be replayed elsewhere.
  * Login requires password + TOTP through the SAME pluggable auth
    backend the IdP uses (so ZTNA_AUTH_BACKEND=ldap works here too), plus
    role == "admin". The per-username rate limiter applies with the same
    lockout-before-credentials ordering as the IdP's login. One honest
    subtlety: under the default file backend each PROCESS keeps its own
    in-memory limiter, so portal failures and IdP failures count
    separately per process; under a shared backend (sqlite/redis) the
    lockout is genuinely shared across both.
  * Every /api route demands a valid session; portal actions are written
    to the hash-chained audit log as event="admin_action".
  * GET /metrics is deliberately UNAUTHENTICATED (Prometheus scrapers
    don't do interactive auth); the service binds to loopback by default
    exactly like the protected resources. Exposing it remotely without a
    reverse proxy is documented as a mistake.

The HTML UI is a single self-contained page: embedded CSS and a small
amount of vanilla JS polling /api/overview and /api/alerts -- no external
CDN, no framework, matching the repo's "everything else is hand-rolled"
stance.

Run:
    python -m admin.admin_server
"""
import hashlib
import os
import secrets
import sys
import threading
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common.http_utils import JSONRequestHandler, serve
from common.config import (ADMIN_HOST, ADMIN_PORT, ADMIN_BIND_HOST,
                           ADMIN_SESSION_TTL, ALERT_INTERVAL, CORRELATION_HEADER)
from common import obs, metrics, alerts, rate_limiter
from common.audit_log import log_event
from common.storage import get_backend
from common.totp import verify_totp

SESSION_NAMESPACE = "admin_sessions"


# ---------------------------------------------------------------------------
# Sessions -- server-side bearer tokens in the shared backend.
# ---------------------------------------------------------------------------

def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _purge_expired_sessions(backend) -> None:
    now = time.time()
    for key, session in backend.all(SESSION_NAMESPACE).items():
        if session.get("expires_at", 0) <= now:
            backend.delete(SESSION_NAMESPACE, key)


def _issue_session(username: str) -> str:
    backend = get_backend()
    _purge_expired_sessions(backend)
    token = secrets.token_hex(32)
    now = time.time()
    backend.set(SESSION_NAMESPACE, _hash_token(token), {
        "username": username,
        "created_at": now,
        "expires_at": now + ADMIN_SESSION_TTL,
    })
    return token


def _session_user(handler) -> str:
    """The username behind this request's Bearer token, or None."""
    auth = handler.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    token = auth[len("Bearer "):].strip()
    if not token:
        return None
    session = get_backend().get(SESSION_NAMESPACE, _hash_token(token))
    if not session or session.get("expires_at", 0) <= time.time():
        return None
    return session.get("username")


def _drop_session(handler) -> None:
    auth = handler.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        get_backend().delete(SESSION_NAMESPACE,
                             _hash_token(auth[len("Bearer "):].strip()))


def _admin_log(action, decision, username, **fields):
    log_event(event="admin_action", action=action, decision=decision,
              username=username, correlation_id=obs.get_correlation_id(), **fields)


# ---------------------------------------------------------------------------
# Handler
# ---------------------------------------------------------------------------

class AdminHandler(JSONRequestHandler):
    routes = {
        ("GET", "/"): "handle_index",
        ("POST", "/login"): "handle_login",
        ("POST", "/logout"): "handle_logout",
        ("GET", "/api/overview"): "handle_overview",
        ("GET", "/api/devices"): "handle_devices",
        ("POST", "/api/devices/approve"): "handle_device_approve",
        ("POST", "/api/devices/revoke"): "handle_device_revoke",
        ("GET", "/api/policies"): "handle_policies",
        ("POST", "/api/policies/reload"): "handle_policy_reload",
        ("GET", "/api/sessions"): "handle_sessions",
        ("POST", "/api/sessions/revoke"): "handle_session_revoke",
        ("GET", "/api/audit"): "handle_audit",
        ("GET", "/api/metrics"): "handle_metrics",
        ("GET", "/api/alerts"): "handle_alerts",
        ("POST", "/api/alerts/clear"): "handle_alerts_clear",
        ("GET", "/metrics"): "handle_metrics_prometheus",
    }

    def _send_json(self, status, payload):
        """HTML and raw-text responses ride through the same (status,
        payload) contract as JSON via sentinel keys, so _dispatch's error
        and correlation handling stays untouched."""
        if isinstance(payload, dict) and "_html" in payload:
            body = payload["_html"].encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header(CORRELATION_HEADER, obs.get_correlation_id())
            self.end_headers()
            self.wfile.write(body)
            return
        if isinstance(payload, dict) and "_text" in payload:
            body = payload["_text"].encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", payload.get("_content_type", "text/plain"))
            self.send_header("Content-Length", str(len(body)))
            self.send_header(CORRELATION_HEADER, obs.get_correlation_id())
            self.end_headers()
            self.wfile.write(body)
            return
        super()._send_json(status, payload)

    # --- page + auth ------------------------------------------------------

    def handle_overview(self, params, body):
        """One round-trip for the portal's poll: metrics, devices,
        policies, sessions and the audit tail in a single payload."""
        user = _session_user(self)
        if user is None:
            return 401, {"error": "session_required"}
        from common import token_store, revocation
        from idp import device_registry
        from pdp import policy_engine
        snap = metrics.snapshot()
        devices = sorted(device_registry.list_devices().values(),
                         key=lambda d: d.get("enrolled_at", 0))
        policies = {name: policy_engine.describe_policy(name)
                    for name in policy_engine.list_resources()}
        sessions = []
        for record in token_store.load_all():
            entry = dict(record)
            entry["revoked"] = revocation.is_revoked(record["jti"])
            sessions.append(entry)
        return 200, {
            "user": user,
            "metrics": snap,
            "devices": devices,
            "policies": policies,
            "sessions": sessions,
            "audit_events": list(reversed(metrics.audit_events()[-50:])),
        }

    def handle_index(self, params, body):
        return 200, {"_html": _ADMIN_HTML}

    def handle_login(self, params, body):
        username = body.get("username", "")
        password = body.get("password", "")
        otp = body.get("otp", "")

        # Lockout check BEFORE touching credentials -- same timing-leak
        # ordering as idp/idp_server.py::handle_login.
        locked, retry_after = rate_limiter.is_locked_out(username)
        if locked:
            _admin_log("portal_login", "deny", username, reason="account_locked")
            return 429, {"error": "account_locked",
                         "retry_after_seconds": round(retry_after, 1)}

        from idp.auth_backends import get_backend as get_auth_backend
        auth_backend = get_auth_backend()
        user = auth_backend.get_user(username)
        if not user or not auth_backend.verify_password(username, password):
            rate_limiter.record_failure(username)
            _admin_log("portal_login", "deny", username, reason="invalid_credentials")
            return 401, {"error": "invalid_credentials"}

        if not verify_totp(user["totp_secret"], otp):
            rate_limiter.record_failure(username)
            _admin_log("portal_login", "deny", username, reason="invalid_otp")
            return 401, {"error": "invalid_otp"}

        if user.get("role") != "admin":
            # Role check last: credential failures are uniformly 401; only a
            # fully-authenticated non-admin learns (correctly) that the door
            # exists but is not theirs.
            rate_limiter.record_success(username)
            _admin_log("portal_login", "deny", username, reason="not_admin")
            return 403, {"error": "not_admin"}

        rate_limiter.record_success(username)
        token = _issue_session(username)
        _admin_log("portal_login", "allow", username, reason="mfa_ok")
        return 200, {"token": token, "expires_in": ADMIN_SESSION_TTL,
                     "username": username}

    def handle_logout(self, params, body):
        _drop_session(self)
        return 200, {"status": "logged_out"}

    # --- devices ----------------------------------------------------------

    def handle_devices(self, params, body):
        user = _session_user(self)
        if user is None:
            return 401, {"error": "session_required"}
        from idp import device_registry
        from common import tpm_quote
        devices = []
        for device_id, record in sorted(device_registry.list_devices().items()):
            entry = dict(record)
            entry.pop("public_key_pem", None)  # bulky; not needed in a list view
            entry["boot_ref_age_seconds"] = tpm_quote.reference_age_seconds(device_id)
            devices.append(entry)
        return 200, {"devices": devices}

    def handle_device_approve(self, params, body):
        user = _session_user(self)
        if user is None:
            return 401, {"error": "session_required"}
        from idp import device_registry
        device_id = body.get("device_id", "")
        if not device_id:
            return 400, {"error": "device_id_required"}
        if not device_registry.get_device(device_id):
            return 404, {"error": "device_not_found"}
        device_registry.approve_device(device_id, approved_by=user)
        _admin_log("device_approve", "allow", user, device_id=device_id)
        return 200, {"status": "approved", "device_id": device_id}

    def handle_device_revoke(self, params, body):
        user = _session_user(self)
        if user is None:
            return 401, {"error": "session_required"}
        from idp import device_registry
        from common import token_store, revocation
        device_id = body.get("device_id", "")
        reason = body.get("reason", "")
        if not device_id:
            return 400, {"error": "device_id_required"}
        if not device_registry.get_device(device_id):
            return 404, {"error": "device_not_found"}

        device_registry.revoke_device(device_id, revoked_by=user, reason=reason)
        # Mirror tools/manage_devices.py::cmd_revoke: revoking a device
        # while leaving its live tokens usable is a trap -- sweep them too.
        swept = 0
        for record in token_store.load_all():
            if record.get("device_id") == device_id:
                revocation.revoke(record["jti"], record.get("exp"),
                                  reason=f"device_revoked:{device_id}")
                swept += 1
        _admin_log("device_revoke", "allow", user, device_id=device_id,
                   detail=reason, swept_tokens=swept)
        return 200, {"status": "revoked", "device_id": device_id,
                     "swept_tokens": swept}

    # --- policies ---------------------------------------------------------

    def handle_policies(self, params, body):
        user = _session_user(self)
        if user is None:
            return 401, {"error": "session_required"}
        from pdp import policy_engine
        return 200, {"policies": {
            name: policy_engine.describe_policy(name)
            for name in policy_engine.list_resources()}}

    def handle_policy_reload(self, params, body):
        user = _session_user(self)
        if user is None:
            return 401, {"error": "session_required"}
        from pdp import policy_engine
        policy_engine.reload_policies()
        _admin_log("policy_reload", "allow", user)
        # Honest note for the caller: this reloads THIS process's cache.
        # Gateways hold their own and pick the file up on restart.
        return 200, {"status": "reloaded", "resources": policy_engine.list_resources(),
                     "note": "reloads this process only; gateways reload on restart"}

    # --- sessions ---------------------------------------------------------

    def handle_sessions(self, params, body):
        user = _session_user(self)
        if user is None:
            return 401, {"error": "session_required"}
        from common import token_store, revocation
        sessions = []
        for record in token_store.load_all():
            entry = dict(record)
            entry["revoked"] = revocation.is_revoked(record["jti"])
            sessions.append(entry)
        return 200, {"sessions": sessions}

    def handle_session_revoke(self, params, body):
        user = _session_user(self)
        if user is None:
            return 401, {"error": "session_required"}
        from common import token_store, revocation
        jti = body.get("jti")
        username = body.get("username")
        revoked = []
        if jti:
            revocation.revoke(jti, reason=f"revoked_via_portal:{user}")
            revoked.append(jti)
        elif username:
            revoked = token_store.active_jtis_for_user(username)
            for active in revoked:
                revocation.revoke(active, reason=f"revoked_via_portal:{user}")
            # Also end the user's portal sessions: "log out everywhere"
            # means everywhere (partial GAP-15 -- see BUG_GAP_ROADMAP.md).
            backend = get_backend()
            for key, session in backend.all(SESSION_NAMESPACE).items():
                if session.get("username") == username:
                    backend.delete(SESSION_NAMESPACE, key)
        else:
            return 400, {"error": "jti_or_username_required"}
        _admin_log("session_revoke", "allow", user,
                   detail=f"jti={jti or '-'} username={username or '-'}")
        return 200, {"status": "revoked", "revoked_jtis": revoked}

    # --- audit ------------------------------------------------------------

    def handle_audit(self, params, body):
        user = _session_user(self)
        if user is None:
            return 401, {"error": "session_required"}
        # _dispatch strips the query string for routing, but self.path keeps
        # it -- parse it ourselves (documented http_utils behavior).
        query = {}
        if "?" in self.path:
            query = urllib.parse.parse_qs(self.path.split("?", 1)[1])
        try:
            limit = max(1, min(1000, int(query.get("limit", ["50"])[0])))
        except (ValueError, IndexError):
            limit = 50
        events = metrics.audit_events()
        tail = list(reversed(events[-limit:]))
        return 200, {"count": len(tail), "events": tail}

    # --- metrics + alerts -------------------------------------------------

    def handle_metrics(self, params, body):
        user = _session_user(self)
        if user is None:
            return 401, {"error": "session_required"}
        return 200, {"metrics": metrics.snapshot()}

    def handle_metrics_prometheus(self, params, body):
        # Deliberately unauthenticated: Prometheus scrapers do not do
        # interactive auth. Loopback-bound by default (ADMIN_BIND_HOST) --
        # see the module docstring before exposing it anywhere else.
        return 200, {"_text": metrics.render_prometheus(metrics.snapshot()),
                     "_content_type": "text/plain; version=0.0.4; charset=utf-8"}

    def handle_alerts(self, params, body):
        user = _session_user(self)
        if user is None:
            return 401, {"error": "session_required"}
        snap = metrics.snapshot()
        new = alerts.evaluate_alerts(snap)
        if new:
            alerts.record_alerts(new)
        return 200, {"alerts": alerts.open_alerts()}

    def handle_alerts_clear(self, params, body):
        user = _session_user(self)
        if user is None:
            return 401, {"error": "session_required"}
        cleared = alerts.clear_alerts()
        _admin_log("alerts_clear", "allow", user, detail=f"cleared={cleared}")
        return 200, {"status": "cleared", "cleared": cleared}


# ---------------------------------------------------------------------------
# Alert evaluation loop (background thread; on-demand evaluation happens on
# every /api/alerts call regardless).
# ---------------------------------------------------------------------------

def _alert_loop() -> None:
    while True:
        time.sleep(ALERT_INTERVAL)
        try:
            snap = metrics.snapshot()
            new = alerts.evaluate_alerts(snap)
            if new:
                alerts.record_alerts(new)
        except Exception as e:  # noqa: BLE001 - a broken eval must not kill the thread
            obs.error("admin", "alert_loop_error", detail=str(e))


# ---------------------------------------------------------------------------
# Single-file UI. No external CDN; user-controlled strings are rendered via
# textContent only (never innerHTML), so audit/device fields cannot inject
# markup.
# ---------------------------------------------------------------------------

_ADMIN_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PyZTNA Admin</title>
<style>
:root { --navy:#1a2b4c; --muted:#666; --ok:#1e7d34; --bad:#b23b3b; --bg:#f4f6f9; --card:#ffffff; --amber:#9a6b00; }
* { box-sizing: border-box; }
body { margin:0; font-family: "Segoe UI", system-ui, sans-serif; background:var(--bg); color:#222; }
header { background:var(--navy); color:#fff; padding:14px 22px; display:flex; justify-content:space-between; align-items:center; }
header h1 { margin:0; font-size:20px; }
header .sub { font-size:12px; opacity:.8; }
main { max-width:1100px; margin:18px auto; padding:0 16px; }
.card { background:var(--card); border-radius:8px; padding:14px 16px; margin-bottom:16px; box-shadow:0 1px 3px rgba(0,0,0,.08); }
.card h2 { margin:0 0 10px; font-size:15px; color:var(--navy); }
.cards { display:flex; flex-wrap:wrap; gap:10px; }
.cards .stat { flex:1 1 130px; background:var(--card); border-radius:8px; padding:10px 14px; box-shadow:0 1px 3px rgba(0,0,0,.08); }
.cards .stat .n { font-size:22px; font-weight:700; color:var(--navy); }
.cards .stat .l { font-size:12px; color:var(--muted); }
table { width:100%; border-collapse:collapse; font-size:13px; }
th, td { text-align:left; padding:6px 8px; border-bottom:1px solid #e3e7ee; }
th { color:var(--muted); font-weight:600; }
tr.ok td { background:#f2faf4; }
tr.bad td { background:#fdf2f2; }
button { background:var(--navy); color:#fff; border:0; border-radius:4px; padding:6px 12px; font-size:13px; cursor:pointer; }
button.danger { background:var(--bad); }
button:hover { opacity:.9; }
input { padding:7px 9px; border:1px solid #ccd2dd; border-radius:4px; font-size:13px; margin:3px 6px 3px 0; }
.alert { border-left:4px solid; padding:8px 12px; margin-bottom:8px; border-radius:0 6px 6px 0; }
.alert.warning { border-color:var(--amber); background:#fdf8ec; }
.alert.critical { border-color:var(--bad); background:#fdf2f2; }
.alert.error { border-color:#5c1a1a; background:#f6e8e8; }
.badge { font-size:11px; padding:2px 7px; border-radius:9px; color:#fff; }
.badge.approved { background:var(--ok); }
.badge.pending { background:var(--amber); }
.badge.revoked { background:var(--bad); }
.hidden { display:none; }
#login-error { color:var(--bad); font-size:13px; }
</style>
</head>
<body>
<header>
  <h1>PyZTNA Admin</h1>
  <span class="sub" id="status-line">not authenticated</span>
</header>
<main>
  <div class="card" id="login-card">
    <h2>Sign in (admin account, password + TOTP)</h2>
    <input id="login-user" placeholder="username">
    <input id="login-pass" type="password" placeholder="password">
    <input id="login-otp" placeholder="6-digit code">
    <button id="login-btn">Sign in</button>
    <span id="login-error"></span>
  </div>

  <div id="app" class="hidden">
    <div class="cards" id="stat-cards"></div>
    <div class="card" id="alerts-card"><h2>Alerts</h2>
      <div id="alerts-list"></div>
      <button class="danger" id="alerts-clear">Clear alerts</button>
    </div>
    <div class="card"><h2>Devices</h2><table id="devices-table"></table></div>
    <div class="card"><h2>Policies</h2><table id="policies-table"></table>
      <button id="policies-reload">Reload policies</button>
      <span id="policies-note" style="font-size:12px;color:var(--muted)"></span>
    </div>
    <div class="card"><h2>Sessions</h2><table id="sessions-table"></table></div>
    <div class="card"><h2>Recent audit</h2><table id="audit-table"></table></div>
  </div>
</main>
<script>
var TOKEN = sessionStorage.getItem("ztnaAdminToken") || "";

function api(method, path, body) {
  var headers = {};
  if (TOKEN) headers["Authorization"] = "Bearer " + TOKEN;
  var opts = { method: method, headers: headers };
  if (body) { opts.body = JSON.stringify(body); opts.headers["Content-Type"] = "application/json"; }
  return fetch(path, opts).then(function (r) {
    return r.json().then(function (data) { return { status: r.status, data: data }; });
  });
}

function setStatus(text) {
  document.getElementById("status-line").textContent = text;
}

function showApp(show) {
  document.getElementById("login-card").classList.toggle("hidden", show);
  document.getElementById("app").classList.toggle("hidden", !show);
}

function renderStats(m) {
  var s = m.metrics;
  var cards = [
    ["Devices", s.devices.total, "pending " + s.devices.pending + " / approved " + s.devices.approved + " / revoked " + s.devices.revoked],
    ["Active sessions", s.issued_tokens, "non-expired issued tokens"],
    ["Revocations", s.revocations, "entries in the revocation list"],
    ["Access (window)", s.counts.access_allow + " allow / " + s.counts.access_deny + " deny", s.access_attempts.deny_rate + " deny rate"],
    ["Logins (window)", s.login_attempts.total, s.login_attempts.failed + " failed"],
    ["Alerts open", s.alerts_open, ""]
  ];
  var wrap = document.getElementById("stat-cards");
  wrap.innerHTML = "";
  cards.forEach(function (c) {
    var div = document.createElement("div");
    div.className = "stat";
    var n = document.createElement("div"); n.className = "n"; n.textContent = c[1];
    var l = document.createElement("div"); l.className = "l"; l.textContent = c[0];
    var d = document.createElement("div"); d.className = "l"; d.textContent = c[2];
    div.appendChild(n); div.appendChild(l); div.appendChild(d);
    wrap.appendChild(div);
  });
}

function renderDevices(devices) {
  var table = document.getElementById("devices-table");
  table.innerHTML = "";
  var head = document.createElement("tr");
  ["Device ID", "Status", "Thumbprint", "Enrolled", "Boot ref", "Actions"].forEach(function (t) {
    var th = document.createElement("th"); th.textContent = t; head.appendChild(th);
  });
  table.appendChild(head);
  devices.forEach(function (d) {
    var tr = document.createElement("tr");
    var cells = [d.device_id, d.status, (d.thumbprint || "").slice(0, 16),
                 new Date((d.enrolled_at || 0) * 1000).toLocaleString(),
                 d.boot_ref_age_seconds === null ? "-" : Math.round(d.boot_ref_age_seconds / 86400) + "d"];
    cells.forEach(function (c) {
      var td = document.createElement("td"); td.textContent = c; tr.appendChild(td);
    });
    var td = document.createElement("td");
    if (d.status !== "approved") {
      var approve = document.createElement("button");
      approve.textContent = "Approve";
      approve.onclick = function () { act("POST", "/api/devices/approve", { device_id: d.device_id }); };
      td.appendChild(approve);
    }
    if (d.status !== "revoked") {
      var revoke = document.createElement("button");
      revoke.className = "danger";
      revoke.textContent = "Revoke";
      revoke.style.marginLeft = "6px";
      revoke.onclick = function () {
        var reason = prompt("Revocation reason:");
        if (reason !== null) act("POST", "/api/devices/revoke", { device_id: d.device_id, reason: reason });
      };
      td.appendChild(revoke);
    }
    tr.appendChild(td);
    table.appendChild(tr);
  });
}

function renderPolicies(policies) {
  var table = document.getElementById("policies-table");
  table.innerHTML = "";
  var head = document.createElement("tr");
  ["Resource", "Role >= ", "Trust >=", "Attestation", "mTLS", "Boot integrity", "Signed posture", "Step-up"].forEach(function (t) {
    var th = document.createElement("th"); th.textContent = t; head.appendChild(th);
  });
  table.appendChild(head);
  Object.keys(policies).sort().forEach(function (name) {
    var p = policies[name];
    var tr = document.createElement("tr");
    [name, p.min_role_level, p.min_device_trust, p.require_attestation, p.require_mtls,
     p.require_boot_integrity, p.require_signed_posture,
     p.max_auth_age_seconds ? p.max_auth_age_seconds + "s" : "-"].forEach(function (c) {
      var td = document.createElement("td"); td.textContent = c; tr.appendChild(td);
    });
    table.appendChild(tr);
  });
}

function renderSessions(sessions) {
  var table = document.getElementById("sessions-table");
  table.innerHTML = "";
  var head = document.createElement("tr");
  ["JTI", "Username", "Device", "Expires", "State", "Actions"].forEach(function (t) {
    var th = document.createElement("th"); th.textContent = t; head.appendChild(th);
  });
  table.appendChild(head);
  sessions.forEach(function (s) {
    var tr = document.createElement("tr");
    [s.jti.slice(0, 12), s.username, s.device_id || "-",
     new Date(s.exp * 1000).toLocaleTimeString(),
     s.revoked ? "revoked" : "live"].forEach(function (c) {
      var td = document.createElement("td"); td.textContent = c; tr.appendChild(td);
    });
    var td = document.createElement("td");
    if (!s.revoked) {
      var btn = document.createElement("button");
      btn.className = "danger";
      btn.textContent = "Revoke";
      btn.onclick = function () { act("POST", "/api/sessions/revoke", { jti: s.jti }); };
      td.appendChild(btn);
    }
    tr.appendChild(td);
    table.appendChild(tr);
  });
}

function renderAlerts(list) {
  var wrap = document.getElementById("alerts-list");
  wrap.innerHTML = "";
  if (!list.length) {
    var p = document.createElement("div"); p.textContent = "No open alerts."; wrap.appendChild(p);
    return;
  }
  list.forEach(function (a) {
    var div = document.createElement("div");
    div.className = "alert " + a.severity;
    var title = document.createElement("strong"); title.textContent = a.title;
    var detail = document.createElement("div"); detail.textContent = a.detail;
    var meta = document.createElement("div");
    meta.textContent = a.severity + " | raised " + new Date(a.raised_at * 1000).toLocaleTimeString();
    meta.style.fontSize = "11px"; meta.style.color = "var(--muted)";
    div.appendChild(title); div.appendChild(detail); div.appendChild(meta);
    wrap.appendChild(div);
  });
}

function renderAudit(events) {
  var table = document.getElementById("audit-table");
  table.innerHTML = "";
  var head = document.createElement("tr");
  ["Time", "Event", "User", "Resource", "Decision", "Reason"].forEach(function (t) {
    var th = document.createElement("th"); th.textContent = t; head.appendChild(th);
  });
  table.appendChild(head);
  events.forEach(function (e) {
    var tr = document.createElement("tr");
    tr.className = e.decision === "allow" ? "ok" : (e.decision === "deny" ? "bad" : "");
    [e.timestamp_iso, e.event, e.username || "-", e.resource || "-", e.decision, e.reason || "-"].forEach(function (c) {
      var td = document.createElement("td"); td.textContent = c; tr.appendChild(td);
    });
    table.appendChild(tr);
  });
}

function poll() {
  api("GET", "/api/overview").then(function (r) {
    if (r.status === 401) { showApp(false); setStatus("not authenticated"); return; }
    var o = r.data;
    setStatus("signed in as " + o.user + " | last poll " + new Date().toLocaleTimeString());
    showApp(true);
    renderStats(o);
    renderDevices(o.devices);
    renderPolicies(o.policies);
    renderSessions(o.sessions);
    renderAudit(o.audit_events);
  });
  api("GET", "/api/alerts").then(function (r) {
    if (r.status === 200) renderAlerts(r.data.alerts);
  });
}

function act(method, path, body) {
  api(method, path, body).then(function (r) {
    if (r.status === 401) { showApp(false); setStatus("session expired"); }
    poll();
  });
}

document.getElementById("login-btn").onclick = function () {
  var err = document.getElementById("login-error");
  err.textContent = "";
  api("POST", "/login", {
    username: document.getElementById("login-user").value,
    password: document.getElementById("login-pass").value,
    otp: document.getElementById("login-otp").value
  }).then(function (r) {
    if (r.status === 200) {
      TOKEN = r.data.token;
      sessionStorage.setItem("ztnaAdminToken", TOKEN);
      poll();
    } else {
      err.textContent = r.data.error || ("login failed (" + r.status + ")");
    }
  });
};

document.getElementById("alerts-clear").onclick = function () { act("POST", "/api/alerts/clear", {}); };
document.getElementById("policies-reload").onclick = function () {
  api("POST", "/api/policies/reload", {}).then(function (r) {
    document.getElementById("policies-note").textContent = r.data.note || "reloaded";
    poll();
  });
};

if (TOKEN) poll();
setInterval(poll, 4000);
</script>
</body>
</html>
"""


if __name__ == "__main__":
    if ALERT_INTERVAL > 0:
        threading.Thread(target=_alert_loop, daemon=True,
                         name="admin-alert-loop").start()
    serve(AdminHandler, ADMIN_BIND_HOST, ADMIN_PORT, use_tls=True,
          service_name="admin", cert_sans=[ADMIN_HOST])
