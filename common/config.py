"""
Central configuration for the PyZTNA project.

Everything that would normally live in environment variables / a secrets
manager is centralised here for a classroom-scale demo. In a production
deployment, keys/secrets must come from a secrets store and never be
committed -- see docs/HARDENING.md for what changed here versus the
original design (shared HS256 secret -> RS256 keypair, single self-signed
cert -> internal CA + mTLS, etc.).
"""
import json
import os

# --- Network ---
#
# Two distinct concepts, which only diverge once services are on separate
# machines (see docs/MULTI_HOST_LAB.md):
#
#   *_HOST       the address OTHER components dial to reach this service.
#                On a multi-host deployment this is the machine's real LAN
#                address, because that is what a remote caller must connect to.
#   *_BIND_HOST  the local interface the service listens on. Usually
#                "0.0.0.0" on a multi-host deployment so the service accepts
#                connections from other machines at all; defaults to the dial
#                address so the single-host demo is unchanged.
#
# Everything below defaults to loopback, so a fresh clone still runs entirely
# on one machine with no configuration.
IDP_HOST = os.environ.get("ZTNA_IDP_HOST", "127.0.0.1")
IDP_PORT = int(os.environ.get("ZTNA_IDP_PORT", "9000"))
IDP_BIND_HOST = os.environ.get("ZTNA_IDP_BIND_HOST", IDP_HOST)

GATEWAY_HOST = os.environ.get("ZTNA_GATEWAY_HOST", "127.0.0.1")
GATEWAY_PORT = int(os.environ.get("ZTNA_GATEWAY_PORT", "9200"))
GATEWAY_BIND_HOST = os.environ.get("ZTNA_GATEWAY_BIND_HOST", GATEWAY_HOST)

DOCS_APP_HOST = os.environ.get("ZTNA_DOCS_APP_HOST", "127.0.0.1")
DOCS_APP_PORT = int(os.environ.get("ZTNA_DOCS_APP_PORT", "9101"))
DOCS_APP_BIND_HOST = os.environ.get("ZTNA_DOCS_APP_BIND_HOST", DOCS_APP_HOST)

FINANCE_APP_HOST = os.environ.get("ZTNA_FINANCE_APP_HOST", "127.0.0.1")
FINANCE_APP_PORT = int(os.environ.get("ZTNA_FINANCE_APP_PORT", "9102"))
FINANCE_APP_BIND_HOST = os.environ.get("ZTNA_FINANCE_APP_BIND_HOST", FINANCE_APP_HOST)

# --- Admin portal (Phase 2: GAP-04/05/06) ---
# Loopback-bound by default like the protected resources -- it is the
# management plane, not something to expose casually. For remote admin,
# set ZTNA_ADMIN_BIND_HOST=0.0.0.0 AND put it behind a reverse proxy
# (deploy/README.md); /metrics is deliberately unauthenticated, so keep
# it loopback-only or proxy-restricted.
ADMIN_HOST = os.environ.get("ZTNA_ADMIN_HOST", "127.0.0.1")
ADMIN_PORT = int(os.environ.get("ZTNA_ADMIN_PORT", "9103"))
ADMIN_BIND_HOST = os.environ.get("ZTNA_ADMIN_BIND_HOST", ADMIN_HOST)

# Portal sessions are random bearer tokens stored server-side (namespace
# "admin_sessions"), so they are revocable and carry no gateway interplay.
ADMIN_SESSION_TTL = int(os.environ.get("ZTNA_ADMIN_SESSION_TTL", "900"))

# Metrics/alerts are DERIVED from the audit log + shared state backend in
# the admin process -- no per-request hooks anywhere. Windowed counters
# look back this far (seconds).
METRICS_WINDOW_SECONDS = int(os.environ.get("ZTNA_METRICS_WINDOW_SECONDS", "300"))

# Alert evaluation: background thread interval in the admin service
# (0 disables the thread; /api/alerts still evaluates on demand).
ALERT_INTERVAL = int(os.environ.get("ZTNA_ALERT_INTERVAL", "30"))
# An identical open alert (same rule + subject) is not re-raised within
# this many seconds of the previous one.
ALERT_COOLDOWN_SECONDS = int(os.environ.get("ZTNA_ALERT_COOLDOWN_SECONDS", "120"))
ACCESS_DENY_SPIKE_THRESHOLD = int(os.environ.get("ZTNA_ACCESS_DENY_SPIKE_THRESHOLD", "10"))
ACCESS_DENY_RATE_MIN_ATTEMPTS = int(os.environ.get("ZTNA_ACCESS_DENY_RATE_MIN_ATTEMPTS", "5"))
ACCESS_DENY_RATE_MAX = float(os.environ.get("ZTNA_ACCESS_DENY_RATE_MAX", "0.5"))
ATTESTATION_DENY_THRESHOLD = int(os.environ.get("ZTNA_ATTESTATION_DENY_THRESHOLD", "3"))

# Additional SubjectAltName entries to place on issued certificates, as a
# comma-separated list of hostnames and/or IP addresses. Required in a
# multi-host deployment: a certificate that only carries "localhost" and
# 127.0.0.1 will fail hostname verification when a remote caller dials the
# machine's real address. tools/provision_certs.py sets this for you.
CERT_EXTRA_SANS = [
    x.strip() for x in os.environ.get("ZTNA_CERT_SANS", "").split(",") if x.strip()
]

# Protected resources bind ONLY to loopback by default. In a multi-machine
# deployment, set the *_HOST / *_BIND_HOST variables above and add the
# firewall rules in docs/MULTI_HOST_LAB.md -- but network-level isolation is
# defense-in-depth, not the only control: docs-app/finance-app also require a
# TLS client certificate issued by the internal CA (mTLS), so a host that gets
# past the firewall still cannot complete a handshake without the Gateway's
# client cert. See docs/HARDENING.md.
RESOURCES = {
    "docs-app": {
        "host": DOCS_APP_HOST,
        "bind_host": DOCS_APP_BIND_HOST,
        "port": DOCS_APP_PORT,
        "sensitivity": "low",
        "min_role_level": 1,
        "min_device_trust": 50,
        "require_attestation": False,
        "require_mtls": True,
        "require_boot_integrity": False,
        "require_signed_posture": False,
    },
    "finance-app": {
        "host": FINANCE_APP_HOST,
        "bind_host": FINANCE_APP_BIND_HOST,
        "port": FINANCE_APP_PORT,
        "sensitivity": "high",
        "min_role_level": 3,
        "min_device_trust": 80,
        "require_attestation": True,
        "require_mtls": True,
        "require_boot_integrity": False,
        "require_signed_posture": False,
    },
}

# --- Identity ---
ROLE_LEVELS = {
    "intern": 1,
    "employee": 2,
    "finance_manager": 3,
    "admin": 4,
}

# Which IdP auth backend to use -- "local" (idp/users_db.py, default) or
# "ldap" (idp/auth_backends.py:LDAPAuthBackend -- scaffolded, requires the
# optional ldap3 package, and has NOT been exercised against a real
# directory server; see docs/HARDENING.md for honest scope).
AUTH_BACKEND = os.environ.get("ZTNA_AUTH_BACKEND", "local")

LDAP_SERVER = os.environ.get("ZTNA_LDAP_SERVER", "ldaps://dc.example.local")
LDAP_BASE_DN = os.environ.get("ZTNA_LDAP_BASE_DN", "dc=example,dc=local")
LDAP_USER_DN_TEMPLATE = os.environ.get(
    "ZTNA_LDAP_USER_DN_TEMPLATE", "cn={username},ou=Users,dc=example,dc=local"
)
LDAP_ROLE_ATTRIBUTE = os.environ.get("ZTNA_LDAP_ROLE_ATTRIBUTE", "memberOf")
# Map an LDAP group DN (or attribute value) to a PyZTNA role name. Adjust
# to match your directory's actual group structure before use.
LDAP_GROUP_ROLE_MAP = {
    "CN=ZTNA-Interns,OU=Groups,DC=example,DC=local": "intern",
    "CN=ZTNA-Employees,OU=Groups,DC=example,DC=local": "employee",
    "CN=ZTNA-FinanceManagers,OU=Groups,DC=example,DC=local": "finance_manager",
    "CN=ZTNA-Admins,OU=Groups,DC=example,DC=local": "admin",
}

# --- Tokens ---
# Deliberately short so the demo visibly shows continuous re-verification
# instead of "authenticate once, trust forever".
JWT_ALGORITHM = "RS256"
TOKEN_TTL_SECONDS = int(os.environ.get("ZTNA_TOKEN_TTL_SECONDS", "45"))

# --- Login rate limiting (this hardening revision) ---
LOGIN_MAX_ATTEMPTS = int(os.environ.get("ZTNA_LOGIN_MAX_ATTEMPTS", "5"))
LOGIN_WINDOW_SECONDS = int(os.environ.get("ZTNA_LOGIN_WINDOW_SECONDS", "300"))
LOGIN_LOCKOUT_SECONDS = int(os.environ.get("ZTNA_LOGIN_LOCKOUT_SECONDS", "300"))

# --- mTLS between Gateway and protected resources (this hardening revision) ---
MTLS_ENABLED = os.environ.get("ZTNA_MTLS_ENABLED", "1") not in ("0", "false", "False")
GATEWAY_CLIENT_CERT_CN = "ztna-gateway-client"

# --- Paths ---
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG_DIR = os.path.join(PROJECT_ROOT, "logs")
ACCESS_LOG_PATH = os.path.join(LOG_DIR, "access_log.jsonl")
CERT_DIR = os.path.join(PROJECT_ROOT, "certs")

CA_DIR = os.path.join(CERT_DIR, "ca")
CA_KEY_PATH = os.path.join(CA_DIR, "ca_key.pem")
CA_CERT_PATH = os.path.join(CA_DIR, "ca_cert.pem")
SERVICE_CERT_DIR = os.path.join(CERT_DIR, "services")

JWT_KEY_DIR = os.path.join(CERT_DIR, "jwt_keys")
JWT_PRIVATE_KEY_PATH = os.path.join(JWT_KEY_DIR, "jwt_private.pem")
JWT_PUBLIC_KEY_PATH = os.path.join(JWT_KEY_DIR, "jwt_public.pem")

REVOCATION_LIST_PATH = os.path.join(LOG_DIR, "revoked_tokens.json")
ISSUED_TOKENS_PATH = os.path.join(LOG_DIR, "issued_tokens.json")

POLICIES_FILE = os.path.join(PROJECT_ROOT, "pdp", "policies.json")

# --- State backend (production-readiness revision) ---
# Where request-path state (revocation list, login failure counts, device
# registry) lives. "file" reproduces the historical single-host behaviour;
# "sqlite" (HA pass) and "redis" (GAP-07) share it across instances.
# See common/storage.py for why this is now an explicit choice, and
# docs/HARDENING.md for what must change before running >1 instance.
STATE_BACKEND = os.environ.get("ZTNA_STATE_BACKEND", "file")
STATE_DIR = os.environ.get("ZTNA_STATE_DIR", os.path.join(LOG_DIR, "state"))

# Where the sqlite backend lives when ZTNA_STATE_BACKEND=sqlite (HA pass).
# Keep it on a LOCAL disk: SQLite WAL mode relies on filesystem locking
# that network filesystems (NFS/SMB) do not provide reliably -- see
# common/storage.py and deploy/README.md's HA section.
SQLITE_PATH = os.environ.get("ZTNA_SQLITE_PATH", os.path.join(STATE_DIR, "ztna_state.db"))

# Where the redis backend connects when ZTNA_STATE_BACKEND=redis (GAP-07).
# redis://[password@]host:port/db -- parsed with urllib.parse. The RESP2
# client in common/storage.py speaks no TLS (rediss:// is out of scope):
# keep redis on a trusted network or tunnel it.
REDIS_URL = os.environ.get("ZTNA_REDIS_URL", "redis://127.0.0.1:6379/0")

DEVICE_REGISTRY_PATH = os.path.join(STATE_DIR, "devices.json")

# --- Device enrollment approval (production-readiness revision) ---
# Closes the trust-on-first-use gap named in docs/HARDENING.md: an enrolling
# device lands in "pending" and cannot produce an `attested` login until an
# administrator approves it (tools/manage_devices.py).
#
# Set to 0 ONLY for the single-machine demo, where there is no administrator
# to do the approving and requiring one would break `run_all.ps1` out of the
# box. Any real deployment leaves this at 1.
REQUIRE_DEVICE_APPROVAL = os.environ.get("ZTNA_REQUIRE_DEVICE_APPROVAL", "1") not in ("0", "false", "False")

# --- Token binding / proof of possession (production-readiness revision) ---
# When enabled, a token carrying a `cnf` (confirmation) claim may only be
# used by a caller that can prove possession of the matching device private
# key, by signing a per-request challenge. A token copied off the device is
# then useless. Modelled on RFC 7800 (`cnf`) and the DPoP proof pattern.
TOKEN_BINDING_ENABLED = os.environ.get("ZTNA_TOKEN_BINDING", "1") not in ("0", "false", "False")
# How much clock skew to tolerate on a proof's timestamp. Small, because the
# window is also the replay window.
PROOF_MAX_AGE_SECONDS = int(os.environ.get("ZTNA_PROOF_MAX_AGE_SECONDS", "30"))

# --- Step-up authentication (production-readiness revision) ---
# A resource may require that the user authenticated RECENTLY, not merely
# that they hold a valid token. Enforced per-resource via
# `max_auth_age_seconds` in pdp/policies.json.
STEP_UP_ENABLED = os.environ.get("ZTNA_STEP_UP", "1") not in ("0", "false", "False")

# --- Measured-boot attestation + signed posture (device-trust revision) ---
# Closes the "device trust score is self-reported" limitation in two halves
# (see docs/HARDENING.md's measured-boot pass section):
#
#   BOOT_INTEGRITY_ENABLED  the agent sends a signed snapshot of TPM PCRs 0-7
#                           (read via the Windows TBS API / Linux sysfs, no new
#                           dependencies); the IdP compares it against the
#                           reference captured at enrollment and bakes a
#                           `boot_integrity` claim into the token.
#   SIGNED_POSTURE_ENABLED  the agent's posture report (score + checks) is
#                           signed with the enrolled device key and bound to
#                           the IdP's single-use challenge nonce, so it cannot
#                           be forged or replayed; the IdP bakes a
#                           `posture_verified` claim into the token.
#
# Both default ON because they only ever strengthen a login (an unverified
# report behaves exactly like the pre-feature plain score). Set to 0 only to
# reproduce the old behaviour, or on hosts where the extra round-trips are a
# problem. Per-resource enforcement is separate, in pdp/policies.json
# (require_boot_integrity / require_signed_posture, both default off because
# CI/dev hosts lack TPMs); preflight warns when a resource requires a feature
# whose toggle is off.
BOOT_INTEGRITY_ENABLED = os.environ.get("ZTNA_BOOT_INTEGRITY", "1") not in ("0", "false", "False")
SIGNED_POSTURE_ENABLED = os.environ.get("ZTNA_SIGNED_POSTURE", "1") not in ("0", "false", "False")

# --- Key rotation (production-readiness revision) ---
# Certificate/key lifetimes. Short by production standards on purpose: a
# rotation procedure that is never exercised is not a procedure.
# See docs/KEY_ROTATION.md.
CA_VALIDITY_DAYS = int(os.environ.get("ZTNA_CA_VALIDITY_DAYS", "825"))
SERVICE_CERT_VALIDITY_DAYS = int(os.environ.get("ZTNA_SERVICE_CERT_VALIDITY_DAYS", "90"))
# Warn this far ahead of expiry at startup, so rotation is planned not urgent.
CERT_EXPIRY_WARN_DAYS = int(os.environ.get("ZTNA_CERT_EXPIRY_WARN_DAYS", "21"))

# --- Observability (production-readiness revision) ---
# Emit machine-readable JSON logs to stdout in addition to the audit trail,
# so a real deployment can ship them to a SIEM without scraping prose.
JSON_LOGS = os.environ.get("ZTNA_JSON_LOGS", "0") not in ("0", "false", "False")
LOG_LEVEL = os.environ.get("ZTNA_LOG_LEVEL", "INFO").upper()

# --- Multi-instance audit log (HA pass) ---
# Off by default: the single logs/access_log.jsonl hash chain is the
# historical single-writer behavior. When on, each service process appends
# to its own per-instance segment file under AUDIT_SEGMENT_DIR and a merge
# step (common/audit_merge.py, or `python -m tools.verify_audit_log --merge`)
# produces the one canonical chain. Concurrent writers to the single shared
# file would interleave read-modify-write of the chain head and corrupt it,
# which is exactly what segmentation exists to prevent -- see
# docs/HARDENING.md item 14 and deploy/README.md's HA section.
AUDIT_SEGMENTED = os.environ.get("ZTNA_AUDIT_SEGMENTED", "0") not in ("0", "false", "False")
AUDIT_SEGMENT_DIR = os.environ.get("ZTNA_AUDIT_SEGMENT_DIR", os.path.join(LOG_DIR, "segments"))
# Header used to carry a correlation id across IdP -> Gateway -> resource.
CORRELATION_HEADER = "X-Request-Id"

# --- Graceful shutdown (production-readiness revision) ---
# How long to let in-flight requests finish after SIGTERM before forcing the
# listener closed. Must be shorter than the orchestrator's kill timeout.
SHUTDOWN_GRACE_SECONDS = int(os.environ.get("ZTNA_SHUTDOWN_GRACE_SECONDS", "10"))

# --- Context-aware access / risk engine (control-plane revision) ---
# Everything below backs the new Django control plane (controlplane/) and
# the risk-aware continuous verification added to the Gateway. Honesty
# note matching the rest of this file's pattern: NETWORK_TYPE is CLIENT
# self-reported (agent/network_detector.py), exactly like the original
# device_trust_score was before device_registry.py added cryptographic
# attestation -- it is a signal to weight, not a verified fact. Nothing
# here claims otherwise.

# Per-network-type risk CONTRIBUTION (0-100 points added to the composite
# score; higher = riskier). "unknown" covers detection failures and any
# type not listed here. Override via ZTNA_NETWORK_RISK_JSON, a JSON object
# merged over these defaults, e.g. '{"public_wifi": 45}'.
NETWORK_TYPE_RISK = {
    "lan": 0,
    "vpn": 5,
    "wifi_trusted": 10,
    "wifi_home": 15,
    "cellular": 25,
    "wifi_public": 40,
    "tor_or_proxy": 60,
    "unknown": 30,
}
_network_risk_override = os.environ.get("ZTNA_NETWORK_RISK_JSON")
if _network_risk_override:
    try:
        NETWORK_TYPE_RISK.update(json.loads(_network_risk_override))
    except (ValueError, TypeError) as _e:
        print(f"[config] WARNING: ZTNA_NETWORK_RISK_JSON ignored (invalid JSON): {_e}")

# Composite risk score bands (0-100). >= HIGH is treated as high risk by
# the dashboard; >= CRITICAL triggers automatic session revocation in the
# Gateway's continuous verification step (see gateway/gateway_server.py).
RISK_LEVEL_MEDIUM = int(os.environ.get("ZTNA_RISK_LEVEL_MEDIUM", "31"))
RISK_LEVEL_HIGH = int(os.environ.get("ZTNA_RISK_LEVEL_HIGH", "61"))
RISK_LEVEL_CRITICAL = int(os.environ.get("ZTNA_RISK_LEVEL_CRITICAL", "85"))

# Continuous verification: auto-revoke a token the instant its computed
# risk score reaches RISK_LEVEL_CRITICAL on any request. Off switch kept
# for the same reason every other *_ENABLED flag in this file exists --
# a demo/CI host may want to observe scoring without sessions dying.
AUTO_REVOKE_ON_CRITICAL_RISK = os.environ.get(
    "ZTNA_AUTO_REVOKE_ON_CRITICAL_RISK", "1") not in ("0", "false", "False")

# Namespaces (common/storage.py) the new modules use, listed here for the
# same reason revocation.NAMESPACE etc. are constants: one place to see
# every namespace this project touches.
NETWORK_CONTEXT_NAMESPACE = "network_context"
NETWORK_CONTEXT_HISTORY_NAMESPACE = "network_context_history"
NETWORK_CONTEXT_HISTORY_MAX = int(os.environ.get("ZTNA_NETWORK_CONTEXT_HISTORY_MAX", "50"))
RISK_ASSESSMENT_HISTORY_NAMESPACE = "risk_assessment_history"
RISK_ASSESSMENT_HISTORY_MAX = int(os.environ.get("ZTNA_RISK_ASSESSMENT_HISTORY_MAX", "50"))

# --- Django control plane ---
CONTROLPLANE_HOST = os.environ.get("ZTNA_CONTROLPLANE_HOST", "127.0.0.1")
CONTROLPLANE_PORT = int(os.environ.get("ZTNA_CONTROLPLANE_PORT", "9300"))
