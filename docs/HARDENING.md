# Hardening Pass: Drawback -> Fix -> How to Verify

This document maps every gap identified in `docs/ARCHITECTURE.md` Section
4 and the README's original "Known limitations" to what was actually
changed in this revision, where the code lives, and how to exercise it
yourself. Written in the same spirit as `docs/DEVICE_ATTESTATION.md`:
honest about what's fully tested versus what's structurally complete but
unverified against real external infrastructure this sandbox doesn't have
(no LDAP server, no TPM, no multi-host network).

## Addressed in this pass

### 1. JWT shared secret (HS256) -> asymmetric signing (RS256)

**Was:** every service that could verify a token also held the same
secret that could mint one (`common.config.JWT_SECRET`). Compromising the
Gateway would have exposed the ability to forge valid tokens.

**Now:** `common/rsa_utils.py` generates an RSA-2048 keypair
(`certs/jwt_keys/`). `common/jwt_utils.py` signs with the private key and
verifies with the public key. In a real multi-host deployment, only the
public key file needs to reach the Gateway machine.

**Verify:** `tests/test_ztna.py::TestHardenedTokens::test_token_is_signed_with_rs256`
decodes the JWT header and asserts `alg == "RS256"`.

### 2. No rate limiting / brute-force protection on `/login`

**Was:** unlimited password/OTP guesses against `/login`.

**Now:** `common/rate_limiter.py` -- after `ZTNA_LOGIN_MAX_ATTEMPTS`
(default 5) failures for a username within `ZTNA_LOGIN_WINDOW_SECONDS`
(default 300s), further attempts return `429 account_locked` for
`ZTNA_LOGIN_LOCKOUT_SECONDS` (default 300s). A successful login resets the
counter. Wired into `idp/idp_server.py::handle_login`.

**Verify:** `tests/test_ztna.py::TestRateLimiting`.

### 3. No token revocation list

**Was:** a compromised session stayed valid until its TTL (45s) elapsed,
with no way to kill it sooner.

**Now:** `common/revocation.py` (file-based, checked by the Gateway on
every request) plus `common/token_store.py` (tracks recently-issued jtis
per user so "revoke every session for user X" is possible without a full
session database) and `tools/revoke_token.py` (admin CLI, not an
unauthenticated network endpoint -- see the file's docstring for why).

**Verify:** `tests/test_ztna.py::TestTokenRevocation`.

### 4. Self-signed cert per service, ad-hoc via openssl CLI

**Was:** each service generated its own independent self-signed cert by
shelling out to `openssl`; clients ran with `verify=False`; no way to
distinguish "a real PyZTNA service" from "anything with a self-signed
cert." Also created an external-tool dependency (OpenSSL on PATH) with a
silent HTTP fallback if it was missing (see `docs/CHANGELOG.md`'s bug
writeup).

**Now:** `common/ca_utils.py` implements a minimal internal CA (root
key+cert in `certs/ca/`); every service gets its own leaf cert SIGNED by
that CA (`common/tls_utils.py`). Cert generation uses the `cryptography`
library, not an external tool, so the OpenSSL-missing fallback path no
longer exists -- `common.tls_utils.scheme()` always returns `"https"`.

**Verify:** `certs/ca/ca_cert.pem` and `certs/services/*_cert.pem` exist
after any service has started once; `openssl x509 -in certs/services/gateway_cert.pem -noout -issuer`
shows the internal CA as issuer.

### 5. No mTLS between Gateway and resources (network isolation was the only control)

**Was:** `docs-app`/`finance-app` bound to `127.0.0.1` and relied entirely
on that binding + optional firewall rules to prevent non-Gateway access.

**Now:** both resources serve TLS and require a client certificate signed
by the internal CA (`resources/docs_app.py`, `resources/finance_app.py`,
`common/http_utils.py::serve(..., require_client_cert=True)`). Only the
Gateway is issued a client cert (`common.config.GATEWAY_CLIENT_CERT_CN`),
built once at Gateway startup (`gateway/gateway_server.py`). This is a
SECOND, independent control alongside firewall/loopback isolation, not a
replacement for it.

**Verify:** `tests/test_ztna.py::TestMTLSIsolation::test_direct_resource_connection_without_client_cert_is_refused` --
attempts a plain TLS connection (no client cert) directly to `docs-app`
and confirms the TLS handshake itself fails, before any application-layer
check ever runs.

### 6. Audit log had no integrity protection

**Was:** `logs/access_log.jsonl` was a plain append-only file; anyone with
local write access could edit or delete historical entries undetected.

**Now:** `common/audit_log.py` hash-chains every line (each line's hash
covers its own content plus the previous line's hash). `tools/verify_audit_log.py`
walks the chain and reports exactly where it breaks, if it does. See that
module's docstring for the honest limit of what this catches (silent
partial edits) versus what it doesn't (a full-file rewrite with a freshly
recomputed chain).

**Verify:** `tests/test_ztna.py::TestAuditLogIntegrity` and
`python -m tools.verify_audit_log`.

### 7. Policy hardcoded in Python (`pdp/policy_engine.py`)

**Was:** resource thresholds lived directly in `common.config.RESOURCES`,
requiring a code change (and redeploy) to adjust.

**Now:** `pdp/policies.json` overrides those thresholds at runtime;
`pdp.policy_engine.reload_policies()` re-reads the file without a process
restart. Falls back to `common.config.RESOURCES` for anything not present
in the JSON file, so this is additive, not a breaking change.

**Verify:** edit `pdp/policies.json` (e.g. raise `docs-app`'s
`min_device_trust` to 90), call `reload_policies()`, and confirm
`pdp.policy_engine.evaluate()` reflects the new threshold immediately --
covered by `tests/test_ztna.py::TestPolicyExternalization`.

### 8. Single hardcoded identity source (no directory federation)

**Was:** `idp/users_db.py`'s in-memory dict was the only identity source.

**Now:** `idp/auth_backends.py` introduces a pluggable interface;
`LocalAuthBackend` (default, wraps the unchanged `users_db.py`) and
`LDAPAuthBackend` (binds to a real LDAP/AD server via the optional `ldap3`
package). Selected via `ZTNA_AUTH_BACKEND` env var.

**Honest scope:** `LDAPAuthBackend` was written against the documented
`ldap3` simple-bind API and reviewed carefully, but this sandbox has no
LDAP server to test against -- it has NOT been exercised end-to-end,
exactly like the Windows/TPM attestation path in
`docs/DEVICE_ATTESTATION.md`. Before citing "LDAP integration" as a
demonstrated result, stand up a test directory (e.g. a local OpenLDAP
Docker container) and confirm login + role-derivation against it.

### 9. Windows-only device posture checks

**Was:** `agent/device_posture.py`'s disk-encryption check only
implemented Windows (BitLocker); macOS/Linux unconditionally scored zero
for that dimension regardless of actual disk state.

**Now:** real FileVault (`fdesetup status`) and LUKS
(`lsblk`/`cryptsetup`) checks added for macOS and Linux respectively; the
firewall check also gained real macOS (`socketfilterfw`) and Linux
(`firewall-cmd`, in addition to the existing `ufw`) paths.

**Verify:** run `python -m agent.device_posture` on a Linux machine with
an active LUKS volume and confirm `disk_encryption: true` in the output
(this sandbox's own filesystem is not LUKS-encrypted, so a clean run here
will correctly show `false` -- that's the check working, not failing).

### 10. Stdlib HTTP servers have no WAF-level protection

**Was:** no request-size limits, connection throttling, or edge rate
limiting beyond the application-level login lockout.

**Now:** `deploy/nginx.conf` and `deploy/Caddyfile` (see
`deploy/README.md`) -- a reverse proxy is the recommended real-deployment
front door, adding request-size limits and IP-based rate limiting in
addition to (not instead of) the IdP's own per-username lockout.

## Measured-boot attestation and signed posture pass (device-trust revision)

Closes README limitation #1 -- the device trust score was self-reported by
the agent. Two independent fixes, same format as above.

**Default posture, stated explicitly:** both mechanisms are ON globally by
default (`ZTNA_BOOT_INTEGRITY` / `ZTNA_SIGNED_POSTURE` default 1 -- they
only ever strengthen a login: an unverifiable report behaves exactly like
the pre-feature plain score), while ENFORCEMENT is opt-in per resource via
`require_boot_integrity` / `require_signed_posture` in `pdp/policies.json`
(default false, since CI/dev hosts lack TPMs). Machinery on, policy
per-app -- not "protection off by default".

**One load-bearing ordering:** in `idp/idp_server.py::handle_login` the
signed-posture and PCR-quote checks run BEFORE the consuming attestation
check. There is one challenge nonce and three consumers; the consuming
check must run last, or a later verification failure would find its nonce
already burned (and a replayed old report/quote fails precisely because
its nonce is no longer outstanding). Commented at the call site -- do not
reorder in a refactor.

### 11. Boot-chain integrity is now verified, not assumed

**Was:** the only device-state signal was the agent's own posture score,
measured by the same untrusted endpoint it described. Anything in control
of the endpoint could claim "healthy", and boot-time software state was
completely unverified.

**Now:** the agent reads TPM PCRs 0-7 -- values written by firmware and
the boot chain BEFORE the agent process exists, and unwritable from user
mode -- via the Windows TBS API through ctypes or Linux's
`/sys/kernel/security/tpm0/pcrs` (no new dependencies, no TSS library;
`agent/device_attestation.py::read_pcrs`). The values are serialized with
the login's single-use challenge nonce and a timestamp and signed with the
ENROLLED device key (`build_pcr_quote`). The IdP captures a reference
quote at enrollment (`common/tpm_quote.py`, storage namespace
`pcr_references`) and, at each login, classifies the incoming quote
against it -- `verified | mismatch | unavailable | invalid_signature` --
baked into the token's `boot_integrity` claim. A resource sets
`require_boot_integrity` in `pdp/policies.json` to deny on any
non-verified value: an independent deny point that fires regardless of
the reported posture score.

**Honest scope:** the PCR values are READ BY THE AGENT and signed with the
device key -- this is not a TPM2_Quote signed inside the TPM with an AK
certificate chain, and a fully compromised kernel could feed the agent
whatever values it wants (that residual gap is the external-attestation /
EDR-MDM axis, still future work). The enrollment-time reference capture
is trust-on-first-use by construction; device approval
(`ZTNA_REQUIRE_DEVICE_APPROVAL`) is the compensating control. Comparison
is exact-match and fail-closed: a legitimate firmware/OS update produces
`mismatch` until the device re-enrolls (the documented re-baseline).

**Verify:** `tests/test_ztna.py::TestBootIntegrity`; on real hardware:
`python -c "from agent.device_attestation import read_pcrs; print(read_pcrs())"`
then a `--demo` login showing `boot_integrity=verified`, and
`python -m tools.manage_devices --list` showing `yes (0d)` in BOOT REF.
The PCR-read path was verified on this machine's TPM 2.0 (Windows 11,
non-elevated process) on 2026-08-17.

### 12. Runtime posture report is now signed and replay-protected

**Was:** the posture score travelled as a plain self-reported integer in
the `/login` body -- forgeable and replayable by anyone.

**Now:** the report (score + per-check details) is signed with the
enrolled device key and bound to the IdP's single-use, server-issued
challenge nonce (`common/signed_posture.py`; mirrors
`common/token_binding.py`'s canonical-payload pattern). The IdP verifies
the nonce is this login's outstanding challenge and the signature against
the registered key, bakes `posture_verified` into the token, and uses the
REPORT's score whenever it verifies. A resource sets
`require_signed_posture` in `pdp/policies.json` to reject logins whose
score was not signed. An old report cannot be replayed: its nonce is
consumed with the login it was issued for. `--simulate-compromised` still
works because the compromised report is still VALIDLY signed -- it tests
policy, not signature validity.

**Honest scope:** authenticity and freshness are now verifiable, but the
CONTENT is still self-measured by the agent -- a fully compromised
endpoint can still sign a report describing whatever fiction it likes.
The remaining true fix is external attestation (EDR/MDM federation),
explicitly out of scope for this pass.

**Verify:** `tests/test_ztna.py::TestSignedPosture`, including the
end-to-end simulated-compromise case (validly signed, denied on
`insufficient_device_trust`).

## Multi-instance / HA pass (state-sharing revision)

Closes README limitation #3. Multi-*host* deployment was already
supported; what was missing was several instances of the same component
sharing state. Two items, same format:

### 13. Request-path state was single-instance

**Was:** the revocation list and issued-token index were flat JSON files
per host, the login rate limiter and enrollment challenges were in-memory
per process -- N instances meant N divergent views of "is this token
revoked", "is this account locked out", "was this challenge consumed".
An attacker rotating across IdP instances got N times the allowed login
attempts.

**Now:** `common/storage.py` gains `SqliteBackend` (stdlib `sqlite3`, WAL
mode, busy_timeout, per-thread connections) as a third backend behind the
existing `StorageBackend` interface, plus two atomicity primitives the
shared state needs (`atomic_update` -- read-modify-write in a BEGIN
IMMEDIATE transaction -- and `pop` -- atomic get-and-delete). Revocation
and the issued-token index now always go through the backend (namespaces
`revocations` / `issued_tokens`), with a one-time import of the old flat
files so an upgrade cannot silently un-revoke tokens. The rate limiter
(namespace `rate_limits`) and enrollment challenges (namespace
`challenges`) move into the shared store when the backend is sqlite; the
file/memory backends keep the historical in-memory paths deliberately
(the zero-write default avoids a disk write per failed login, which the
module docstring names as a DoS amplification vector). The
timing-leak ordering in `idp/idp_server.py` -- lockout check BEFORE
credentials -- is preserved: the check is one store read either way.

**Honest scope:** multi-instance requires `ZTNA_STATE_BACKEND=sqlite`;
SQLite is a single write point, not a distributed store, and its WAL mode
is not safe over NFS/SMB (deploy/README.md says what a real Redis/Postgres
backend would change -- tracked as GAP-07).

**Verify:** `tests/test_ztna.py::TestMultiInstance` --
`test_lockout_on_idp_a_is_enforced_by_idp_b`,
`test_revocation_via_cli_enforced_by_other_gateway`,
`test_challenge_issued_by_idp_a_attested_against_idp_b`.

### 14. Audit log assumed a single writer

**Was:** the hash-chained audit trail was one append-only file; two
instances interleaving read-modify-write of the chain head would corrupt
the chain for everyone.

**Now:** with `ZTNA_AUDIT_SEGMENTED=1`, each process appends to its own
segment (`logs/segments/<instance-id>.jsonl`), each segment a valid chain
from the genesis hash with exactly one writer. `common/audit_merge.py`
sorts every segment's events by `(timestamp, instance_id, line index)` --
a deterministic, idempotent total order -- and rewrites one canonical
chain, atomically, at `logs/access_log.jsonl`.
`python -m tools.verify_audit_log --segments` verifies each segment
before any merge (a tampered segment must fail loudly, not get re-linked
with fresh hashes), and `--merge` rebuilds + verifies the canonical
chain. Preflight warns when the sqlite backend is selected without
segmentation.

**Honest scope:** the consistency model is EVENTUAL -- the canonical file
lags the segments until a merge runs (cron/systemd timer;
merge-then-backup, see deploy/README.md). The token-binding proof replay
cache remains per-process (the last in-memory request-path state).

**Verify:** `tests/test_ztna.py::TestMultiInstance::test_segment_merge_yields_one_valid_chain`
(valid chain, byte-identical re-merge, per-segment integrity), plus the
CLI smoke in deploy/README.md.

## Redis state backend pass (GAP-07)

### 15. The shared store was one SQLite file, not a network service

**Was:** the HA pass's shared state lived in a single SQLite database --
a single write point on one host's disk (WAL mode, busy_timeout), which
`docs/BUG_GAP_ROADMAP.md` tracked as GAP-07's missing redis backend.

**Now:** `common/storage.py` gains `RedisBackend` behind the SAME
`StorageBackend` interface: a minimal RESP2 client over stdlib sockets
(no new dependency -- SET/GET/DEL/SCAN/MULTI/EXEC/WATCH/UNWATCH/PING/
SELECT/EVAL, AUTH from the URL password only), one connection per
thread, lazy reconnect. It exposes the same two concurrency primitives
as sqlite -- `atomic_update` (WATCH/GET/mutate/MULTI/SET/EXEC with a
retry loop; the mutator applies on first insert) and `pop` (one fixed
Lua script: atomic GET+DEL) -- and the capability gate in
`common/rate_limiter.py` / `idp/device_registry.py` now keys on those
primitives rather than on the backend type, so rate-limit lockouts and
enrollment challenges share across instances identically on either
backend. `ZTNA_STATE_BACKEND=redis` + `ZTNA_REDIS_URL` select and point
it.

**Honest scope (deliberate fail-closed decision, per this module's own
demand):** an unreachable store raises `RedisUnavailable` -- the request
path surfaces 500 (deny), never a silently-empty revocation list -- and
`health()` reports unhealthy, which `/ready` folds into a 503. The RESP
client covers a deliberately small command surface and is verified
against redis 7 only; no TLS (`rediss://` unsupported), no
cluster/Sentinel; SCAN-based `all()` and the `replace_namespace`
MULTI/EXEC batch are not snapshot-atomic against concurrent writers
(sqlite's BEGIN IMMEDIATE is stronger) -- all current callers of those
paths are reset/admin/CLI operations, not hot request paths. GAP-03
(PostgreSQL) is closed by re-scope rather than implementation:
devices/sessions/revocation already share the backend from the HA pass,
users/roles were never in `common/storage.py` (an import-time dict in
`idp/users_db.py`; the real directory path is LDAP, GAP-14), so a
Postgres-specific backend would add a dependency without adding a
capability sqlite/redis don't provide -- see the rationale in
`docs/BUG_GAP_ROADMAP.md`.

**Verify:** `tests/test_ztna.py::TestRedisBackend` (8 tests against a
live redis -- `docker compose -f docker-compose.redis-test.yml up -d`,
`ZTNA_REDIS_URL=redis://127.0.0.1:6379/0`), including two-backend
atomic_update with no lost updates and the dead-port fail-closed test;
the CI `redis-tests` job runs the whole suite with a redis service
container.

## Admin portal, live metrics and alerting pass (GAP-04/05/06)

### 16. Administration was CLI-only

**Was:** device approval/revocation, token revocation and policy
reloading lived in CLIs (`tools/manage_devices.py`,
`tools/revoke_token.py`) -- correct, but unusable from anywhere except a
shell on the host.

**Now:** `admin/admin_server.py` is a fifth PyZTNA service (default
`https://127.0.0.1:9103`, loopback-bound like the protected resources).
A single-file browser UI (embedded CSS + vanilla JS polling, no CDN) and
a JSON API expose device approve/revoke (with the same live-token sweep
the CLI does), session revocation by jti or by user (the latter also
ends that user's portal sessions -- "log out everywhere", the GAP-15
surface that naturally lands here), policy viewing + reload, the audit
tail, and alert clearing. Auth is server-side: password + TOTP through
the SAME pluggable auth backend as the IdP, role must be `admin`, the
per-username rate limiter applies with the same
lockout-before-credentials ordering, and sessions are random 32-byte
bearer tokens stored hashed in the shared backend (namespace
`admin_sessions`, TTL `ZTNA_ADMIN_SESSION_TTL`) -- revocable and with no
interplay with agent tokens. Every portal action is written to the
hash-chained audit log as `event="admin_action"`.

**Honest scope:** under the default file backend each PROCESS keeps its
own in-memory rate limiter, so portal login failures and IdP login
failures count separately per process (genuinely shared only under
sqlite/redis); `POST /api/policies/reload` reloads the PORTAL process's
policy cache -- gateways hold their own and pick the file up on
restart; the UI renders all user-controlled strings via `textContent`.

**Verify:** `tests/test_ztna.py::TestAdminPortal` (12 tests) -- session
auth and role gating, device approval enabling attested logins, device
revocation sweeping live tokens, session revocation by jti and
username, policy reload, audit tail.

### 17. No metrics endpoint

**Was:** the only visibility was a static dashboard regenerated on
demand (`dashboard/generate_dashboard.py`); `docs/PRODUCTION_READINESS.md`
named "no Prometheus-style scrape target" as open.

**Now:** `common/metrics.py::snapshot()` derives a full metrics picture
-- windowed counts of authentications, accesses (per resource, per
user, per denial reason), attestation/boot-integrity denials, lockouts
and backend errors -- from the hash-chained audit log, plus current
gauges from the shared state backend (devices by status, issued tokens,
revocations, lockouts, PCR-reference ages, open alerts). The admin
service serves it as JSON (`/api/metrics`, session-authed) and as
Prometheus text exposition (`/metrics`, hand-rendered, no dependency).

**Honest scope:** metrics are DERIVED, not instrumented -- the request
path is untouched, and the dashboard literally shows what the audit
trail proves. The cost is the audit log's own consistency model: in HA
mode the canonical chain lags the segments until a merge runs
(eventual). `/metrics` is unauthenticated (scrapers don't auth) and
loopback-bound by default -- exposing it remotely without a proxy is
documented as a mistake.

**Verify:** `tests/test_ztna.py::TestAdminPortal::test_portal_metrics_json_and_prometheus_text`
(JSON shape + `# HELP`/`# TYPE` text that parses).

### 18. No alerting

**Was:** nothing watched the metrics -- a credential-stuffing run or a
spike in policy violations was only visible to whoever happened to be
reading logs.

**Now:** `common/alerts.py` evaluates four heuristic rules against each
metrics snapshot: `login_failure_storm` (one username at/over the
lockout threshold, or a lockout event), `policy_violation_spike`
(denial count or deny-rate thresholds), `device_tampering` (repeated
attestation/boot-integrity denials -- critical), and
`backend_unreachable`. Alerts live in the shared backend (namespace
`alerts`), raised on a background thread in the admin service
(`ZTNA_ALERT_INTERVAL`, default 30s; on-demand evaluation on every
`/api/alerts` call) and viewable/clearable in the portal. Dedup is
cooldown-based (same rule + subject within
`ZTNA_ALERT_COOLDOWN_SECONDS`), and clearing moves alerts to a graveyard
that dedup keeps honoring -- dismissing a storm does not re-arm it
instantly.

**Honest scope:** every count behind an alert is an audit-log entry, so
alerts are defensible after the fact; but the rules are fixed
thresholds on classroom-scale data (no baselining, no
acknowledge/resolve/escalate workflow, no webhook/email channels --
named as future work).

**Verify:** `tests/test_ztna.py::TestAdminPortal::test_alerts_warning_on_failure_storm_and_clear`
(drives a real lockout through the IdP, sees the alert, clears it).

## Explicitly NOT addressed in this pass (named, not silently skipped)

- **TOFU device enrollment** (`idp/device_registry.py`): first enrollment
  for a `device_id` is still accepted unconditionally. Gating this behind
  an admin-approval step remains future work (see
  `docs/DEVICE_ATTESTATION.md` Section 7).
- **Full high availability / multi-instance deployment**: the
  multi-instance state sharing named here as unaddressed is now
  implemented (items 13-14 above). What remains open: the token-binding
  proof replay cache is still per-process, the SQLite backend is a single
  write point rather than a distributed store, and no failover test
  against real multi-host infrastructure has been run -- the multi-host
  lab guide (`docs/MULTI_HOST_LAB.md`) documents the network-level
  setup, but the HA pass was verified with multiple instances on one
  host (`TestMultiInstance`).
- **TCP-level (non-HTTP) resource brokering**: PyZTNA still only proxies
  HTTP backends. Brokering SSH/RDP/database protocols the way a full
  commercial ZTNA product does would need a TCP-level (e.g. SNI-routed or
  SOCKS-style) broker, which is a materially larger project scoped out
  here.
- **Real LDAP directory verification**: `LDAPAuthBackend` is structurally
  complete and reviewed but has not been executed against a real directory
  server. Verify before citing it as a tested result -- see Section 8 above.

  (The Windows/TPM attestation path is **no longer** in this category -- it
  was verified on real AMD fTPM 2.0 hardware on 2026-08-02, which also
  uncovered a .NET API-compatibility bug that had been silently degrading
  it to a software key. See `docs/DEVICE_ATTESTATION.md` Section 4.)
- **Full TPM2_Quote with an AK certificate chain**: this pass's
  measured-boot check is a pragmatic stand-in -- PCRs read by the agent
  and signed with the enrolled device key. A quote signed INSIDE the TPM
  by a restricted attestation key, with an AK certificate chain back to
  the TPM manufacturer, remains future work (see
  `docs/DEVICE_ATTESTATION.md` Section 7).
- **External posture verification (EDR/MDM federation)**: the posture
  report is now signed and replay-protected, but its CONTENT is still
  self-measured by the agent. Only an external attestor (MDM, EDR, a
  hardware root outside the endpoint) can close that residual gap --
  explicitly out of scope for this pass.

## Updated test count

The original suite was 19 tests (`docs/TEST_RESULTS.md`). The hardening
revision raised it to 39 (`docs/TEST_RESULTS_HARDENED.md`), the
production-readiness pass to 57, the device-trust pass to 73, the
multi-instance/HA pass to 78, the redis-backend pass to 86 (8 gated on
`ZTNA_REDIS_URL`), and the admin-portal/metrics/alerts pass adds
`TestAdminPortal` (12 tests) for a total of 98 -- see
`tests/test_ztna.py` for the current full list and
`docs/TEST_RESULTS_CURRENT.md` for the most recent captured run.
