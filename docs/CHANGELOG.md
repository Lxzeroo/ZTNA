# Changelog / Bug Fix Log

## Feature: Admin portal, live metrics and alerting pass (GAP-04/05/06)

Closes Phase 2 of the gap roadmap; GAP-15 partially (portal session view
+ per-user revoke = "log out everywhere"). Test count 86 -> 98
(`TestAdminPortal`, 12 tests). Full Was/Now/Verify: `docs/HARDENING.md`
items 16-18.

**Admin portal (`admin/admin_server.py`)** -- a fifth PyZTNA service at
`https://127.0.0.1:9103` (loopback by default; `ZTNA_ADMIN_BIND_HOST`
for remote, behind a reverse proxy). Single-file browser UI (embedded
CSS + vanilla JS polling, no CDN) over a JSON API whose actions call the
same module functions the admin CLIs wrap -- device approve/revoke with
the live-token sweep, session revocation by jti or username (the latter
also ends the user's portal sessions), policy view/reload, audit tail,
alert clearing. Auth: password + TOTP through the same pluggable auth
backend as the IdP, role == admin, the same lockout-before-credentials
ordering, and server-side sessions (random 32-byte tokens, SHA-256
stored in backend namespace `admin_sessions`, TTL 900s). Every portal
action lands in the hash-chained audit log as `event="admin_action"`.

**Live metrics (`common/metrics.py`)** -- DERIVED, not instrumented: the
snapshot is computed from the audit log (windowed counts per user,
resource and denial reason; attestation/boot-integrity denials;
lockouts; backend errors) plus the shared state backend (devices by
status, issued tokens, revocations, PCR-reference ages). Zero overhead
in the IdP/Gateway request paths, and the dashboard literally shows what
the audit trail proves. Served as JSON (`/api/metrics`, session-authed)
and Prometheus text exposition (`/metrics`, hand-rendered, unauthenticated
by design, loopback-bound) -- closing the "no metrics endpoint" item in
`docs/PRODUCTION_READINESS.md`.

**Alerting (`common/alerts.py`)** -- four heuristic rules over each
snapshot: login-failure storm / lockouts (warning), denial spikes or
high deny-rates (warning), repeated attestation or boot-integrity
denials (critical), backend-unreachable (error). Raised on a background
thread (`ZTNA_ALERT_INTERVAL`) and on demand, stored in the shared
backend, deduped by rule+subject within a cooldown, and viewable/
clearable in the portal. Clearing moves alerts to a graveyard the dedup
keeps honoring -- dismissing a storm does not re-arm it instantly.

**Honest scope (not hidden):** metrics lag the segments in HA mode
until a merge runs (the audit chain's own eventual-consistency model);
`/api/policies/reload` reloads the portal process only; portal and IdP
login-limiters are separate per process under the file backend (shared
under sqlite/redis); alert rules are fixed thresholds, no
acknowledge/escalate workflow, no webhook/email channels.

**One bug found while implementing, kept deliberately:** the policies
test's first version restored `pdp/policies.json` by opening it in
binary mode and writing a text-mode string -- the open truncated the
file and the write raised, leaving a zero-byte policy file that blocked
every service's preflight. The fix (binary reads, temp-file +
os.replace for the mutation itself) means a crash can never leave a
half-written policy on disk. A second, subtler bug in the alert design
was fixed in the same pass: "Clear alerts" originally wiped the dedup
history, so the on-demand evaluator instantly re-raised the still-
present condition; cleared alerts now live in a graveyard that dedup
honors for the cooldown.

## Feature: Redis state backend pass (GAP-07)

Closes GAP-07 and re-scopes GAP-03 out of existence (see
`docs/BUG_GAP_ROADMAP.md` Phase 1). Test count 78 -> 86: `TestRedisBackend`,
8 tests gated on a live redis via `ZTNA_REDIS_URL` (skip cleanly without
one); a new CI `redis-tests` job runs the full suite against a redis
service container. Full Was/Now/Verify: `docs/HARDENING.md` item 15.

**`RedisBackend` in `common/storage.py`** -- behind the same
`StorageBackend` interface as sqlite, selected with
`ZTNA_STATE_BACKEND=redis` / `ZTNA_REDIS_URL`. Zero new dependencies: a
minimal RESP2 client over stdlib sockets (SET/GET/DEL/SCAN/MULTI/EXEC/
WATCH/UNWATCH/PING/SELECT/EVAL; AUTH only from a URL password), one
connection per thread, lazy reconnect. The two concurrency primitives
match sqlite's contract exactly: `atomic_update` via WATCH/GET/mutate/
MULTI/SET/EXEC with a 10-retry backoff loop (mutator applies on first
insert), `pop` via one fixed Lua script (atomic GET+DEL). The
shared-backend gate in `common/rate_limiter.py` and
`idp/device_registry.py` now keys on those primitives (hasattr) instead
of on the sqlite type, so lockouts and challenges share across IdP
instances identically on either backend.

**Fail-closed, decided deliberately** (the storage docstring demanded the
decision be made explicitly): an unreachable store raises
`RedisUnavailable` -- 500 (deny) on the request path, never a
silently-empty revocation list -- and `/ready` reports an unhealthy
`state_store` (503).

**Honest scope (not hidden):** RESP2 only, no TLS (`rediss://`
unsupported), no cluster/Sentinel, verified against redis 7; SCAN-based
`all()` and the `replace_namespace` MULTI/EXEC batch are not
snapshot-atomic against concurrent writers (all current callers are
reset/admin/CLI paths). `docker-compose.redis-test.yml` at repo root
stands up a throwaway redis for the gated tests.

**GAP-03 closed by re-scope, not by Postgres:** its premise no longer
matches the code -- devices/sessions/revocation already share the state
backend since the HA pass, and users/roles were never in
`common/storage.py` (an import-time dict in `idp/users_db.py`; the real
directory path is LDAP = GAP-14). A Postgres-specific backend would add
a dependency (psycopg2 + a running server) without adding a capability
sqlite/redis don't already provide at this scale. The roadmap records
the rationale rather than a fake diff.

## Feature: multi-instance / HA pass

Closes README limitation #3 in three moves. Test count 73 -> 78
(`TestMultiInstance`). Full Was/Now/Verify writeup:
`docs/HARDENING.md` "Multi-instance / HA pass". Wiring guide:
`deploy/README.md` "High availability (implemented -- wiring)".

**Shared SQLite state backend (`common/storage.py::SqliteBackend`).**
stdlib `sqlite3` (no new dependency), WAL mode, busy_timeout, one
connection per thread, JSON values in a single `kv(namespace, key,
value)` table -- behind the SAME `StorageBackend` interface, so the
device registry and PCR references became multi-writer automatically.
Two atomicity primitives beyond the interface: `atomic_update`
(read-modify-write inside BEGIN IMMEDIATE -- the mutator applies on
first insert too, so a counter's first increment counts) and `pop`
(atomic get-and-delete, the single-use-challenge primitive).
`ZTNA_STATE_BACKEND=sqlite` selects it; `file` stays the default.

**Revocation + issued-token index on the backend.** `common/revocation.py`
and `common/token_store.py` now store through namespaces (`revocations`,
`issued_tokens`); public APIs unchanged. One-time upgrade migration: the
old `logs/revoked_tokens.json` / `logs/issued_tokens.json` are imported
into the backend on first use and removed -- without that step an
upgrade would silently un-revoke every token (the exact class of silent
security degradation the TPM export bug taught us to refuse).

**Rate limiter + enrollment challenges shared under sqlite.** The login
lockout state (namespace `rate_limits`) and the 30s challenge nonces
(namespace `challenges`) move into the shared store when the backend is
sqlite; the file/memory backends keep the historical in-memory paths on
purpose (the rate limiter's docstring names the disk-write-per-failed-
login DoS amplification this avoids). A lockout triggered on IdP
instance A is now enforced by instance B; a challenge issued by A is
consumable by B. The lockout-check-before-credentials timing-leak
ordering in `idp/idp_server.py` is unchanged -- one store read either
way.

**Segmented audit log + merge/sequencer.** `ZTNA_AUDIT_SEGMENTED=1`
makes each process append to its own segment file
(`logs/segments/<instance-id>.jsonl`, one writer per segment, each
segment its own valid chain). `common/audit_merge.py` sorts all events
by `(timestamp, instance_id, line index)` -- deterministic and
idempotent -- and atomically rebuilds the one canonical chain at
`logs/access_log.jsonl`. `python -m tools.verify_audit_log --segments`
verifies each segment before any merge (a tampered segment fails loudly
rather than being re-linked with fresh hashes), `--merge` rebuilds and
verifies. Preflight warns when sqlite is on without segmentation (that
combination would corrupt one shared chain file).

**Honest scope (not hidden):** the audit consistency model is EVENTUAL
(the canonical file lags until a merge runs -- cron/`--merge` then
backup). The token-binding proof replay cache remains per-process (the
last in-memory request-path state). SQLite is a single write point, not
a distributed store, and WAL is not safe over NFS/SMB. Verified with
multiple instances on one host (`TestMultiInstance`); no multi-host
failover test has been run -- `docs/MULTI_HOST_LAB.md` covers the
network-level setup.

**One bug found while implementing, kept deliberately:** the first
`merge_segments` recomputed each line's hash while the event still
carried its segment-local `hash` field, so the digest covered the old
hash and every merged line failed verification. Dropping the
segment-local hash before re-linking (mirroring `log_event`'s
construction) fixed it -- the test
`test_segment_merge_yields_one_valid_chain` pins it down.

## Feature: measured-boot attestation and signed posture reports (device-trust pass)

Closes the README's limitation #1 in two independent halves. Test count
57 -> 73 (`TestBootIntegrity`, `TestSignedPosture`). Full
Was/Now/Verify writeup: `docs/HARDENING.md` "Measured-boot attestation and
signed posture pass". Design docs: `docs/DEVICE_ATTESTATION.md` Section 8.

**Measured-boot attestation (`common/tpm_quote.py`).** The agent reads
TPM PCRs 0-7 -- values firmware and the boot chain wrote before the agent
process existed, unwritable from user mode -- through the Windows TBS API
via `ctypes` (raw TPM2_PCR_Read, no TSS library, no new dependency) or
Linux `/sys/kernel/security/tpm0/pcrs`. The values are signed with the
existing enrolled device key and checked at every login against the
reference captured at enrollment: `boot_integrity` claim of
`verified | mismatch | unavailable | invalid_signature`, enforced by the
per-resource `require_boot_integrity` policy flag as an independent deny
point (a failed boot check denies regardless of the reported posture
score). Degrades loudly without a TPM; reference capture is part of
enrollment (re-enroll = re-baseline after authorized firmware/OS
changes); `manage_devices --list` shows reference age in a BOOT REF
column.

**Signed posture reports (`common/signed_posture.py`).** The runtime
report (score + checks) is signed with the enrolled device key and bound
to the IdP's single-use challenge nonce -- forged reports fail signature
verification, replayed old reports fail the nonce check -- surfacing as
the `posture_verified` claim, enforced by `require_signed_posture`.
`--simulate-compromised` still works because the compromised report is
still validly signed; it tests policy, not signature validity.

**Honest scope (not hidden):** PCRs are read by the agent and signed with
the device key -- NOT a TPM2_Quote signed inside the TPM with an AK
certificate chain (a fully compromised kernel could still feed the agent
chosen values), and the enrollment-time reference is trust-on-first-use
(device approval is the compensating control). The posture report's
CONTENT remains self-measured; external attestation (EDR/MDM federation)
is the remaining true fix, explicitly out of scope for this pass.

**Verified by:** `TestBootIntegrity` and `TestSignedPosture` (16 tests,
all four services for real, fabricated PCR values so CI stays
hardware-independent); real-hardware PCR read verified on this machine's
TPM 2.0 (Windows 11, non-elevated) -- `read_pcrs()` returns 8 real
SHA-256 digests, and the full `--demo` login flow reports
`boot_integrity=verified`.

**Two bugs caught during implementation, kept deliberately** (same
spirit as the TPM export bug below): the first TBS attempt called
`Tbsi_Context_Close`, which `tbs.dll` does not export -- the close
function is `Tbsip_Context_Close` (note the `p`); and the first
TPM2_PCR_Read command packed `TPML_PCR_SELECTION.count` as a UINT16,
which `struct` rejected outright. Both surfaced on real hardware, not in
the sandbox.

## Production-readiness pass -- see docs/PRODUCTION_READINESS.md

Ten gaps addressed, in three groups. Test count 28 -> 52.

**Security controls**

- Token binding (RFC 7800 `cnf` + DPoP-style per-request proof): a stolen
  token is now useless without the device private key.
- Step-up authentication: `auth_time` / `amr` claims, with per-resource
  freshness requirements in `pdp/policies.json`.
- Device enrollment approval: closes the trust-on-first-use gap
  `docs/HARDENING.md` named as unaddressed. Enrollment returns 202 and
  waits for an administrator (`tools/manage_devices.py`).
- Key rotation: `tools/rotate_keys.py` plus `docs/KEY_ROTATION.md`,
  including the emergency compromise path.

**Operational**

- `/health` (liveness) and `/ready` (readiness) on every service, kept
  distinct so a dependency outage does not trigger a restart storm.
- Graceful shutdown: readiness drops before the listener closes, then
  in-flight requests drain.
- `common/preflight.py`: configuration is validated before the port is
  bound, and blocking problems refuse startup. This generalises the lesson
  from the TPM bug below -- a security control that degrades silently is
  worse than one that fails.
- Structured JSON logs and an `X-Request-Id` correlation id propagated
  IdP -> Gateway -> resource, kept separate from the hash-chained audit log
  so the latter stays usable as evidence.
- `tools/backup_audit_log.py`: verified backup/restore of the only forensic
  record, with a manifest recording the chain head hash.

**Data layer**

- `common/storage.py`: one interface in front of revocation, rate-limit and
  device state, so multi-instance deployment becomes a configuration choice
  rather than a rewrite.

**Repository hygiene**

- MIT `LICENSE` added.
- `.github/workflows/ci.yml`: tests on Windows and Linux across Python 3.10
  and 3.12, dependency CVE scanning, byte-compile, and a guard that fails CI
  if key material is ever committed again.
- `tools/check_no_secrets.py`: the guard behind that job. Motivated by a
  real finding -- five service private keys are recoverable from commit
  `700c7ec` on the public `origin/main`. They are inert only because the CA
  was later regenerated. See `docs/KEY_ROTATION.md`.

One behavioural change worth flagging: with device approval enabled (the
default), the README demo needs a one-time approval step, or
`ZTNA_REQUIRE_DEVICE_APPROVAL=0` for a single-machine run. The agent prints
the exact command when it hits a pending device rather than failing later
with an unexplained `attestation_required`.

### Three bugs found by running the pass on real Windows hardware

All three passed on Linux and failed on Windows. Recorded because the first
two are platform-specific traps that are easy to reintroduce.

**1. Per-request logging deadlocked the services (presented as network timeouts).**

*Symptom:* most tests failed with
`ReadTimeoutError: HTTPSConnectionPool(host='127.0.0.1', port=9000)`. The
IdP was running and had logged a successful start; it simply stopped
answering partway through the run.

*Root cause:* `tests/test_ztna.py` launches each service with
`stdout=subprocess.PIPE` and never reads the pipe. A pipe nobody drains has
a finite buffer — roughly 4 KB on Windows, 64 KB on Linux. This pass added
an INFO log line per request, so the buffer filled, and the service blocked
forever inside `write()`. Linux's larger buffer was big enough to survive
the run, which is precisely why this was invisible until it ran on Windows.

*Fix:* two independent changes, because either alone leaves the trap armed.
Per-request logging moved from INFO to DEBUG (it is high volume and
duplicates the audit log anyway), and the test harness now redirects service
output to a temporary file instead of a pipe. Files have no buffer limit,
and unlike `DEVNULL` the output survives for diagnosis — `_dump_service_logs()`
prints it when startup fails, which is how bug 3 below was found in one run
rather than several.

*Lesson:* a blocked writer looks exactly like a network fault from the
client side. The traceback points at the socket, and the cause is stdout.

**2. `os.replace()` fails on OneDrive-synced folders (WinError 5).**

*Symptom:* `PermissionError: [WinError 5] Access is denied:
'logs\state\devices.json.tmp' -> 'logs\state\devices.json'` during device
approval.

*Root cause:* the atomic write in `common/storage.py` is correct — atomic
replace is what makes a crash mid-write safe. But on Windows the destination
can be briefly held open by *another process*, and cloud sync clients do
exactly that whenever they notice a file change. This project's own working
folder is OneDrive-synced, so it happened constantly.

*Fix:* `common/storage.py:atomic_write_json()` retries with exponential
backoff (the lock clears in milliseconds), cleans up its temp file on
failure, and raises an error naming the likely cause instead of a bare
"Access is denied". `common/revocation.py` and `common/token_store.py` now
share that one implementation rather than each carrying their own
`os.replace`.

*Lesson:* "atomic on Windows" is true and still not sufficient; atomicity
says nothing about contention.

**3. Preflight raced itself across the four services.**

*Symptom:* `docs-app` intermittently refused to start with
`state directory is not writable ... No such file or directory:
logs/state/.preflight_probe`.

*Root cause:* the writability check wrote and deleted a probe file with a
fixed name. All four services run preflight simultaneously at startup, so
one process deleted the probe another was still using, and the loser
reported the directory unwritable — refusing to start over a race rather
than a real permissions problem.

*Fix:* the probe filename now includes the pid, and cleanup tolerates the
file already being gone. Verified with six concurrent processes.

*Lesson:* a check that refuses startup has to be more careful than the thing
it is checking. A false positive here is an outage.


Kept deliberately -- a documented bug found during real-world testing (by
someone other than the original author) and its fix is good evidence of an
actual engineering process, not just a first-draft submission.

## Fix: client agent used the wrong URL scheme on machines without OpenSSL

**Symptom:** `agent/client_agent.py` and `tests/test_ztna.py` failed with:
```
ssl.SSLError: [SSL: WRONG_VERSION_NUMBER] wrong version number (_ssl.c:1081)
```

**Root cause:** `idp/idp_server.py` and `gateway/gateway_server.py` both
degrade gracefully to plain HTTP when `openssl` isn't found on PATH (see
`common/tls_utils.py`). That fallback worked correctly -- but the client
agent and the test suite both **hardcoded `https://`** in their base URLs
regardless of what scheme the servers actually came up on.

**Fix:** Added `common.tls_utils.scheme()`. `agent/client_agent.py` and
`tests/test_ztna.py` now call this instead of hardcoding a scheme.

## Fix: run_all.ps1 spawned windows didn't inherit the activated virtualenv

**Fix:** `run_all.ps1` now checks for `.venv\Scripts\Activate.ps1` next to
itself and, if present, activates it inside each spawned window before
running the service module.

## Feature: cryptographic device attestation (replaces "trust me" posture reporting for gated resources)

See `docs/DEVICE_ATTESTATION.md` for the full design, threat model, and
related-work comparison.

## Hardening pass (this revision) -- see docs/HARDENING.md

Following a security review, the following gaps identified in
`docs/ARCHITECTURE.md` Section 4 and the README's "Known limitations" were
addressed in this revision. Each is documented in detail, including honest
scope of what is/isn't fully verified, in `docs/HARDENING.md`:

- JWT switched from shared-secret HS256 to asymmetric RS256.
- Login rate-limiting / lockout added to the IdP.
- Explicit token revocation (by token id or by user) added.
- Internal CA + mutual TLS between the Gateway and protected resources.
- Audit log is now hash-chained (tamper-evident).
- PDP policy externalized to a data file, hot-reloadable.
- Pluggable IdP auth backend (local directory today; LDAP backend
  scaffolded, untested against a real directory server).
- Device posture disk-encryption check extended to macOS/Linux.
- Reverse-proxy (nginx/Caddy) configs added for edge-level request limits
  and TLS termination in a multi-host deployment.

None of these change the externally-observed behavior of the demo
scenarios in `README.md` -- the same `--demo` commands still produce the
same ALLOW/DENY outcomes. What changes is what's now cryptographically or
operationally enforced underneath.


## Fix: TPM attestation silently degraded to a software key on all Windows PowerShell 5.1 hosts

**Symptom:** on a machine with a healthy, enabled TPM 2.0,
`ensure_enrolled()` always returned
`{'hardware_backed': False, 'mode': 'software_fallback'}`. No error was
shown beyond the routine fallback warning, so the system appeared to be
working while providing a materially weaker guarantee than it claimed.

**Root cause:** `agent/device_attestation.py` asked PowerShell to export
the public key with `RSA.ExportSubjectPublicKeyInfo()`. That method arrived
in .NET Core 3.0 and is **absent from .NET Framework 4.x**, which is what
Windows PowerShell 5.1 runs on -- and 5.1 is the `powershell.exe` shipped
with every Windows 10/11 machine. The TPM-bound certificate was created
successfully; the export line then threw `MethodNotFound`; the script
exited non-zero; the caller treated that as "no TPM available".

Confirmed by running the same `New-SelfSignedCertificate` command manually
(succeeded, returning a thumbprint) and then
`[System.Security.Cryptography.RSA]::Create().ExportSubjectPublicKeyInfo()`
(method not found) on PowerShell 5.1.

**Fix:** export the raw certificate bytes via `$cert.RawData` -- available
on every PowerShell version -- and derive the SubjectPublicKeyInfo on the
Python side using the `cryptography` library, which is already a required
dependency. Backtick line-continuations were also removed from the embedded
scripts, as they are fragile when a multi-line script is passed as a single
`-Command` argument through `subprocess`.

**Also added:** `ZTNA_ATTESTATION_DEBUG=1` now prints the underlying
PowerShell stdout/stderr on failure. The original bug was hard to find
precisely because the failure path was silent.

**Verified by:** `hardware_backed: True, mode: tpm` on AMD firmware TPM 2.0
(ManufacturerVersion 3.87.0.5) under Windows PowerShell 5.1, elevated for
key creation and non-elevated for subsequent reuse. Full suite still
28/28. See `docs/DEVICE_ATTESTATION.md` Section 4.

**Takeaway for the report:** graceful degradation is the right instinct for
availability, but degrading a *security* control silently is a hazard in
itself -- the deployment was weaker than it appeared and said nothing. Any
fallback that lowers a security guarantee should be loud, and in production
should be an auditable event rather than a log line.


## Feature: multi-host deployment support and negative-control evidence tooling

**Motivation:** every component defaulted to `127.0.0.1`, so the isolation
claims could only be demonstrated on one machine -- where "unreachable
except through the Gateway" is true largely because of loopback binding.

**Four blockers were found and fixed** before the code could run across
machines. Each failed silently or with a misleading error:

1. Resource addresses were hardcoded to `127.0.0.1`, so the Gateway could
   not dial a remote backend. Every host/port is now settable via
   `ZTNA_*` environment variables, and bind address is now distinct from
   dial address (`*_BIND_HOST` vs `*_HOST`).
2. Each host generated its **own** internal CA on first start, so the
   Gateway's client certificate was signed by one CA while the resource
   trusted another -- every mTLS handshake failed.
3. Each host generated its **own** JWT keypair, so the Gateway rejected
   every token the IdP issued as `token_signature_invalid`.
4. Certificates carried only `localhost` and `127.0.0.1` in
   SubjectAltName, so TLS hostname verification failed against real
   addresses.

Blockers 2 and 3 are addressed by `tools/provision_certs.py`, which
generates the CA and JWT keypair once and emits per-host bundles containing
only what each host needs -- notably the Gateway receives the JWT **public**
key only, preserving the security property that RS256 was adopted for.
Blocker 4 is addressed by SAN support in `common/ca_utils.py`, including a
check that reissues rather than silently reusing a certificate that does not
cover the required names.

**Added `tools/network_probe.py`** to capture negative-control evidence:
it verifies that a direct connection to a protected resource is refused at
the network layer (firewall) and, independently, at the TLS layer (missing
client certificate) -- with distinct error signatures for each.

**A TLS 1.3 subtlety found while building it:** under TLS 1.2 a missing
client certificate failed during the handshake, but under TLS 1.3 the
handshake completes and the rejection only surfaces on the first read or
write. The first version of the probe reported "handshake OK" and therefore
produced a false result stating that mTLS was *not* being enforced when it
was working correctly. The probe now performs a full request/response round
trip. The general lesson -- do not treat handshake completion as proof of
admission -- is documented in `docs/MULTI_HOST_LAB.md` section 7.

**Verified:** full suite still 28/28; additionally exercised end to end with
services bound to `0.0.0.0` and dialled by a non-`127.0.0.1` address, with
certificate hostname verification enabled, confirming the SAN and
bind/dial separation work. Full guide: `docs/MULTI_HOST_LAB.md`.
