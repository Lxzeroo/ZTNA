# Context-Aware ZTNA Control Plane

What this pass adds, why it's built the way it is, and -- as important as
either -- what it honestly does not do. Read this before the Django app,
not after; several design decisions here only make sense once you know
what already existed.

## Why this exists

Before this pass, PyZTNA's policy engine could ask two questions about a
request: *who is this* (role) and *how trustworthy is the device* (a
self-reported posture score, later hardened with TPM-backed boot
integrity and signed reports). It could not ask a third, equally
important question a real zero-trust deployment needs: *how trustworthy
is the network path this request is taking right now*. A perfectly
postured, TPM-attested laptop connecting over open public Wi-Fi is not
the same risk as that same laptop on the office LAN -- and the original
system had no way to represent that difference, weight it, or act on it.

This pass adds that third dimension (network context + composite risk
scoring), the plumbing to act on it continuously rather than only at
login, a safe way to demonstrate the detection -> response loop without
touching a real network, and a Django-based management surface to
operate all of it -- explicitly layered on top of the existing
Python-stdlib core, not a rewrite of it.

## What was reused vs. what's new

The single rule that shaped every decision below: **if it already
existed, extend it; only add a new module or table for something that
genuinely didn't exist anywhere.** Concretely:

| Concern | Home | Status |
|---|---|---|
| Role / device-trust / attestation / boot-integrity policy | `pdp/policy_engine.py` | **Extended** -- new optional `risk_score` param, backward compatible (old 2-arg calls are unaffected; see its docstring) |
| Device enrollment/approval/revocation | `idp/device_registry.py` | **Extended** -- added `last_seen`/`current_ip`/`network_type`/`current_user` fields on the *same* record, plus a `trust_state_for()` label helper |
| Token issuance/expiry | `common/token_store.py` | Untouched |
| Revocation | `common/revocation.py` | Untouched -- called from new code exactly as `tools/revoke_token.py` already did |
| Audit trail | `common/audit_log.py` | Untouched -- new event types (`network_change`, `security_event`, new `admin_action` kinds) just call the existing `log_event()` |
| Network context | *(nothing)* | **New**: `common/network_context.py` |
| Composite risk scoring | *(nothing)* | **New**: `common/risk_engine.py` |
| Session view / revocation UI plumbing | *(nothing distinct from token_store)* | **New**: `common/session_view.py` -- a read-friendly join, not a new session table |
| Periodic re-verification | *(nothing -- only per-request re-eval existed)* | **New**: `common/continuous_verifier.py` |
| Safe security-event demonstrations | *(nothing)* | **New**: `common/security_simulation.py` |
| Client-side network detection | *(nothing)* | **New**: `agent/network_detector.py`, wired into `agent/client_agent.py` |
| Management GUI | `admin/admin_server.py` (hand-rolled HTTP, devices/sessions/policies/audit/metrics/alerts) | **New, additional**: Django control plane (`controlplane_site/`, `controlplane/`). Deliberately not a replacement -- see below. |

### Why Django *and* the existing admin portal

`admin/admin_server.py` already covers device approval/revocation,
session revocation, policy reload, audit browsing, metrics, and alerts,
built as a hand-rolled `http.server` app consistent with the rest of the
stdlib-only core. It was **not** thrown away. Django was added
specifically because (a) it was explicitly asked for, and (b) it's where
all of the genuinely new surface area lives: network context, risk
scoring, the continuous-verification sweep, and security simulations
have no equivalent in the original admin portal. Django imports
`common`/`pdp`/`idp` directly and reads/writes the *same* shared storage
backend (`common/storage.py`) -- there is exactly one source of truth
for devices, sessions, and policy, read by whichever surface (CLI, old
admin portal, or Django) an operator happens to be using.

Django's **own** database (`logs/controlplane.sqlite3`, via
`python manage.py migrate`) holds *only* one table that's genuinely new
and has no other home: `SecurityEventSimulation` (a record of a
simulation Django itself initiated). Users, Devices, Sessions, Access
Policies, Network Context, and the Audit Log are **not** duplicated into
Django ORM models -- `controlplane/views.py` reads and writes them
directly via `common.storage`, `common.network_context`,
`common.risk_engine`, `common.session_view`, `idp.device_registry`, and
`pdp.policy_engine`. Two copies of the same fact that could drift apart
was the one thing this pass was built to avoid.

## Architecture

```
                        ┌─────────────────────────┐
   agent/client_agent.py│  agent/network_detector  │  best-effort local
   (existing)           │  (new)                    │  network-type guess
        │                └────────────┬─────────────┘
        │ POST /access                │ POST /context
        ▼                              ▼
┌───────────────────────────────────────────────────────────┐
│  gateway/gateway_server.py  (PEP -- existing, extended)     │
│  - verify token, check revocation (existing)                │
│  - compute_risk() from device trust + network context        │
│    + auth failures + resource sensitivity  (NEW)             │
│  - evaluate(claims, resource, risk_score=...)  (extended)    │
│  - AUTO_REVOKE_ON_CRITICAL_RISK  (NEW: continuous verify.)    │
└───────────┬───────────────────────────────┬─────────────────┘
            │                               │
            ▼                               ▼
  pdp/policy_engine.py (PDP)      common/network_context.py (NEW)
  common/risk_engine.py (NEW)     common/revocation.py (existing)
            │                               │
            └───────────────┬───────────────┘
                             ▼
                 common/storage.py (shared backend)
                             ▲
        ┌────────────────────┼────────────────────┐
        │                    │                     │
admin/admin_server.py   controlplane/ (Django,     tools/*.py (CLIs,
(existing portal)       NEW -- reads/writes the    existing)
                         same backend directly)
```

## New modules, one line each

- **`common/network_context.py`** -- store/classify a device's
  self-reported network type (`lan`, `vpn`, `wifi_home`, `wifi_public`,
  `cellular`, `tor_or_proxy`, `unknown`), with a bounded history for the
  timeline view.
- **`common/risk_engine.py`** -- `compute_risk(claims, resource_name,
  resource_policy, network_type)` -> a 0-100 score built from explainable,
  capped factors (device trust, network context, recent auth failures,
  resource sensitivity), never a black box.
- **`common/session_view.py`** -- read-friendly join of `token_store` +
  `revocation` + `audit_log` for the Sessions page; revocation calls
  `common.revocation.revoke()`, the same function every other caller in
  this project uses.
- **`common/continuous_verifier.py`** -- `sweep_once()`: re-checks every
  active session without waiting for its next request, catching a device
  revoked (or risk gone critical) *between* requests. See "Honest
  limitations" below for exactly what this does and doesn't guarantee.
- **`common/security_simulation.py`** -- three safe, internal-only
  simulations (`simulate_brute_force_login`,
  `simulate_high_risk_access_attempt`, `simulate_abnormal_activity_burst`)
  that exercise real code paths against the project's own demo accounts
  (`alice`/`bob`/`carol`/`admin`) only -- no real network traffic, no
  credential guessing against a live target.
- **`agent/network_detector.py`** -- best-effort local network-type
  heuristic (interface name + `psutil` stats), explicitly not
  authoritative -- see below.

## Running it

```bash
pip install -r requirements.txt   # now includes Django (control plane only)

# existing services, unchanged:
python -m idp.idp_server &
python -m resources.docs_app &
python -m resources.finance_app &
python -m gateway.gateway_server &

# new:
python manage.py migrate
python manage.py createsuperuser      # control-plane operator login --
                                       # deliberately separate from
                                       # idp/users_db.py's alice/bob/carol
python manage.py runserver 127.0.0.1:9300
```

Then log in at `https://127.0.0.1:9300/` (or the `http://` dev server
port shown above during local testing) with the account you just
created. The existing `admin/admin_server.py` portal still works exactly
as before and can run alongside it.

## Honest limitations

This section exists because the alternative -- letting a demo look more
authoritative than it is -- is the one thing this whole project's
documentation has consistently refused to do (see `docs/HARDENING.md`'s
own GAP list for the pattern this follows).

- **Network type is client self-reported**, exactly like the original
  device posture score was before hardware attestation closed that gap
  for device trust. `agent/network_detector.py` guesses from interface
  names; it cannot distinguish "home Wi-Fi" from "coffee-shop Wi-Fi" --
  both look identical to an interface listing. Closing this for real
  would need either a trusted network-location service or a known-good
  egress-IP allowlist per site; neither is implemented. `risk_engine.py`
  treats an unrecognised or missing report as moderately risky by
  default (fail toward caution), not as trusted.
- **"Continuous verification" has two distinct mechanisms with different
  guarantees, and they're easy to conflate**: (1) every request is fully
  re-evaluated, including current risk, which is strong and immediate;
  (2) the periodic sweep (`continuous_verifier.sweep_once()`) catches
  problems *between* requests, but only when triggered -- manually, via
  a cron/systemd timer calling it, or a thread an operator explicitly
  starts with `start_background_sweep()`. Nothing in this project starts
  that thread automatically. Until it's running, a device revoked while
  its token is idle stays revoked-but-technically-usable until either
  the token expires (45s default TTL) or the token holder makes another
  request.
- **Risk scoring is a rule-based heuristic**, not a trained model. Every
  score is fully explainable (the `factors` list), which is a deliberate
  trade for a classroom project over the marginal accuracy a trained
  classifier might add -- but it also means it can be reasoned around by
  anyone who reads `risk_engine.py`, the same way any published scoring
  rubric can.
- **Security simulations only exercise this project's own demo
  accounts** and cannot be pointed at arbitrary targets by design
  (`security_simulation.ALLOWED_SIMULATION_USERS`). They demonstrate the
  detection -> response wiring; they are not a penetration-testing tool
  and shouldn't be mistaken for one.
- **The abnormal-activity-burst simulation has its own threshold check**
  (`request_count >= 20`), not a new capability of the PDP itself. There
  is no general rate-of-access anomaly detector in `pdp/policy_engine.py`
  -- the simulation demonstrates what one *would* look like wired up, using
  the same revoke-on-detection response pattern the risk engine uses.
- **The Django control plane is a second HTTP surface with its own auth**
  (Django's built-in user model, separate from `idp/users_db.py`). That
  is intentional -- an operator managing the system is a different
  identity than a user of the system -- but it does mean there are now
  two login systems in this project, and `SECRET_KEY` /
  `DJANGO_SUPERUSER_PASSWORD` need the same "don't ship the dev default"
  treatment the rest of `docs/HARDENING.md` already asks for everywhere
  else.

## Cross-process policy reload (a real bug found and fixed while building this)

The original design had `pdp/policy_engine.reload_policies()` re-read
`pdp/policies.json` into that **calling process's own** in-memory cache.
That's fine for the process that edits the file and then immediately acts
on it -- but `admin/admin_server.py`'s "reload policy" button and this
pass's own Django policy editor both run in a *different* process than
the Gateway that actually enforces policy on live traffic. Calling
`reload_policies()` from either of those processes updated a cache
nothing reads from. This was caught by an end-to-end test in this pass
(`TestNetworkContextAndRiskIntegration`, in `tests/test_ztna.py`) that
edits the policy file and then makes a real request through the live
Gateway subprocess -- a test that only mutated the in-process cache
directly would never have caught it, which is itself a small lesson
about testing across process boundaries versus in-process shortcuts.

Fixed with a cheap mtime check
(`pdp.policy_engine._reload_if_file_changed()`, one `stat()` call) at the
top of `evaluate()`/`describe_policy()`/`list_resources()`: whichever
process is actually making decisions notices the file changed and
reloads on its very next call, regardless of which other process wrote
it. This benefits the pre-existing admin portal's reload button too, not
just the new Django one.

## Testing

```bash
# fast, isolated unit tests for every new module (in-memory backend,
# ~0.1s):
python -m unittest tests.test_control_plane -v

# the full original suite, including new end-to-end tests for the
# /context endpoint and risk-based denial against the REAL Gateway
# subprocess (~50s, needs the project's certs -- see README):
python -m unittest tests.test_ztna -v

# both together (what CI runs):
python -m unittest discover -s tests -v
```

All three run clean: 117 tests in `test_ztna` (+8 legitimately skipped:
hardware TPM / Redis-dependent), 22 in `test_control_plane`, 139 combined.

One test-infrastructure note worth keeping if you extend either file:
`tests/test_control_plane.py` swaps the storage backend to an in-memory
one for its own isolation, but does so in `setUpModule`/`tearDownModule`
(scoped), never at bare module level. `tests/test_ztna.py`'s own helpers
(e.g. `approve()`) call `idp.device_registry` functions directly
in-process and depend on that process sharing the *real* file-backed
storage with the live IdP/Gateway subprocesses -- a module-level backend
swap in the other file would silently break those helpers for the rest
of the process once both test files run together via
`python -m unittest discover`. This was the second real bug this pass's
own tests found (see git history / this file's earlier section on the
policy-reload bug for the first).

## Configuration reference

All new settings, in `common/config.py`, all overridable via environment
variables following the project's existing `ZTNA_*` convention:

| Setting | Default | Purpose |
|---|---|---|
| `NETWORK_TYPE_RISK` | see `common/config.py` | Per-network-type risk contribution (0-100). Override with `ZTNA_NETWORK_RISK_JSON` |
| `RISK_LEVEL_MEDIUM` / `_HIGH` / `_CRITICAL` | 31 / 61 / 85 | Score bands |
| `AUTO_REVOKE_ON_CRITICAL_RISK` | on | Gateway kills a token the instant its score hits CRITICAL |
| `NETWORK_CONTEXT_HISTORY_MAX` | 50 | Samples kept per device for the timeline |
| `RISK_ASSESSMENT_HISTORY_MAX` | 50 | Assessments kept per subject |
| `CONTROLPLANE_HOST` / `_PORT` | 127.0.0.1 / 9300 | Django dev server defaults |
