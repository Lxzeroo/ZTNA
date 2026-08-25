PyZTNA — A Zero Trust Network Access Implementation (Windows)
A from-scratch Zero Trust Network Access platform: identity provider with MFA, an ABAC policy decision point, a policy-enforcing mTLS gateway, protected resources, a client agent with device posture and cryptographic attestation, context-aware risk scoring, continuous verification, a centralized Django control plane, tamper-evident auditing, and security-event simulation — built for Windows with a deliberately minimal dependency footprint.

Current release — v2.1.2

v2.1.2 expands PyZTNA from a core ZTNA enforcement stack into a more observable and continuously evaluated security platform.

Major additions in v2.1.2

Django Control Plane for centralized operational visibility

Continuous verification with per-request risk re-evaluation

Context-aware risk scoring based on device trust, network context, authentication failures, and resource sensitivity

Network detection and context tracking

Session visibility through the Control Plane

Security-event simulation for controlled brute-force, high-risk access, and abnormal-activity scenarios

Expanded device and policy visibility

New Control Plane tests and documentation

The v2.1.2 release is tagged as v2.1.2 and is the current GitHub release.

Why this exists

Built to accompany a report on implementing ZTNA on a Windows network, following the approach in "Fortifying Linux Server and Implementing a Zero Trust Network Access (ZTNA) for Enhanced Security" (MDPI, 2025), adapted for Windows and evaluated against the quality framework from "Zero Trust Network Access (ZTNA) to Secure Website Applications Based on ISO 25023" (IEEE, 2025). Full citations in docs/ARCHITECTURE.md.

What's actually implemented (verified in code)

Area

Implementation

Where

MFA

bcrypt password hash + hand-rolled RFC 6238 TOTP, interoperable with real authenticator apps

idp/idp_server.py, common/totp.py

ABAC access control

Role and device-trust score evaluated against per-resource policy

pdp/policy_engine.py, pdp/policies.json

Login rate limiting / lockout

In-memory per-username sliding-window protection with configurable lockout

common/rate_limiter.py, idp/idp_server.py

Asymmetric token signing

JWT uses RS256 with RSA-2048; Gateway only needs the public key

common/rsa_utils.py, common/jwt_utils.py

Token revocation

File-based revocation checked by the Gateway on every request, with per-user session termination

common/revocation.py, common/token_store.py, tools/revoke_token.py

Token binding

RFC 7800 cnf claim + DPoP-style per-request proof

common/token_binding.py

Step-up authentication

auth_time / amr claims with per-resource freshness requirements

pdp/policies.json, PDP logic

Internal CA + mutual TLS

Internal CA issues service certificates; Gateway-to-resource traffic requires a Gateway-issued client certificate

common/ca_utils.py, common/tls_utils.py, common/http_utils.py

Cryptographic device attestation

Challenge-response proof of possession of an enrolled device key, TPM-backed on Windows where available

agent/device_attestation.py, docs/DEVICE_ATTESTATION.md

Device enrollment approval

New enrollment waits for administrator approval rather than immediate trusted access

idp/device_registry.py, tools/manage_devices.py

Tamper-evident audit log

Hash-chained log entries with post-hoc integrity verification

common/audit_log.py, tools/verify_audit_log.py

Key rotation

Scripted rotation including an emergency-compromise path

tools/rotate_keys.py, docs/KEY_ROTATION.md

Externalized, hot-reloadable policy

ABAC rules live in data rather than being hardcoded

pdp/policies.json

Pluggable authentication backend

Local backend plus an LDAP backend that remains unverified against a real directory

idp/auth_backends.py

Multi-host deployment

Configurable hosts/ports, per-host certificate provisioning, and negative-control network probing

tools/provision_certs.py, tools/network_probe.py, docs/MULTI_HOST_LAB.md

Operational hygiene

/health and /ready, graceful shutdown, configuration preflight, structured JSON logs, request correlation, and audit backup/restore

common/preflight.py, common/obs.py, tools/backup_audit_log.py

Repository hygiene / CI

MIT license, GitHub Actions, dependency scanning, and secret-material checks

.github/workflows/ci.yml, tools/check_no_secrets.py

Automated proof

Integration and Control Plane test suites covering the system end-to-end

tests/test_ztna.py, tests/test_control_plane.py

Context-aware risk scoring

Composite 0–100 score using device trust, client-reported network context, recent authentication failures, and resource sensitivity

common/risk_engine.py, common/network_context.py, pdp/policy_engine.py

Continuous verification

Gateway requests re-score risk and automatically revoke on CRITICAL; an opt-in periodic sweep catches revocation between requests

gateway/gateway_server.py, common/continuous_verifier.py

Safe security-event simulation

Controlled brute-force, high-risk access, and abnormal-activity scenarios using the project's demo accounts

common/security_simulation.py

Django management / control plane

Dashboard, devices, sessions, network context, risk, activity/audit, policy editing, and security simulations

controlplane/, controlplane_site/, manage.py, docs/CONTROL_PLANE.md

Known limitations — current, code-verified state

The repo names these explicitly rather than burying them (see docs/HARDENING.md for the full drawback → fix → verification mapping of everything that was closed):

Device trust score is still self-reported by the client agent — now paired with the independent, cryptographically verifiable attestation dimension above, but the posture score itself is still client-asserted. Production systems would pair this with real MDM-based external attestation.

Device enrollment is trust-on-first-use — the first enrollment for a given device_id is accepted unconditionally (approval only gates subsequent access, not the initial claim of that ID).

No high-availability / multi-instance story yet. Running across separate machines is supported and documented (docs/MULTI_HOST_LAB.md) — what's missing is running several instances of the same component: the revocation store, audit-log writer, and IdP's in-memory rate-limit/enrollment state all assume a single instance. deploy/README.md documents exactly what would need to change.

LDAP auth backend is structurally complete but untested against a real directory server — don't cite it as a verified result without exercising it against one.

HTTP-only backend proxying — no TCP-level (SSH/RDP/DB) resource brokering, which a full commercial ZTNA product would also cover.

Each is a legitimate, citable "future work" item.

**Also see **docs/CONTROL_PLANE.md for the honest limitations specific to this pass's own additions (network type is client self-reported, exactly like the original posture score before hardware attestation; risk scoring is a rule-based heuristic, not a trained model; the periodic verification sweep only runs when triggered, nothing starts it automatically).

Architecture

common/     shared config, RS256 JWT helpers, internal CA + mTLS, rate
            limiting, revocation, hash-chained audit logging, TOTP
idp/        Identity Provider — password + MFA (+ pluggable local/LDAP
            backend) -> RS256 JWT
pdp/        Policy Decision Point — ABAC engine, policy externalized to
            pdp/policies.json
gateway/    Policy Enforcement Point — validates + checks revocation +
            authorizes + proxies over mTLS + logs every request
resources/  Two protected backends (docs-app: low sensitivity,
            finance-app: high sensitivity), mTLS-only
agent/      Client agent: device posture check (Windows/macOS/Linux) +
            device attestation + login + resource access, incl. --watch
tests/      Integration test suite (spins up all 4 services for real,
            52 tests)
dashboard/  Generates a self-contained HTML audit dashboard
tools/      Admin CLIs: revoke_token.py, verify_audit_log.py,
            provision_certs.py, network_probe.py, manage_devices.py,
            rotate_keys.py, backup_audit_log.py, check_no_secrets.py
deploy/     Reverse-proxy configs (nginx/Caddy) + HA deployment notes
docs/       Architecture, hardening writeup, Windows setup, multi-host
            lab guide, evaluation results, changelog
controlplane/       Django app: dashboard, devices, sessions, network
                    context, risk, activity/audit, policy editing,
                    security simulations
controlplane_site/  Django project settings/urls -- see manage.py and
                    docs/CONTROL_PLANE.md


Request flow: agent → IdP (auth + MFA + rate-limit check) → PDP (ABAC decision) → Gateway (mTLS enforcement + revocation check) → resource, with every decision logged to the hash-chained audit trail.

Dependencies

Deliberately minimal — everything else (HTTP server, TLS/CA, hashing, TOTP, rate limiting, revocation, audit-log chaining) is standard library:

PyJWT — signed access tokens (RS256)

bcrypt — password hashing at rest

requests — HTTP client for the agent and test suite

psutil — process listing for the device-posture antivirus check

cryptography — RSA keypairs for JWT signing, internal CA, device attestation

ldap3 — optional, only needed if ZTNA_AUTH_BACKEND=ldap is actually selected

Django — the one deliberate exception to "stdlib only" above, needed solely by the control plane (controlplane/, controlplane_site/, manage.py). Nothing in idp/, pdp/, gateway/, resources/, or common/ imports it — every core service still runs with zero new dependencies if you never start the control plane.

Quickstart (Windows)

python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
.\run_all.ps1


CA) are generated with the cryptography package. ALLOWED python -m agent.client_agent --user alice --resource finance-app --demo # Then, in a new terminal:

OpenSSL is **not required** — all TLS certs (including the internal 
python -m agent.client_agent --user alice --resource docs-app --demo       #   ALLOWED (real device posture permitting)  DENIED (role)
python -m agent.client_agent --user bob   --resource finance-app --demo    #
python -m agent.client_agent --user carol --resource finance-app --demo --simulate-compromised  # DENIED (device trust)


One-time device approval

finance-app requires cryptographic device attestation, and a newly enrolled device waits for admin approval by default:

python -m tools.manage_devices --list --pending-only
python -m tools.manage_devices --approve <device_id>


Re-run the bob command afterward and it succeeds — that's the control working, not a failure. To skip approval on a throwaway single-machine demo: ZTNA_REQUIRE_DEVICE_APPROVAL=0.

Full walkthrough (Windows Firewall segmentation, mTLS, wiring a real authenticator app): docs/WINDOWS_SETUP.md.

Demo accounts

UsernamePasswordRoleNotes







alice

Intern#2026

intern

can reach docs-app only

bob

Manager#2026

finance_manager

can reach both, on a healthy device

carol

Manager#2026

finance_manager

use --simulate-compromised to demo context-aware denial

admin

Admin#2026

admin

highest privilege

--demo auto-computes the correct TOTP so the project runs without a phone.

Running the tests

python -m unittest tests.test_ztna -v          # core ZTNA integration suite
python -m unittest tests.test_control_plane -v  # Control Plane test suite
python -m unittest discover -s tests -v         # full test suite


Context-aware control plane

python manage.py migrate
python manage.py createsuperuser        # separate operator login from
                                         # idp/users_db.py's demo accounts
python manage.py runserver 127.0.0.1:9300


Full writeup, architecture diagram, and honest limitations: docs/CONTROL_PLANE.md.

Admin / verification tools

python -m dashboard.generate_dashboard        # rebuild HTML audit dashboard
python -m tools.verify_audit_log               # verify hash-chain integrity
python -m tools.revoke_token --jti <token-id>   # revoke one session
python -m tools.revoke_token --user bob         # revoke all of bob's sessions
python -m agent.device_posture                  # show this machine's posture score breakdown


Recommended next course of action

The v2.1.2 release establishes the Control Plane and continuous verification foundation. The next development cycle should focus on deeper integration, stronger operational guarantees, and measurable security experiments.

For v2.2.x, the highest-value areas are:

Integrate continuous verification more deeply with policy enforcement — ensure identity, device posture, network context, session state, and risk are consistently re-evaluated and can trigger allow, restrict, or revoke decisions.

Strengthen risk-based enforcement — improve policy integration, thresholds, auditability, and negative-control coverage while keeping the current rule-based model explicit.

Improve multi-instance / HA support — move revocation, audit, and stateful rate-limit/enrollment data toward shared durable state.

Tighten device enrollment — reduce the remaining trust-on-first-use gap with an out-of-band approval or enrollment mechanism.

Verify the LDAP backend — exercise the existing implementation against a real test directory rather than treating structural completeness as production verification.

Expand end-to-end experiments — measure detection, decision, and revocation latency across device, network, risk, and session changes.

Continue Control Plane improvements — provide clearer real-time operational visibility into devices, sessions, policy decisions, risk changes, and audit events.

For academic evaluation, map each claimed quality characteristic to a concrete implementation and measured test result. For portfolio/interview use, document the security bugs and infrastructure issues that were actually diagnosed and fixed; these are valuable evidence of engineering depth.

