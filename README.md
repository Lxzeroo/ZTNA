# PyZTNA — Zero Trust Network Access Platform

> **Current release: v2.1.2 — Control Plane & Continuous Verification**

PyZTNA is a from-scratch **Zero Trust Network Access (ZTNA)** implementation built for Windows with Python 3.10+. It combines identity-aware authentication, MFA, ABAC authorization, mTLS enforcement, device posture and cryptographic attestation, context-aware risk scoring, continuous verification, centralized operational visibility, and tamper-evident auditing.

**Repository:** https://github.com/Lxzeroo/ZTNA    
**Platform:** Windows  
**Python:** 3.10+

---

## Table of Contents

- [Overview](#overview)
- [Current Release — v212](#current-release--v212)
- [Why This Exists](#why-this-exists)
- [Zero Trust Security Model](#zero-trust-security-model)
- [System Architecture](#system-architecture)
- [Request and Verification Flow](#request-and-verification-flow)
- [What's Actually Implemented](#whats-actually-implemented)
- [Security Controls](#security-controls)
- [Control Plane](#control-plane)
- [Continuous Verification and Risk](#continuous-verification-and-risk)
- [Device Attestation](#device-attestation)
- [Audit Logging](#audit-logging)
- [Security Simulation](#security-simulation)
- [Project Structure](#project-structure)
- [Dependencies](#dependencies)
- [Quickstart — Windows](#quickstart--windows)
- [Control Plane Setup](#control-plane-setup)
- [Demo Accounts](#demo-accounts)
- [Example Resource Access](#example-resource-access)
- [One-Time Device Approval](#one-time-device-approval)
- [Testing](#testing)
- [Administrative and Verification Tools](#administrative-and-verification-tools)
- [Known Limitations](#known-limitations)
- [Deployment and Multi-Host Support](#deployment-and-multi-host-support)
- [CI and Repository Security](#ci-and-repository-security)
- [Architecture and Security Documentation](#architecture-and-security-documentation)
- [v2.2.x Roadmap](#v22x-roadmap)
- [Development Workflow](#development-workflow)
- [Project Status](#project-status)
- [License](#license)

---

# Overview

PyZTNA is a working, from-scratch ZTNA system consisting of:

- An Identity Provider with real MFA
- A Policy Decision Point
- A policy-enforcing Gateway
- Protected application resources
- A client agent
- Device posture evaluation
- Cryptographic device attestation
- Device enrollment and approval
- Context-aware risk scoring
- Continuous verification
- Network context detection
- Session visibility
- Tamper-evident audit logging
- A centralized Django Control Plane
- Security-event simulation
- Administrative and verification tooling
- A dashboard
- Windows-oriented deployment and testing support

The implementation deliberately keeps the core services lightweight. Most security and protocol functionality is implemented using Python and a small set of external dependencies.

---

# Current Release — v2.1.2

## v2.1.2 — Control Plane & Continuous Verification

v2.1.2 expands PyZTNA from a core ZTNA enforcement stack into a more observable and continuously evaluated security platform.

### Major Additions

| Area | v2.1.2 Addition |
|---|---|
| Control Plane | Django-based centralized operational interface |
| Devices | Centralized device visibility |
| Sessions | Session monitoring and visibility |
| Network | Network context visibility and evaluation |
| Risk | Context-aware risk scoring |
| Continuous Verification | Per-request risk re-evaluation and critical-risk response |
| Network Detection | Client-side network detection |
| Security Simulation | Controlled brute-force, high-risk access, and abnormal-activity scenarios |
| Policy Visibility | Centralized policy inspection/editing |
| Audit Visibility | Activity and audit monitoring |
| Testing | Dedicated Control Plane test suite |
| Documentation | Control Plane and current-release documentation |

### v2.1.2 Security Evaluation Concept

```text
                    ┌──────────────────────┐
                    │      Identity        │
                    │   Password + MFA     │
                    └──────────┬───────────┘
                               │
                               ▼
                    ┌──────────────────────┐
                    │   Device Context     │
                    │ Posture + Attestation│
                    └──────────┬───────────┘
                               │
                               ▼
                    ┌──────────────────────┐
                    │   Network Context    │
                    │ Detection + Context  │
                    └──────────┬───────────┘
                               │
                               ▼
                    ┌──────────────────────┐
                    │     Risk Engine      │
                    │      Score 0–100     │
                    └──────────┬───────────┘
                               │
                               ▼
                    ┌──────────────────────┐
                    │         PDP          │
                    │    ABAC + Risk       │
                    └──────────┬───────────┘
                               │
                  ┌────────────┼────────────┐
                  ▼            ▼            ▼
               ┌──────┐    ┌────────┐   ┌────────┐
               │ALLOW │    │RESTRICT│   │ REVOKE │
               └──────┘    └────────┘   └────────┘
```

---

# Why This Exists

PyZTNA was built to accompany a report on implementing ZTNA on a Windows network.

The project follows the approach described in:

> *Fortifying Linux Server and Implementing a Zero Trust Network Access (ZTNA) for Enhanced Security* (MDPI, 2025)

adapted for Windows, and is evaluated against the quality framework discussed in:

> *Zero Trust Network Access (ZTNA) to Secure Website Applications Based on ISO 25023* (IEEE, 2025)

Full citations are maintained in:

```text
docs/ARCHITECTURE.md
```

The project is intended for:

- Security research
- Academic evaluation
- ZTNA experimentation
- Demonstration of Zero Trust security controls
- Testing of identity, device, network, risk, and policy interactions
- Portfolio and engineering demonstrations

---

# Zero Trust Security Model

PyZTNA does not treat authentication as a permanent trust decision.

Instead, authorization can consider multiple dimensions:

```text
Identity
   │
   ├──────────────┐
   │              │
   ▼              ▼
MFA           Device Trust
                  │
                  ├── Device Posture
                  └── Cryptographic Attestation
   │
   ▼
Network Context
   │
   ▼
Authentication State
   │
   ▼
Resource Sensitivity
   │
   ▼
Risk Score
   │
   ▼
ABAC Policy
   │
   ▼
Gateway Enforcement
   │
   ├───────────┬────────────┐
   ▼           ▼            ▼
 ALLOW      RESTRICT      REVOKE
```

The fundamental principle is:

> **Access is evaluated using current trust context rather than identity alone.**

---

# System Architecture

```text
                                      ┌───────────────────────────┐
                                      │       Control Plane       │
                                      │                           │
                                      │ Dashboard                 │
                                      │ Devices                   │
                                      │ Sessions                  │
                                      │ Network Context           │
                                      │ Risk                      │
                                      │ Policies                  │
                                      │ Activity / Audit          │
                                      │ Security Simulations      │
                                      └─────────────┬─────────────┘
                                                    │
                                                    │ Shared backend
                                                    │
                                                    ▼
┌─────────────────────┐                    ┌──────────────────────┐
│    Client Agent     │                    │         IdP          │
│                     │                    │                      │
│ Device posture      │───────────────────▶│ Password + MFA       │
│ Device attestation  │                    │ Rate limiting        │
│ Network detection   │                    │ RS256 JWT            │
│ Login                │                    └──────────┬───────────┘
│ Resource access     │                               │
└──────────┬──────────┘                               ▼
           │                                 ┌──────────────────────┐
           │                                 │         PDP          │
           │                                 │                      │
           │                                 │ ABAC                 │
           │                                 │ Risk-aware policy    │
           │                                 │ Externalized policy  │
           │                                 └──────────┬───────────┘
           │                                            │
           │                                            ▼
           │                                 ┌──────────────────────┐
           └────────────────────────────────▶│       Gateway        │
                                             │                      │
                                             │ JWT validation       │
                                             │ Revocation           │
                                             │ Authorization        │
                                             │ Risk re-evaluation   │
                                             │ mTLS                 │
                                             │ Audit logging        │
                                             └──────────┬───────────┘
                                                        │
                                          ┌─────────────┴─────────────┐
                                          ▼                           ▼
                                  ┌────────────────┐         ┌────────────────┐
                                  │   docs-app     │         │  finance-app   │
                                  │ Low sensitivity│         │High sensitivity│
                                  └────────────────┘         └────────────────┘
```

## Main Components

| Component | Responsibility |
|---|---|
| `idp/` | Identity Provider, authentication, MFA, token issuance |
| `pdp/` | Policy Decision Point and ABAC policy evaluation |
| `gateway/` | Policy Enforcement Point, token/revocation checks, mTLS proxying |
| `resources/` | Protected documentation and finance applications |
| `agent/` | Device posture, attestation, network detection, login and resource access |
| `common/` | Shared security, configuration, risk, session, audit and verification components |
| `controlplane/` | Django Control Plane application |
| `controlplane_site/` | Django project configuration |
| `dashboard/` | Self-contained audit dashboard generation |
| `tools/` | Administrative, certificate, audit and security utilities |
| `deploy/` | Reverse-proxy and deployment configuration |
| `docs/` | Architecture, hardening, setup, testing and evaluation documentation |
| `tests/` | Integration and Control Plane test suites |

---

# Request and Verification Flow

## Initial Access

```text
┌───────────────┐
│ Client Agent  │
└───────┬───────┘
        │
        ▼
┌──────────────────┐
│ Identity Provider│
│                  │
│ Password + MFA   │
│ Rate Limiting    │
└────────┬─────────┘
         │
         │ RS256 JWT
         ▼
┌──────────────────┐
│       PDP        │
│                  │
│ Role             │
│ Device Trust     │
│ Resource Policy  │
│ Risk (optional)  │
└────────┬─────────┘
         │
         │ Authorization decision
         ▼
┌──────────────────┐
│     Gateway      │
│                  │
│ Token validation │
│ Revocation check │
│ Risk re-eval     │
│ mTLS enforcement │
│ Audit            │
└────────┬─────────┘
         │
         ▼
┌──────────────────┐
│ Protected App    │
└──────────────────┘
```

## Continuous Verification

```text
                Existing Session
                       │
                       ▼
                New Request
                       │
                       ▼
              Collect Context
                       │
       ┌───────────────┼────────────────┐
       ▼               ▼                ▼
   Identity         Device           Network
       │            Posture           Context
       │         + Attestation          │
       └───────────────┼────────────────┘
                       ▼
                Risk Evaluation
                       │
                       ▼
                 PDP Evaluation
                       │
              ┌────────┼────────┐
              ▼        ▼        ▼
            ALLOW    RESTRICT   REVOKE
```

Every Gateway request can therefore be evaluated against current trust context instead of relying only on the initial authentication event.

---

# What's Actually Implemented

The following table consolidates the implementation areas documented in the project source and v2.1.2 additions.

| Area | Implementation | Location |
|---|---|---|
| MFA | bcrypt password hashing + hand-rolled RFC 6238 TOTP, interoperable with real authenticator applications | `idp/idp_server.py`, `common/totp.py` |
| ABAC access control | Role and device-trust score evaluated against per-resource policy | `pdp/policy_engine.py`, `pdp/policies.json` |
| Login rate limiting / lockout | In-memory per-username sliding window; configurable maximum attempts, window and lockout duration; checked before credentials are touched | `common/rate_limiter.py`, `idp/idp_server.py`, `tests/test_ztna.py::TestRateLimiting` |
| Asymmetric token signing | JWT uses RS256 with RSA-2048; Gateway only needs the public key | `common/rsa_utils.py`, `common/jwt_utils.py` |
| Token revocation | File-based revocation list checked by Gateway on every request plus per-user session termination through a JTI tracker | `common/revocation.py`, `common/token_store.py`, `tools/revoke_token.py` |
| Token binding | RFC 7800 `cnf` claim + DPoP-style per-request proof | `common/token_binding.py` |
| Step-up authentication | `auth_time` / `amr` claims with per-resource freshness requirements | `pdp/policies.json`, PDP logic |
| Internal CA + mTLS | Minimal internal CA issues service certificates; Gateway-to-resource traffic requires a Gateway-issued client certificate | `common/ca_utils.py`, `common/tls_utils.py`, `common/http_utils.py` |
| Cryptographic device attestation | Challenge-response proof of possession of an enrolled device key; TPM-backed on Windows where available | `agent/device_attestation.py`, `docs/DEVICE_ATTESTATION.md` |
| Device enrollment approval | First enrollment returns 202 and waits for administrative approval rather than immediate trust | `idp/device_registry.py`, `tools/manage_devices.py` |
| Tamper-evident audit log | Hash-chained log entries with post-hoc integrity verification | `common/audit_log.py`, `tools/verify_audit_log.py` |
| Key rotation | Scripted key rotation including an emergency-compromise path | `tools/rotate_keys.py`, `docs/KEY_ROTATION.md` |
| Externalized hot-reloadable policy | ABAC rules live in a data file rather than being hardcoded | `pdp/policies.json` |
| Pluggable authentication backend | Local directory backend plus LDAP backend; LDAP remains unverified against a real directory server | `idp/auth_backends.py` |
| Multi-host deployment | Configurable hosts/ports, separated bind/dial addresses, per-host certificate provisioning and negative-control network probing | `tools/provision_certs.py`, `tools/network_probe.py`, `docs/MULTI_HOST_LAB.md` |
| Operations hygiene | `/health` and `/ready`, graceful shutdown/drain, configuration preflight, structured JSON logs with request IDs, audit backup/restore with manifest | `common/preflight.py`, `common/obs.py`, `tools/backup_audit_log.py` |
| Repository hygiene / CI | MIT license, GitHub Actions, Windows + Linux testing, Python 3.10/3.12 coverage, dependency CVE scanning and key-material protection | `.github/workflows/ci.yml`, `tools/check_no_secrets.py` |
| Automated proof | Integration tests exercise the services end-to-end over real HTTPS | `tests/test_ztna.py`, `docs/TEST_RESULTS_HARDENED.md` |
| Context-aware risk scoring | Composite 0–100 score from device trust, client-reported network context, recent authentication failures and resource sensitivity | `common/risk_engine.py`, `common/network_context.py`, `pdp/policy_engine.py` |
| Continuous verification | Every Gateway request re-scores risk and auto-revokes on CRITICAL; an opt-in periodic sweep can catch a device revoked between requests | `gateway/gateway_server.py`, `common/continuous_verifier.py` |
| Safe security-event simulation | Brute-force login, high-risk access and abnormal-activity-burst scenarios against project demo accounts only; no real malicious network traffic | `common/security_simulation.py` |
| Django management / Control Plane | Dashboard, devices, sessions, network context, risk, activity/audit, policy editing and security simulations using the shared backend | `controlplane/`, `controlplane_site/`, `manage.py`, `docs/CONTROL_PLANE.md` |

---

# Security Controls

## Identity and Authentication

```text
User
 │
 ▼
Password Verification
 │
 ▼
MFA / TOTP
 │
 ▼
Rate-Limit / Lockout Checks
 │
 ▼
RS256 Token Issuance
```

The authentication layer includes:

- Password hashing with bcrypt
- RFC 6238 TOTP
- Rate limiting
- Login lockout
- Authentication freshness metadata
- Pluggable authentication backend structure

---

## Authorization

The PDP uses ABAC-style decisions based on identity and context.

```text
                ┌─────────────────┐
                │ Identity / Role │
                └────────┬────────┘
                         │
                         ▼
                ┌─────────────────┐
                │ Device Trust    │
                └────────┬────────┘
                         │
                         ▼
                ┌─────────────────┐
                │ Resource Policy │
                └────────┬────────┘
                         │
                         ▼
                ┌─────────────────┐
                │ Optional Risk   │
                │     Check       │
                └────────┬────────┘
                         │
                         ▼
                    PDP Decision
```

Policies are externalized in:

```text
pdp/policies.json
```

---

## Token Security

PyZTNA uses:

- RS256 asymmetric JWT signing
- RSA-2048 keys
- Token revocation
- JTI tracking
- Token binding
- RFC 7800 `cnf`
- DPoP-style request proof
- Authentication freshness through `auth_time` and `amr`

The Gateway only requires the JWT verification public key.

---

## Mutual TLS

The project contains a minimal internal CA.

```text
                ┌───────────────┐
                │ Internal CA   │
                └───────┬───────┘
                        │
            ┌───────────┼───────────┐
            ▼           ▼           ▼
        Gateway      Resource A  Resource B
            │
            │ Client certificate
            ▼
        Protected Resource
```

Gateway-to-resource traffic requires the appropriate Gateway-issued client certificate.

OpenSSL is not required for the internal certificate-generation workflow; the implementation uses the `cryptography` package.

---

# Control Plane

The v2.1.2 Control Plane is a Django application designed to provide centralized operational visibility.

## Control Plane Capabilities

| Capability | Description |
|---|---|
| Dashboard | Centralized operational overview |
| Devices | Device inventory and state |
| Sessions | Current session visibility |
| Network | Network context information |
| Risk | Risk score and context visibility |
| Policies | Policy inspection/editing |
| Activity | Operational/security activity |
| Audit | Audit information |
| Simulations | Controlled security-event simulation |
| Configuration | Control Plane configuration |

## Control Plane Architecture

```text
                    ┌─────────────────────┐
                    │    Django Control   │
                    │        Plane        │
                    └──────────┬──────────┘
                               │
              ┌────────────────┼────────────────┐
              ▼                ▼                ▼
          Devices           Sessions          Risk
              │                │                │
              └────────────────┼────────────────┘
                               ▼
                        Shared Backend
                               │
              ┌────────────────┼────────────────┐
              ▼                ▼                ▼
           Gateway            IdP              PDP
```

Full Control Plane documentation:

```text
docs/CONTROL_PLANE.md
```

---

# Continuous Verification and Risk

## Risk Engine

PyZTNA implements a rule-based composite risk score from **0–100**.

The documented inputs include:

- Device trust
- Client-reported network context
- Recent authentication failures
- Resource sensitivity

```text
Device Trust
     │
     ├──────────────┐
     │              │
Network Context     │
     │              │
Auth Failures       ├──► Risk Engine ──► 0–100
     │              │
Resource Sensitivity│
     └──────────────┘
```

The risk model is a **rule-based heuristic**, not a trained machine-learning model.

## Continuous Verification

The Gateway re-scores risk for requests.

```text
Request
  │
  ▼
Current Context
  │
  ├── Device
  ├── Network
  ├── Authentication
  ├── Resource
  └── Risk
  │
  ▼
Risk Engine
  │
  ▼
PDP
  │
  ├── Normal ──────► Continue
  │
  ├── Elevated ────► Restrict / Re-evaluate
  │
  └── CRITICAL ────► Revoke
```

An opt-in periodic verification sweep can additionally catch a device revoked between requests.

---

# Device Attestation

PyZTNA supports cryptographic device attestation using a challenge-response proof of possession of an enrolled device key.

On Windows environments where supported, the device key can be TPM-backed.

```text
Gateway / IdP
     │
     │ Challenge
     ▼
Client Device
     │
     │ Sign / Prove possession
     ▼
Device Key
     │
     ▼
Verification
     │
     ├── Valid ───────► Trusted attestation signal
     │
     └── Invalid ─────► Attestation failure
```

Device attestation is deliberately independent from the client-reported posture score.

Documentation:

```text
docs/DEVICE_ATTESTATION.md
```

---

# Device Enrollment and Approval

A newly enrolled device can be held for administrative approval.

List pending devices:

```powershell
python -m tools.manage_devices --list --pending-only
```

Approve a device:

```powershell
python -m tools.manage_devices --approve <device_id>
```

The documented behavior is:

```text
New Device
    │
    ▼
Enrollment
    │
    ▼
Pending Approval
    │
    ├───────────────┐
    ▼               ▼
Approved          Not Approved
    │               │
    ▼               ▼
Access          Access Held
```

The project also documents a remaining trust-on-first-use limitation for the initial device identity claim.

---

# Audit Logging

PyZTNA uses a hash-chained audit log.

```text
┌─────────────┐
│ Audit Entry │
│     N-1     │
└──────┬──────┘
       │ Previous Hash
       ▼
┌─────────────┐
│ Audit Entry │
│      N      │
└──────┬──────┘
       │ Previous Hash
       ▼
┌─────────────┐
│ Audit Entry │
│     N+1     │
└─────────────┘
```

Each entry is linked to the previous entry through its hash.

This allows later integrity verification.

Verify:

```powershell
python -m tools.verify_audit_log
```

The repository also includes audit backup/restore functionality with a manifest.

---

# Security Simulation

The project provides controlled security-event simulation.

## Supported Scenarios

| Scenario | Purpose |
|---|---|
| Brute-force login | Demonstrate authentication protection |
| High-risk access | Demonstrate risk-aware authorization |
| Abnormal activity burst | Demonstrate security-event handling |

The simulations:

- Use the project's own demo accounts
- Exercise real project code paths
- Avoid real malicious network traffic
- Provide controlled evidence for evaluation

---

# Project Structure

```text
PyZTNA/
│
├── .github/
│   └── workflows/
│       └── CI configuration
│
├── admin/
│   └── Administrative monitoring and security hardening
│
├── agent/
│   ├── client_agent.py
│   ├── device_attestation.py
│   └── network_detector.py
│
├── common/
│   ├── alerts.py
│   ├── audit_log.py
│   ├── audit_merge.py
│   ├── config.py
│   ├── continuous_verifier.py
│   ├── metrics.py
│   ├── network_context.py
│   ├── rate_limiter.py
│   ├── revocation.py
│   ├── risk_engine.py
│   ├── rsa_utils.py
│   ├── security_simulation.py
│   ├── session_view.py
│   ├── tls_utils.py
│   ├── token_store.py
│   └── totp.py
│
├── controlplane/
│   ├── management/
│   ├── migrations/
│   ├── templates/
│   ├── apps.py
│   ├── models.py
│   ├── urls.py
│   └── views.py
│
├── controlplane_site/
│   ├── settings.py
│   ├── urls.py
│   └── wsgi.py
│
├── deploy/
│   ├── Caddyfile
│   ├── nginx.conf
│   └── README.md
│
├── docs/
│   ├── ARCHITECTURE.md
│   ├── CHANGELOG.md
│   ├── CONTROL_PLANE.md
│   ├── DEVICE_ATTESTATION.md
│   ├── EVALUATION.md
│   ├── HARDENING.md
│   ├── KEY_ROTATION.md
│   ├── MULTI_HOST_LAB.md
│   ├── TEST_RESULTS.md
│   ├── TEST_RESULTS_HARDENED.md
│   └── WINDOWS_SETUP.md
│
├── gateway/
│   └── gateway_server.py
│
├── idp/
│   ├── auth_backends.py
│   ├── device_registry.py
│   └── IdP server components
│
├── pdp/
│   ├── policies.json
│   └── policy_engine.py
│
├── resources/
│   ├── docs_app.py
│   └── finance_app.py
│
├── tests/
│   ├── test_ztna.py
│   └── test_control_plane.py
│
├── tools/
│   ├── backup_audit_log.py
│   ├── check_no_secrets.py
│   ├── manage_devices.py
│   ├── network_probe.py
│   ├── provision_certs.py
│   ├── revoke_token.py
│   ├── rotate_keys.py
│   └── verify_audit_log.py
│
├── manage.py
├── requirements.txt
├── run_all.ps1
├── run_all.sh
└── README.md
```

---

# Dependencies

The project intentionally keeps the dependency footprint small.

| Dependency | Purpose |
|---|---|
| `PyJWT` | Signed access tokens |
| `bcrypt` | Password hashing at rest |
| `requests` | HTTP client for agent and tests |
| `psutil` | Process listing for device-posture antivirus checks |
| `cryptography` | RSA keypairs, internal CA, TLS and device attestation |
| `ldap3` | Optional LDAP authentication backend |
| `Django` | Control Plane |

The Django dependency is deliberately isolated to:

```text
controlplane/
controlplane_site/
manage.py
```

The core services are separated from the Django Control Plane.

---

# Quickstart — Windows

## 1. Create a virtual environment

```powershell
python -m venv .venv
```

## 2. Activate it

```powershell
.\.venv\Scripts\Activate.ps1
```

## 3. Install dependencies

```powershell
pip install -r requirements.txt
```

## 4. Start the ZTNA services

```powershell
.\run_all.ps1
```

### Important

OpenSSL is not required for the project's internal certificate-generation workflow. TLS certificates, including the internal CA, are generated using the `cryptography` package.

For a complete Windows walkthrough including Windows Firewall segmentation, mTLS configuration and real authenticator-app setup, see:

```text
docs/WINDOWS_SETUP.md
```

---

# Control Plane Setup

Run Django migrations:

```powershell
python manage.py migrate
```

Create a separate Control Plane operator account:

```powershell
python manage.py createsuperuser
```

Start the Control Plane:

```powershell
python manage.py runserver 127.0.0.1:9300
```

The Control Plane operator login is separate from the IdP/demo accounts.

Full documentation:

```text
docs/CONTROL_PLANE.md
```

---

# Demo Accounts

The source project documents the following demo accounts:

| Username | Password | Role | Purpose |
|---|---|---|---|
| `alice` | `Intern#2026` | `intern` | Can reach `docs-app` only |
| `bob` | `Manager#2026` | `finance_manager` | Can reach both resources on a healthy device |
| `carol` | `Manager#2026` | `finance_manager` | Used with `--simulate-compromised` to demonstrate context-aware denial |
| `admin` | `Admin#2026` | `admin` | Highest privilege |

> These are demonstration credentials. Do not reuse them in production.

The `--demo` option can automatically compute the correct TOTP for the demonstration environment without requiring a phone.

---

# Example Resource Access

## Allowed

```powershell
python -m agent.client_agent --user alice --resource docs-app --demo
```

Expected result:

```text
ALLOWED
```

## Role-based denial

```powershell
python -m agent.client_agent --user alice --resource finance-app --demo
```

Expected result:

```text
DENIED
```

because the user's role does not authorize access to the higher-sensitivity resource.

## Healthy finance access

```powershell
python -m agent.client_agent --user bob --resource finance-app --demo
```

Expected result:

```text
ALLOWED
```

assuming the device satisfies the required trust conditions.

## Context-aware denial

```powershell
python -m agent.client_agent --user carol --resource finance-app --demo --simulate-compromised
```

Expected result:

```text
DENIED
```

because the simulated device context is treated as compromised.

---

# One-Time Device Approval

`finance-app` requires cryptographic device attestation.

A newly enrolled device can wait for administrative approval.

List pending devices:

```powershell
python -m tools.manage_devices --list --pending-only
```

Approve:

```powershell
python -m tools.manage_devices --approve <device_id>
```

After approval, rerun the relevant `bob` command.

This is a successful security-control flow rather than a failure.

For a throwaway single-machine demo, device approval can be disabled with:

```text
ZTNA_REQUIRE_DEVICE_APPROVAL=0
```

---

# Testing

## Core ZTNA Tests

```powershell
python -m unittest tests.test_ztna -v
```

The source README documents the hardened core suite as having grown across the project passes, with the test result documentation containing the detailed counts.

## Control Plane Tests

```powershell
python -m unittest tests.test_control_plane -v
```

## Full Test Discovery

```powershell
python -m unittest discover -s tests -v
```

The CI workflow is the authoritative automated test path for the repository.

Relevant documentation:

```text
docs/TEST_RESULTS.md
docs/TEST_RESULTS_HARDENED.md
```

---

# Administrative and Verification Tools

## Generate the audit dashboard

```powershell
python -m dashboard.generate_dashboard
```

## Verify audit-log integrity

```powershell
python -m tools.verify_audit_log
```

## Revoke a single token

```powershell
python -m tools.revoke_token --jti <token-id>
```

## Revoke all sessions for a user

```powershell
python -m tools.revoke_token --user bob
```

## View device posture

```powershell
python -m agent.device_posture
```

## List devices

```powershell
python -m tools.manage_devices --list
```

## Provision certificates

```powershell
python -m tools.provision_certs
```

## Run network probing

```powershell
python -m tools.network_probe
```

## Rotate keys

```powershell
python -m tools.rotate_keys
```

## Check repository for secret material

```powershell
python -m tools.check_no_secrets
```

---

# Deployment and Multi-Host Support

PyZTNA supports configurable multi-host deployment.

The implementation separates:

- Bind addresses
- Dial addresses
- Host configuration
- Port configuration
- Per-host certificates
- Gateway/resource communication

The repository also provides:

```text
deploy/Caddyfile
deploy/nginx.conf
deploy/README.md
docs/MULTI_HOST_LAB.md
```

A negative-control network probe is available for validating network segmentation and connectivity assumptions.

## Current HA Boundary

Multi-host deployment is supported and documented.

However, running multiple instances of the same stateful component is not yet a complete high-availability implementation.

Stateful areas that require further work include:

- Revocation storage
- Audit-log writing
- IdP rate-limiting state
- Enrollment state

A shared durable backend such as Redis is the intended direction for stronger multi-instance operation.

---

# CI and Repository Security

The repository includes CI and security hygiene mechanisms.

## CI Coverage

The project documents GitHub Actions coverage across:

- Windows
- Linux
- Python 3.10
- Python 3.12
- Automated test execution
- Dependency CVE scanning

## Secret Protection

The repository contains tooling to guard against accidental commitment of key material:

```text
tools/check_no_secrets.py
```

Certificate and private-key material is intentionally excluded from version control.

---

# Known Limitations

These limitations are explicitly documented rather than hidden.

## 1. Device trust score remains partly self-reported

The client agent still reports the device posture score.

This is paired with independent cryptographic device attestation, but the posture score itself remains client-asserted.

A production implementation would typically integrate with a trusted MDM/EDR or external device-management platform.

---

## 2. Device enrollment has a remaining TOFU limitation

The first enrollment for a given `device_id` is accepted as the initial device identity claim.

Administrative approval controls subsequent access, but the initial claim itself is not completely eliminated as a trust-on-first-use boundary.

A stronger production approach would use an out-of-band enrollment or administrator-provided enrollment code.

---

## 3. No complete multi-instance HA story

Separate-machine deployment is supported.

However, multiple instances of the same component still require shared state for:

- Revocation
- Audit writing
- Rate limiting
- Enrollment state

The deployment documentation describes the required architectural changes.

---

## 4. LDAP backend is structurally complete but not fully verified

The LDAP authentication backend is implemented structurally but has not been exercised against a real directory server.

Therefore it should not be presented as a verified production result without real directory testing.

---

## 5. HTTP-only backend proxying

The current Gateway focuses on HTTP-based resource brokering.

It does not currently provide general TCP-level resource brokering for:

- SSH
- RDP
- Database protocols
- Other arbitrary TCP services

---

## 6. Network context limitations

The Control Plane documentation explicitly notes that network type/context is client-reported in the current implementation.

It therefore provides useful contextual risk information but should not be treated as an independently verified network identity signal.

---

## 7. Risk model limitations

Risk scoring is a rule-based heuristic.

It is:

- Explainable
- Deterministic
- Based on configured signals

It is **not** a trained machine-learning model.

---

## 8. Periodic verification limitations

The periodic verification sweep is opt-in and only runs when triggered.

Nothing automatically starts the periodic sweep in the current implementation.

---

# Architecture and Security Documentation

The repository contains detailed supporting documents.

| Document | Purpose |
|---|---|
| `docs/ARCHITECTURE.md` | Architecture and design |
| `docs/HARDENING.md` | Security hardening and drawback → fix → verification mapping |
| `docs/CONTROL_PLANE.md` | Control Plane implementation and limitations |
| `docs/DEVICE_ATTESTATION.md` | Device attestation |
| `docs/KEY_ROTATION.md` | Key rotation |
| `docs/WINDOWS_SETUP.md` | Windows setup and deployment walkthrough |
| `docs/MULTI_HOST_LAB.md` | Multi-host lab |
| `docs/EVALUATION.md` | Evaluation and quality mapping |
| `docs/TEST_RESULTS.md` | Test results |
| `docs/TEST_RESULTS_HARDENED.md` | Hardened test results |
| `docs/CHANGELOG.md` | Release history |

---

# v2.2.x Roadmap

The v2.1.2 release establishes the foundation for deeper adaptive Zero Trust enforcement.

## Priority 1 — Continuous Verification Integration

- Deeper integration between the continuous verifier and PDP
- More event-driven verification
- Stronger session response mechanisms
- Better handling of context changes between requests

```text
Context Change
     │
     ▼
Continuous Verifier
     │
     ▼
Risk Engine
     │
     ▼
PDP
     │
     ├── ALLOW
     ├── RESTRICT
     └── REVOKE
```

## Priority 2 — Risk-Based Enforcement

- More granular thresholds
- Better policy integration
- Improved risk auditability
- More negative-control tests
- Better explainability of decisions

## Priority 3 — Device Trust

- Stronger enrollment
- Improved device lifecycle management
- Better posture verification
- Integration with external device-management systems

## Priority 4 — High Availability

- Shared revocation state
- Shared audit state
- Distributed rate limiting
- Multi-instance service support
- Redis/shared backend integration

## Priority 5 — Control Plane

- Improved real-time visibility
- Better risk visualization
- Session lifecycle controls
- Enhanced audit exploration
- Operational dashboards
- Better device/network correlation

## Priority 6 — Testing and Evaluation

Measure:

| Metric | Purpose |
|---|---|
| Detection latency | Time to identify changed/suspicious context |
| Decision latency | Time to evaluate updated policy |
| Revocation latency | Time from critical risk to session termination |
| False positives | Legitimate users incorrectly restricted |
| False negatives | Risky activity incorrectly allowed |
| Concurrent sessions | Operational scalability |
| Request throughput | Gateway performance |

---

# Recommended v2.2 Development Strategy

The strongest next step is not simply adding more features.

The goal should be to make the existing components work together as a coherent adaptive Zero Trust enforcement system.

```text
                 v2.1.2 Foundation
                        │
                        ▼
             ┌────────────────────┐
             │ Continuous Context │
             └─────────┬──────────┘
                       │
          ┌────────────┼────────────┐
          ▼            ▼            ▼
       Device       Network      Session
        Trust        Context       State
          │            │            │
          └────────────┼────────────┘
                       ▼
                 Risk Engine
                       │
                       ▼
                     PDP
                       │
                       ▼
                   Gateway
                       │
              ┌────────┼────────┐
              ▼        ▼        ▼
            ALLOW    RESTRICT  REVOKE
                       │
                       ▼
                 Control Plane
                       │
                       ▼
               Audit / Evidence
```

This turns the project from a collection of individual security features into an integrated continuous-trust enforcement system.

---

# Development Workflow

The repository's `main` branch is protected and changes are expected to go through Pull Requests.

## Recommended Branch Model

```text
                           ┌───────────────┐
                           │     main      │
                           │   v2.1.2      │
                           └───────┬───────┘
                                   │
                                   ▼
                          develop/v2.2.0
                                   │
               ┌───────────────────┼───────────────────┐
               ▼                   ▼                   ▼
        feature/continuous   feature/risk       feature/control
        -verification        -engine             -plane
               │                   │                   │
               └───────────────────┼───────────────────┘
                                   ▼
                              Pull Request
                                   │
                                   ▼
                            develop/v2.2.0
                                   │
                              Integration
                                   │
                              Full Testing
                                   │
                                   ▼
                              Pull Request
                                   │
                                   ▼
                                  main
                                   │
                                   ▼
                                v2.2.0
```

## Branch Naming

### Features

```text
feature/continuous-verification
feature/risk-engine-integration
feature/control-plane
feature/device-posture
feature/e2e-security-tests
```

### Fixes

```text
fix/session-revocation
fix/network-context
```

### Documentation

```text
docs/v2.2-architecture
```

### Testing

```text
test/security-regression
```

---

# Project Status

| Property | Value |
|---|---|
| Project | PyZTNA |
| Version | **v2.1.2** |
| Release | **Control Plane & Continuous Verification** |
| Platform | Windows |
| Python | 3.10+ |
| Architecture | Zero Trust Network Access |
| License | MIT |
| Status | Research / Experimental |

---

# Release History

| Version | Focus |
|---|---|
| `v2.0.0` | Earlier project baseline |
| `v2.0.1` | Incremental project release |
| `v2.0.2` | Incremental project release |
| `v2.1.0` | Security and functionality progression |
| `v2.1.1` | Security hardening pass |
| `v2.1.2` | Control Plane, continuous verification, risk/context integration and security simulation |

---

# Release v2.1.2

The current GitHub release is:

**PyZTNA v2.1.2 — Control Plane & Continuous Verification**

The release includes:

- Django Control Plane
- Context-aware risk scoring
- Continuous verification
- Network detection
- Network context
- Session visibility
- Security simulation
- Expanded device and policy visibility
- Control Plane tests
- Updated documentation

---

# Academic and Evaluation Notes

For academic evaluation, map every claimed quality characteristic to:

1. A concrete implementation
2. A test or experiment
3. A measurable result
4. The relevant documentation

Example:

| Quality Area | ZTNA Control | Evidence |
|---|---|---|
| Security — Confidentiality | mTLS + authorization | Gateway/resource tests |
| Security — Authentication | MFA + RS256 tokens | IdP tests |
| Security — Authorization | ABAC + risk-aware PDP | Policy tests |
| Security — Non-repudiation / integrity evidence | Hash-chained audit log | Audit verification |
| Device trust | Device posture + cryptographic attestation | Attestation tests |
| Continuous trust | Continuous verification | Gateway/verifier tests |
| Operational visibility | Django Control Plane | Control Plane tests |
| Risk awareness | Risk engine | Risk/security simulation tests |

The exact claims should remain aligned with the evidence documented in the repository.

---

# Portfolio and Interview Value

The project contains several technically meaningful areas suitable for interview discussion:

- Implementing an IdP and MFA flow
- Designing ABAC authorization
- Migrating from HS256 to RS256
- Implementing mTLS and an internal CA
- Device attestation and TPM-backed keys
- Token binding
- Revocation
- Tamper-evident logging
- Continuous verification
- Risk-aware authorization
- Network context
- Django Control Plane integration
- Multi-host deployment
- Security simulation
- Windows-specific infrastructure debugging

The repository's changelog also documents infrastructure/security issues encountered during development, including:

- Windows pipe-buffer deadlock
- OneDrive `os.replace()` failure
- Silent TPM-attestation downgrade

These are useful examples of debugging real infrastructure behavior rather than only implementing a green-path prototype.

---

# License

MIT License.

See the repository's:

```text
LICENSE
```

for the complete license text.
