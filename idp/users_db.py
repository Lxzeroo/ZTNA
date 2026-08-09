"""
Seed user directory for the demo Identity Provider (LocalAuthBackend, the
default -- see idp/auth_backends.py for this hardening revision's
pluggable-backend addition).

In a real deployment this would be Active Directory / Entra ID / a proper
user store (see idp/auth_backends.py:LDAPAuthBackend). For the classroom
demo it's an in-memory dict with bcrypt password hashes and a per-user
TOTP secret (second factor).

Demo credentials (also documented in README.md):
    alice / Intern#2026     (role: intern)
    bob   / Manager#2026    (role: finance_manager)
    carol / Manager#2026    (role: finance_manager)
    admin / Admin#2026      (role: admin)

GAP-13 (bug/gap report): these known/demo credentials and TOTP secrets are
fine for a classroom demo but become a real risk if this file is ever
reused as-is outside a controlled demonstration. Two things fix that
without touching the demo's zero-setup convenience:

  1. Every password and TOTP secret below can be overridden per-user with
     ZTNA_DEMO_PASSWORD_<USERNAME> / ZTNA_DEMO_TOTP_SECRET_<USERNAME>
     environment variables (uppercased username), so a real deployment
     rotates them without editing source.
  2. `preflight.py` (GAP-13 check) WARNs at service startup if any demo
     account is still on its shipped default password, so this doesn't
     silently ride into a non-demo deployment.
"""
import os

import bcrypt

_TOTP_SECRETS_DEFAULT = {
    "alice": "JBSWY3DPEHPK3PXPJBSWY3DP",
    "bob":   "KRSXG5CTMVRXEZLUEB2GK43F",
    "carol": "MFRGGZDFMZTWQ2LKNNWG23TP",
    "admin": "GEZDGNBVGY3TQOJQGEZDGNBV",
}

_PASSWORDS_DEFAULT = {
    "alice": "Intern#2026",
    "bob": "Manager#2026",
    "carol": "Manager#2026",
    "admin": "Admin#2026",
}

_ROLES = {
    "alice": "intern",
    "bob": "finance_manager",
    "carol": "finance_manager",
    "admin": "admin",
}

_DEVICE_IDS = {
    "alice": "WIN-LAPTOP-ALICE",
    "bob": "WIN-LAPTOP-BOB",
    "carol": "WIN-LAPTOP-CAROL",
    "admin": "WIN-LAPTOP-ADMIN",
}


def _hash(pw: str) -> bytes:
    return bcrypt.hashpw(pw.encode("utf-8"), bcrypt.gensalt())


def _password_for(username: str) -> str:
    return os.environ.get(f"ZTNA_DEMO_PASSWORD_{username.upper()}", _PASSWORDS_DEFAULT[username])


def _totp_secret_for(username: str) -> str:
    return os.environ.get(f"ZTNA_DEMO_TOTP_SECRET_{username.upper()}", _TOTP_SECRETS_DEFAULT[username])


# Names of accounts still running on the value shipped in this file --
# used by preflight.py to warn instead of failing silently. Computed once
# at import time since USERS below is also built once at import time.
DEFAULT_CREDENTIAL_USERS = [
    u for u in _PASSWORDS_DEFAULT
    if _password_for(u) == _PASSWORDS_DEFAULT[u] and _totp_secret_for(u) == _TOTP_SECRETS_DEFAULT[u]
]

USERS = {
    username: {
        "password_hash": _hash(_password_for(username)),
        "role": _ROLES[username],
        "totp_secret": _totp_secret_for(username),
        "device_id": _DEVICE_IDS[username],
    }
    for username in _PASSWORDS_DEFAULT
}


def verify_password(username: str, password: str) -> bool:
    user = USERS.get(username)
    if not user:
        return False
    return bcrypt.checkpw(password.encode("utf-8"), user["password_hash"])


def get_user(username: str) -> dict:
    return USERS.get(username)
