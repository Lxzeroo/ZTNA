"""
Thin wrapper around PyJWT for issuing and verifying the short-lived access
tokens used throughout the ZTNA demo.

Hardening revision (see docs/HARDENING.md): switched from HS256 (a single
secret shared between every service that issues OR verifies a token) to
RS256 (asymmetric) -- the Identity Provider holds the private key and is
the only service that can mint a valid token; the Gateway (and anything
else) only needs the public key to verify one. Compromising the Gateway
host no longer lets an attacker forge tokens, which was a named limitation
of the original design.

Every token also now carries a `jti` (JWT ID, a random unique value) so a
SPECIFIC token can be explicitly revoked (common/revocation.py) instead of
relying solely on the short TTL to bound a compromised session's lifetime.
"""
import time
import uuid
import jwt

from common.config import JWT_ALGORITHM, TOKEN_TTL_SECONDS
from common.rsa_utils import load_private_key_pem, load_public_key_pem
from common import token_store


def issue_token(username: str, role: str, device_id: str, device_trust_score: int,
                 attested: bool = False, hardware_backed: bool = False, cnf_jkt: str = None,
                 auth_time: int = None, amr: list = None,
                 boot_integrity: str = "unavailable", posture_verified: bool = False) -> dict:
    """Mint a short-lived access token.

    Four claims added in the production-readiness revision:

    `cnf`       RFC 7800 confirmation. Pins the token to the thumbprint of
                the device key that must sign a per-request proof
                (common/token_binding.py). Present only for enrolled,
                approved devices -- an unenrolled client would otherwise be
                issued a token it can never use.

    `auth_time` When the user last actually proved who they were, as
                opposed to `iat`, which is merely when this token was
                minted. The two diverge the moment token refresh exists,
                and step-up policy cares about the former. OpenID Connect
                defines `auth_time` with exactly this meaning.

    `amr`       Authentication methods used ("pwd", "otp", "device"). Lets a
                policy require *how* someone authenticated, not just that
                they did.

    `hardware_backed` (GAP-02) Whether this session's device attestation
                came from a TPM-backed key rather than a software fallback.
                Lets a resource's policy set `require_hardware_attestation`
                to demand the stronger guarantee instead of treating every
                attested login the same way.

    Two claims added in the device-trust revision (see
    docs/HARDENING.md's measured-boot pass section):

    `boot_integrity` The IdP's verdict on this login's signed PCR quote
                versus the reference captured at enrollment
                (common/tpm_quote.py): verified | mismatch | unavailable |
                invalid_signature. "unavailable" is the feature-absent
                default (no quote sent, or no reference on file), so old
                agents keep working.

    `posture_verified` Whether this login's posture score came from a
                signature-valid, nonce-fresh signed report
                (common/signed_posture.py) rather than the plain
                self-reported field. False is the feature-absent default.
    """
    now = int(time.time())
    jti = uuid.uuid4().hex
    exp = now + TOKEN_TTL_SECONDS
    claims = {
        "sub": username,
        "role": role,
        "device_id": device_id,
        "device_trust_score": device_trust_score,
        "attested": bool(attested),
        "hardware_backed": bool(hardware_backed),
        "boot_integrity": boot_integrity,
        "posture_verified": bool(posture_verified),
        "iat": now,
        "auth_time": int(auth_time if auth_time is not None else now),
        "amr": amr or ["pwd", "otp"],
        "exp": exp,
        "jti": jti,
    }
    if cnf_jkt:
        claims["cnf"] = {"jkt": cnf_jkt}
    token = jwt.encode(claims, load_private_key_pem(), algorithm=JWT_ALGORITHM)
    if isinstance(token, bytes):  # PyJWT <2.0 compatibility
        token = token.decode("utf-8")

    token_store.record_issued(jti, username, exp, device_id=device_id)

    return {"access_token": token, "token_type": "Bearer", "expires_in": TOKEN_TTL_SECONDS, "claims": claims}


class TokenError(Exception):
    pass


def verify_token(token: str) -> dict:
    """Raise TokenError with a human-readable reason on any failure. Only
    checks signature/expiry here -- revocation is a separate, explicit
    check the Gateway performs (common/revocation.py:is_revoked), since
    "signature valid" and "not revoked" are different questions with
    different failure-reporting needs for the audit log."""
    try:
        claims = jwt.decode(token, load_public_key_pem(), algorithms=[JWT_ALGORITHM])
        return claims
    except jwt.ExpiredSignatureError:
        raise TokenError("token_expired")
    except jwt.InvalidSignatureError:
        raise TokenError("token_signature_invalid")
    except jwt.DecodeError:
        raise TokenError("token_malformed")
    except Exception as e:  # noqa: BLE001 - surfaced to caller as a denial reason
        raise TokenError(f"token_invalid:{e}")
