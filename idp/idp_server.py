"""
Identity Provider (IdP) -- the authentication authority of the ZTNA system.

Responsibilities:
  1. Verify username + password (bcrypt-hashed at rest), via a pluggable
     auth backend (this hardening revision -- idp/auth_backends.py; local
     directory by default, LDAP-backed optionally).
  2. Verify a TOTP one-time code (RFC 6238 second factor) -- real MFA.
  3. Rate-limit repeated failed login attempts (this hardening revision --
     common/rate_limiter.py; the original design had no brute-force
     protection on this endpoint).
  4. Accept a self-reported device trust score and embed it, alongside
     the user's role, in a short-lived RS256-signed JWT (this hardening
     revision -- common/jwt_utils.py).
  5. Optionally verify a cryptographic device-attestation signature
     (idp/device_registry.py) and embed the resulting `attested` boolean.
  6. Log every authentication attempt (success AND failure) to the
     tamper-evident audit trail (common/audit_log.py).

The IdP does NOT decide whether a user may reach a given resource -- that is
the Policy Decision Point's job (pdp/policy_engine.py), invoked per-request
by the Gateway.

Run:
    python -m idp.idp_server
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common.http_utils import JSONRequestHandler, serve
from common.config import (IDP_HOST, IDP_PORT, IDP_BIND_HOST, ROLE_LEVELS,
                            TOKEN_BINDING_ENABLED, BOOT_INTEGRITY_ENABLED,
                            SIGNED_POSTURE_ENABLED)
from common.jwt_utils import issue_token
from common.audit_log import log_event
from common.totp import verify_totp
from common import rate_limiter, obs, tpm_quote, signed_posture
from idp.auth_backends import get_backend
from idp import device_registry


class IdPHandler(JSONRequestHandler):
    routes = {
        ("POST", "/login"): "handle_login",
        ("POST", "/enroll"): "handle_enroll",
        ("POST", "/challenge"): "handle_challenge",
        ("GET", "/health"): "handle_health",
    }

    def handle_health(self, params, body):
        return 200, {"status": "ok", "service": "idp"}

    def handle_enroll(self, params, body):
        client_ip = self.client_address[0]
        device_id = body.get("device_id", "")
        public_key_pem = body.get("public_key_pem", "")
        hardware_backed = bool(body.get("hardware_backed", False))
        if not device_id or not public_key_pem:
            return 400, {"error": "device_id_and_public_key_required"}

        try:
            record = device_registry.register_device(device_id, public_key_pem, hardware_backed)
        except ValueError as e:
            # Malformed key material -- reject rather than storing something
            # unusable that fails confusingly at attestation time instead.
            log_event(event="device_enrollment", device_id=device_id, source_ip=client_ip,
                      decision="deny", reason="invalid_public_key")
            return 400, {"error": "invalid_public_key", "detail": str(e)}

        status = record["status"]

        # Measured-boot attestation (device-trust revision): capture the
        # device's signed PCR values as the known-good reference. Verified
        # signature-only -- there is no reference to compare against yet,
        # so this is trust-on-first-use by construction (the same property
        # the enrollment flow itself has; device approval is the
        # compensating control). A rejected quote does NOT fail enrollment
        # -- the device simply has no reference, and any resource requiring
        # one will deny it with `boot_integrity_required`.
        if BOOT_INTEGRITY_ENABLED:
            pcr_quote = body.get("pcr_quote")
            if pcr_quote:
                if tpm_quote.verify_quote_signature(public_key_pem, pcr_quote):
                    tpm_quote.store_pcr_reference(device_id, pcr_quote["pcrs"],
                                                  source="enrollment", captured_at=time.time())
                    obs.info("idp", "boot_reference_captured", device_id=device_id,
                             detail="PCR reference stored at enrollment")
                else:
                    obs.warning("idp", "boot_reference_rejected", device_id=device_id,
                                detail="enrollment quote signature invalid; "
                                       "no boot-integrity reference stored")

        # An enrollment that lands in `pending` is NOT a success from the
        # caller's point of view, and reporting 200 "enrolled" would let an
        # agent believe it is attested when it is not -- precisely the silent
        # security degradation docs/CHANGELOG.md warns about. 202 Accepted
        # says "received, not yet in force".
        log_event(event="device_enrollment", device_id=device_id, source_ip=client_ip,
                  decision="allow" if status == device_registry.STATUS_APPROVED else "pending",
                  reason=f"enrolled_{status}", thumbprint=record["thumbprint"][:16])

        if status == device_registry.STATUS_APPROVED:
            return 200, {"status": "enrolled", "device_id": device_id,
                         "approval_status": status, "thumbprint": record["thumbprint"]}
        return 202, {
            "status": "pending_approval",
            "device_id": device_id,
            "approval_status": status,
            "thumbprint": record["thumbprint"],
            "detail": ("Device enrolled but awaiting administrator approval. "
                       "Attested logins are refused until then. "
                       "An administrator approves with: "
                       f"python -m tools.manage_devices --approve {device_id}"),
        }

    def handle_challenge(self, params, body):
        device_id = body.get("device_id", "")
        if not device_id:
            return 400, {"error": "device_id_required"}
        if not device_registry.is_enrolled(device_id):
            return 404, {"error": "device_not_enrolled"}
        nonce_b64 = device_registry.issue_challenge(device_id)
        return 200, {"nonce": nonce_b64, "expires_in": device_registry.CHALLENGE_TTL_SECONDS}

    def handle_login(self, params, body):
        client_ip = self.client_address[0]
        username = body.get("username", "")
        password = body.get("password", "")
        otp = body.get("otp", "")
        device_trust_score = body.get("device_trust_score")
        device_id_override = body.get("device_id")
        attestation_signature = body.get("attestation_signature")  # base64, optional

        # 0) Rate limit / lockout check -- BEFORE touching credentials, so
        #    a locked-out account doesn't leak timing information about
        #    whether the password/OTP that follows would have been right.
        locked, retry_after = rate_limiter.is_locked_out(username)
        if locked:
            log_event(event="authentication", username=username, source_ip=client_ip,
                      decision="deny", reason="account_locked")
            return 429, {"error": "account_locked", "retry_after_seconds": round(retry_after, 1)}

        backend = get_backend()
        user = backend.get_user(username)

        # 1) Password check
        if not user or not backend.verify_password(username, password):
            rate_limiter.record_failure(username)
            log_event(event="authentication", username=username, source_ip=client_ip,
                      decision="deny", reason="invalid_credentials")
            return 401, {"error": "invalid_credentials"}

        # 2) MFA (TOTP) check
        if not verify_totp(user["totp_secret"], otp):
            rate_limiter.record_failure(username)
            log_event(event="authentication", username=username, source_ip=client_ip,
                      decision="deny", reason="invalid_otp")
            return 401, {"error": "invalid_otp"}

        # 3) Device posture must be present and numeric.
        if not isinstance(device_trust_score, (int, float)):
            log_event(event="authentication", username=username, source_ip=client_ip,
                      decision="deny", reason="missing_device_posture")
            return 400, {"error": "missing_device_posture"}

        rate_limiter.record_success(username)

        device_id = device_id_override or user.get("device_id") or f"unknown-{username}"
        role = user["role"]

        # 3.5) Signed posture report + measured-boot quote (device-trust
        # revision), verified BEFORE the consuming attestation check below.
        # There is one challenge nonce and three consumers -- attestation,
        # posture report, boot quote -- so the non-consuming checks run
        # first and the consuming one last. This ordering is load-bearing:
        # a replayed old report/quote fails precisely because its nonce is
        # no longer the outstanding one (or the challenge is gone entirely).
        posture_verified = False
        boot_integrity = tpm_quote.QUOTE_UNAVAILABLE
        token_score = int(device_trust_score)

        record = device_registry.get_device(device_id)

        if SIGNED_POSTURE_ENABLED and body.get("posture_report") and record:
            envelope = body["posture_report"]
            nonce_b64 = envelope.get("nonce", "") if isinstance(envelope, dict) else ""
            if not device_registry.check_challenge(device_id, nonce_b64):
                obs.warning("idp", "posture_rejected", device_id=device_id,
                            reason="nonce_mismatch",
                            detail="report nonce is not this login's outstanding challenge")
            else:
                ok, report, reason = signed_posture.verify_posture_report(
                    record["public_key_pem"], envelope)
                if ok:
                    posture_verified = True
                    # The verified report wins over the plain self-reported
                    # field, so the score in the token is always the one
                    # that was actually checked.
                    token_score = report["score"]
                else:
                    obs.warning("idp", "posture_rejected", device_id=device_id,
                                reason=reason)
        elif SIGNED_POSTURE_ENABLED and body.get("posture_report") and not record:
            obs.info("idp", "posture_rejected", device_id=device_id,
                     reason="device_not_enrolled",
                     detail="cannot verify a signed report without an enrolled device key")

        if BOOT_INTEGRITY_ENABLED and body.get("pcr_quote") and record:
            quote = body["pcr_quote"]
            nonce_b64 = quote.get("nonce", "") if isinstance(quote, dict) else ""
            if not device_registry.check_challenge(device_id, nonce_b64):
                boot_integrity = tpm_quote.QUOTE_INVALID_SIGNATURE
                obs.warning("idp", "boot_quote_rejected", device_id=device_id,
                            reason="nonce_mismatch",
                            detail="quote nonce is not this login's outstanding challenge")
            else:
                boot_integrity = tpm_quote.quote_status(
                    record["public_key_pem"], quote,
                    tpm_quote.get_pcr_reference(device_id))
        elif BOOT_INTEGRITY_ENABLED and body.get("pcr_quote") and not record:
            boot_integrity = tpm_quote.QUOTE_INVALID_SIGNATURE
            obs.info("idp", "boot_quote_rejected", device_id=device_id,
                     reason="device_not_enrolled",
                     detail="cannot verify a quote without an enrolled device key")

        # 4) Optional cryptographic attestation.
        attested = False
        hardware_backed = False
        if attestation_signature:
            attested = device_registry.verify_and_consume(device_id, attestation_signature)
            if attested:
                # GAP-02: surface whether THIS attestation came from a
                # TPM-backed key vs. a software fallback, so policy can
                # require the former for sensitive resources instead of
                # treating every attested login as equally strong.
                device_record = device_registry.get_device(device_id)
                hardware_backed = bool(device_record and device_record.get("hardware_backed"))

        # 5) Token binding: pin the token to this device's key, but only if
        #    the device is enrolled AND approved. Binding a token to a key
        #    the Gateway will not accept would lock the user out with a
        #    confusing error rather than failing at enrollment where the
        #    real problem is.
        cnf_jkt = None
        if TOKEN_BINDING_ENABLED:
            record = device_registry.get_device(device_id)
            if record and record.get("status") == device_registry.STATUS_APPROVED:
                cnf_jkt = record.get("thumbprint")

        amr = ["pwd", "otp"]
        if attested:
            amr.append("device")

        token_data = issue_token(
            username=username,
            role=role,
            device_id=device_id,
            device_trust_score=token_score,
            attested=attested,
            hardware_backed=hardware_backed,
            cnf_jkt=cnf_jkt,
            amr=amr,
            boot_integrity=boot_integrity,
            posture_verified=posture_verified,
        )

        log_event(event="authentication", username=username, source_ip=client_ip,
                  decision="allow", reason="mfa_ok", role=role, role_level=ROLE_LEVELS.get(role, 0),
                  device_id=device_id, device_trust_score=token_score, attested=attested,
                  boot_integrity=boot_integrity, posture_verified=posture_verified,
                  jti=token_data["claims"]["jti"], token_bound=bool(cnf_jkt),
                  correlation_id=obs.get_correlation_id())

        return 200, token_data


if __name__ == "__main__":
    serve(IdPHandler, IDP_BIND_HOST, IDP_PORT, use_tls=True, service_name="idp",
          cert_sans=[IDP_HOST])
