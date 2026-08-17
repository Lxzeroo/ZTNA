"""
Signed, replay-protected runtime posture reports.

The problem
-----------
The device posture report (AV running, firewall on, disk encryption, OS
support -- agent/device_posture.py) travelled as a plain self-reported
score in the login body. Anyone in control of the endpoint could send
"score: 95" while running with no protections. common/tpm_quote.py makes
BOOT state independently checkable; this module makes the RUNTIME report
authentic and fresh -- it can no longer be forged by a different actor or
replayed from an earlier, healthier moment. What it does NOT do is make
the measurements themselves independent: the agent still measures its own
host, so a fully compromised endpoint can still sign a report describing
whatever fiction it likes. That residual gap is the external-attestation
(EDR/MDM) axis, noted rather than hidden.

The mechanism
-------------
The report is signed with the ENROLLED device key -- the same key, and the
same signing primitive, used for attestation challenges and token-binding
proofs (agent/device_attestation.sign_bytes). The signed payload is:

    canonical_json(report) + b"|" + nonce_b64

where the nonce is the IdP's own /challenge nonce for this login:
server-issued, single-use, 30-second TTL. Binding to it means:

  * an old report captured from a previous login cannot be replayed -- the
    nonce it was signed over is consumed the moment that login's
    attestation is verified (idp/device_registry.check_challenge rejects
    any nonce that is not the outstanding one);
  * a report cannot be replayed against a different device_id -- the IdP
    verifies against the registered public key of the device named in the
    login.

This is deliberately stronger than common/token_binding.py's client-chosen
nonce: that proof happens per request, where a challenge round-trip would
be too expensive; here a challenge already exists in the login flow, so we
use it. No new key material, no new signing scheme, no new dependency.

The envelope travelling in the POST /login body:

    "posture_report": {
      "report":    {"score": 95, "checks": {...}},   # agent/device_posture output
      "nonce":     "<base64 challenge nonce>",
      "signature": "<base64 signature over canonical_json(report)|nonce>"
    }

Honest scope
------------
  * Authenticity and freshness are verifiable; CONTENT is still
    self-measured (see above). Policy gates on the `posture_verified`
    claim, not on the checks inside the report.
  * When the device is not enrolled (no attestation this login), there is
    no key to verify against and no challenge to bind to -- the IdP marks
    the report unverified, exactly as if it were absent.
"""
import base64
import json

from common import obs


def build_posture_payload(report: dict, nonce_b64: str) -> bytes:
    """The exact byte string both sides sign/verify.

    json.dumps options are pinned (sort_keys, compact separators,
    ensure_ascii default) so agent and IdP produce identical bytes for any
    nested report dict. Single definition, shared for the same reason
    common/token_binding.py exports build_proof_payload.
    """
    canonical = json.dumps(report, sort_keys=True, separators=(",", ":"))
    return canonical.encode("utf-8") + b"|" + nonce_b64.encode("utf-8")


def verify_posture_report(public_key_pem: str, envelope) -> tuple:
    """Verify a posture-report envelope against a device public key.

    Returns (ok: bool, report: dict|None, reason: str) with reason one of
    "ok", "malformed", "signature_invalid". Never raises: the caller's job
    is to decide policy consequences, not to catch exceptions.
    """
    from idp.device_registry import verify_signature

    if not isinstance(envelope, dict):
        return False, None, "malformed"

    report = envelope.get("report")
    nonce_b64 = envelope.get("nonce")
    signature_b64 = envelope.get("signature")
    if (not isinstance(report, dict)
            or not isinstance(report.get("score"), (int, float))
            or not isinstance(nonce_b64, str) or not nonce_b64
            or not isinstance(signature_b64, str) or not signature_b64):
        return False, None, "malformed"

    try:
        signature = base64.b64decode(signature_b64)
    except (ValueError, TypeError):
        return False, None, "malformed"

    payload = build_posture_payload(report, nonce_b64)
    if not verify_signature(public_key_pem, signature, payload):
        obs.warning("idp", "posture_report_signature_invalid")
        return False, None, "signature_invalid"

    # Normalize the score for claim assembly; keep the rest of the report
    # as-sent (it is self-measured either way -- see module docstring).
    normalized = dict(report)
    normalized["score"] = int(report["score"])
    return True, normalized, "ok"
