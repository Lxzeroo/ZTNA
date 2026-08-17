"""
Measured-boot (PCR) quote verification and the boot-integrity reference store.

The problem
-----------
The device trust score in ABAC decisions was self-reported: the agent
measured its own host and sent a plain number, so anything in control of
the endpoint could claim "healthy". This module is half of the fix
(the other half is common/signed_posture.py): boot-chain state is measured
by the TPM BEFORE the agent process ever runs, and those measurements land
in Platform Configuration Registers (PCRs) that user-mode code cannot
rewrite -- it can only read them.

The mechanism
-------------
The agent reads PCRs 0-7 (firmware, boot configuration, boot manager,
bootloader, GPT, Secure Boot state) via the platform's own interfaces --
Windows TBS API through ctypes, Linux /sys/kernel/security/tpm0/pcrs --
serializes them together with a nonce and timestamp, and signs the result
with the ENROLLED device key (agent/device_attestation.py, TPM-backed on
Windows hardware). No new dependency, no second key hierarchy.

The IdP:
  * at ENROLLMENT stores the signed PCRs as the "known-good" reference for
    that device (verify_quote_signature -- signature only, since no
    reference exists yet; trust-on-first-use, the same property the
    enrollment flow itself has, documented honestly below);
  * at LOGIN compares the incoming quote against that reference
    (quote_status) and bakes the outcome into the token's `boot_integrity`
    claim: verified | mismatch | unavailable | invalid_signature.
    `pdp/policy_engine.py` can then deny on this signal alone, regardless
    of the (still self-measured) posture score.

Re-baselining: a legitimate firmware or OS update changes PCRs and the next
login reports `mismatch`. The remedy is re-enrolling the device (the agent
sends a fresh quote with /enroll, overwriting the reference) -- an operator
action, deliberately, because a boot-state change is exactly what an admin
should have to acknowledge.

Honest scope
------------
  * PCR values are READ BY THE AGENT and signed with the device key. They
    are not a TPM2_Quote signed by an attestation key inside the TPM, and
    there is no AK certificate chain. A fully compromised kernel can feed
    the agent whatever values it wants -- this binds boot state to the
    device key, it does not prove the TPM itself vouched for it. A full
    quote + AK chain is future work (docs/DEVICE_ATTESTATION.md).
  * The reference is captured at enrollment, which is itself TOFU for a
    device nobody has approved yet. Approval (ZTNA_REQUIRE_DEVICE_APPROVAL)
    is the compensating control: a reference only becomes usable after an
    admin approves the device that presented it.
  * Exact-match comparison is deliberately fail-closed. It errs on the side
    of `mismatch` (a denied, re-baselinable login) rather than silently
    accepting drift.
  * PCRs are only read where the platform exposes them (Windows TBS, Linux
    sysfs). macOS and TPM-less CI runners produce no quote at all; the
    agent degrades to "no quote" with a loud warning, and policy decides
    what that means via `require_boot_integrity` (default off).
"""
import base64
import time

from common import obs
from common.storage import get_backend

NAMESPACE = "pcr_references"
PCR_BANK = "sha256"
PCR_COUNT = 8  # PCRs 0-7: firmware, boot config, boot manager, bootloader, GPT, Secure Boot

QUOTE_VERIFIED = "verified"
QUOTE_MISMATCH = "mismatch"
QUOTE_UNAVAILABLE = "unavailable"
QUOTE_INVALID_SIGNATURE = "invalid_signature"


def canonical_quote_payload(pcrs: list, nonce_b64: str, timestamp: int) -> bytes:
    """The exact byte string both sides sign/verify.

    Single definition, imported by the agent and the IdP, so the two can
    never disagree about field order or serialization -- a mismatch there
    fails as "invalid signature", which is a genuinely miserable thing to
    debug (same reason common/token_binding.py exports
    build_proof_payload).
    """
    import json
    payload = json.dumps(
        {"pcrs": pcrs, "nonce": nonce_b64, "timestamp": timestamp},
        sort_keys=True, separators=(",", ":"),
    )
    return payload.encode("utf-8")


def _valid_quote_shape(quote) -> bool:
    pcrs = quote.get("pcrs")
    return (
        isinstance(pcrs, list) and len(pcrs) == PCR_COUNT
        and all(isinstance(v, str) and v for v in pcrs)
        and isinstance(quote.get("nonce"), str) and bool(quote["nonce"])
        and isinstance(quote.get("timestamp"), (int, float))
        and isinstance(quote.get("signature"), str) and bool(quote["signature"])
    )


def verify_quote_signature(public_key_pem: str, quote: dict) -> bool:
    """Verify the quote's signature over its canonical payload, with the
    presented public key. No reference comparison.

    This is the ENROLLMENT-time check: there is no reference to compare
    against yet, so all that can be established is that the sender holds
    the private key for the key being enrolled. Anything stronger would
    require a pre-existing trust anchor, which enrollment by definition
    does not have.
    """
    from idp.device_registry import verify_signature

    if not isinstance(quote, dict) or not _valid_quote_shape(quote):
        obs.warning("idp", "boot_quote_malformed",
                    detail="quote missing pcrs/nonce/timestamp/signature")
        return False

    try:
        signature = base64.b64decode(quote["signature"])
    except (ValueError, TypeError):
        obs.warning("idp", "boot_quote_malformed", detail="signature not base64")
        return False

    payload = canonical_quote_payload(quote["pcrs"], quote["nonce"],
                                      int(quote["timestamp"]))
    if not verify_signature(public_key_pem, signature, payload):
        obs.warning("idp", "boot_quote_signature_invalid")
        return False
    return True


def _normalize(pcrs: list) -> list:
    return [str(v).strip().lower() for v in pcrs]


def quote_status(public_key_pem: str, quote: dict, reference: dict) -> str:
    """Classify a login-time quote against this device's stored reference.

    Returns one of QUOTE_* -- `verified` only when the signature checks out
    AND every PCR matches the reference exactly. Every other outcome has a
    distinct, policy-consumable status so a denial can say precisely what
    failed rather than a generic "boot problem".
    """
    if not verify_quote_signature(public_key_pem, quote):
        return QUOTE_INVALID_SIGNATURE

    if not reference:
        obs.info("idp", "boot_quote_no_reference",
                 detail="device has no captured boot-integrity reference")
        return QUOTE_UNAVAILABLE

    expected = _normalize(reference.get("pcrs") or [])
    actual = _normalize(quote["pcrs"])
    if actual != expected:
        obs.warning("idp", "boot_quote_mismatch",
                    detail="PCRs differ from the reference captured at enrollment "
                           "(firmware/OS update? re-enroll to re-baseline)")
        return QUOTE_MISMATCH

    obs.info("idp", "boot_quote_verified")
    return QUOTE_VERIFIED


def store_pcr_reference(device_id: str, pcrs: list, source: str = "enrollment",
                        captured_at: float = None) -> None:
    get_backend().set(NAMESPACE, device_id, {
        "pcrs": _normalize(pcrs),
        "bank": PCR_BANK,
        "source": source,
        "captured_at": captured_at if captured_at is not None else time.time(),
    })


def get_pcr_reference(device_id: str):
    return get_backend().get(NAMESPACE, device_id)


def delete_pcr_reference(device_id: str) -> None:
    get_backend().delete(NAMESPACE, device_id)


def reference_age_seconds(device_id: str):
    """Age of the stored reference, or None when absent. Shown by
    tools/manage_devices.py so an admin can see how stale a baseline is."""
    ref = get_pcr_reference(device_id)
    if not ref:
        return None
    return time.time() - float(ref.get("captured_at") or 0)


def reset_for_tests() -> None:
    get_backend().replace_namespace(NAMESPACE, {})
