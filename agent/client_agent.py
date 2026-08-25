#!/usr/bin/env python3
"""
ZTNA Client Agent -- runs on the endpoint (a Windows laptop in the real
deployment) and is the only piece of software a user interacts with.

What it does, matching the flow a real ZTNA client (Ziti Desktop Edge,
Tailscale, etc.) goes through under the hood:

  1. Run a local device posture check (agent/device_posture.py).
  2. Authenticate to the Identity Provider with password + TOTP MFA,
     submitting the current posture score.
  3. Receive a short-lived signed token.
  4. Present that token to the Gateway to reach a specific resource.
  5. (--watch mode) Repeat the cycle forever, so the demo can show a
     previously-authorized session being cut off the moment the device's
     posture drops or the token simply ages out -- proving verification is
     continuous, not a one-time login.

Usage examples:
    python -m agent.client_agent --user alice --resource docs-app --demo
    python -m agent.client_agent --user bob --resource finance-app --demo --watch
    python -m agent.client_agent --user carol --resource finance-app --demo --simulate-compromised
"""
import argparse
import base64
import getpass
import json
import os
import secrets
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import requests
# BUG-02 fix: requests now verifies against the internal CA (_VERIFY below)
# on every call in this module, so urllib3's InsecureRequestWarning
# suppression is no longer needed.

from common.config import (IDP_HOST, IDP_PORT, GATEWAY_HOST, GATEWAY_PORT, CA_CERT_PATH,
                            BOOT_INTEGRITY_ENABLED, SIGNED_POSTURE_ENABLED)
from common.totp import current_totp
from common.tls_utils import scheme as _tls_scheme
from common import token_binding
from agent.device_posture import compute_trust_score, build_signed_posture_report
from agent import device_attestation

_SCHEME = _tls_scheme()
IDP_URL = f"{_SCHEME}://{IDP_HOST}:{IDP_PORT}"
GATEWAY_URL = f"{_SCHEME}://{GATEWAY_HOST}:{GATEWAY_PORT}"
# BUG-02 (bug/gap report) applied here too, not just in the test suite:
# verify against the project's internal CA instead of skipping certificate
# verification. scheme() is always "https" (see common/tls_utils.py), so
# CA_CERT_PATH is always available by the time this runs.
_VERIFY = CA_CERT_PATH


def _demo_secret_lookup(username: str) -> str:
    """Only used with --demo. In a real deployment the agent never has
    access to the TOTP seed -- the user reads the 6-digit code off their
    own authenticator app and types it in (see the `else` branch below)."""
    from idp.users_db import USERS
    return USERS[username]["totp_secret"]


def _do_attestation(device_id: str, simulate_compromised: bool = False):
    """Enroll this device's attestation key (idempotent) with the IdP, then
    complete a fresh challenge-response proving possession of the private
    key. Alongside the signature, builds the measured-boot PCR quote and
    the signed posture report, all three bound to the SAME single-use
    challenge nonce (device-trust revision -- see common/tpm_quote.py and
    common/signed_posture.py).

    Returns a dict {"attestation_signature", "pcr_quote", "posture_report"};
    any piece may be None when it could not be produced (no TPM, pending
    approval, signing failure), and the login proceeds without it exactly
    as before this feature existed."""
    result = {"attestation_signature": None, "pcr_quote": None, "posture_report": None}
    try:
        enroll_info = device_attestation.ensure_enrolled(device_id)
        mode = enroll_info["mode"]
        hardware_backed = enroll_info["hardware_backed"]
        print(f"[agent] device attestation key ready (mode={mode}, "
              f"hardware_backed={hardware_backed})")

        enroll_body = {
            "device_id": device_id,
            "public_key_pem": enroll_info["public_key_pem"],
            "hardware_backed": hardware_backed,
        }
        # Measured-boot reference capture happens AS PART OF enrollment, not
        # as a separate admin step. The enrollment quote signs a
        # client-generated nonce: no server challenge exists yet, and the
        # reference is trust-on-first-use by design (common/tpm_quote.py).
        if BOOT_INTEGRITY_ENABLED:
            client_nonce = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
            enroll_quote = device_attestation.build_pcr_quote(
                device_id, client_nonce, hardware_backed)
            if enroll_quote:
                enroll_body["pcr_quote"] = enroll_quote
                print("[agent] measured-boot PCRs read OK -- sending boot-integrity "
                      "reference quote with enrollment")

        enroll_resp = requests.post(f"{IDP_URL}/enroll", json=enroll_body,
                                    verify=_VERIFY, timeout=5)

        # 202 = enrolled but awaiting administrator approval. Say so plainly
        # and print the exact command needed, rather than letting the user
        # discover it later as an unexplained "attestation_required" denial.
        if enroll_resp.status_code == 202:
            info = enroll_resp.json()
            print(f"[agent] device is enrolled but NOT YET APPROVED "
                  f"(thumbprint {info.get('thumbprint', '')[:16]}...)")
            print(f"[agent] an administrator must run:")
            print(f"[agent]     python -m tools.manage_devices --approve {device_id}")
            print(f"[agent] until then this device cannot attest, and resources "
                  f"requiring attestation will deny access.")
            return result

        chal = requests.post(f"{IDP_URL}/challenge", json={"device_id": device_id},
                              verify=_VERIFY, timeout=5)
        if chal.status_code != 200:
            print(f"[agent] attestation challenge failed: {chal.status_code} {chal.text} "
                  f"-- continuing without attestation")
            return result
        nonce_b64 = chal.json()["nonce"]

        result["attestation_signature"] = device_attestation.sign_nonce(
            device_id, nonce_b64, hardware_backed
        )

        if BOOT_INTEGRITY_ENABLED:
            result["pcr_quote"] = device_attestation.build_pcr_quote(
                device_id, nonce_b64, hardware_backed)
        if SIGNED_POSTURE_ENABLED:
            result["posture_report"] = build_signed_posture_report(
                device_id, nonce_b64, hardware_backed,
                simulate_compromised=simulate_compromised)
            if result["posture_report"]:
                print("[agent] posture report signed and bound to this login's challenge")
        return result
    except Exception as e:  # noqa: BLE001
        print(f"[agent] attestation unavailable ({e}) -- continuing without it")
        return result


def authenticate(username: str, password: str, demo: bool, simulate_compromised: bool,
                  use_attestation: bool = True):
    posture = compute_trust_score(device_id=username, simulate_compromised=simulate_compromised)
    print(f"[agent] device posture check -> score={posture['score']} checks={posture['checks']}")

    if demo:
        otp = current_totp(_demo_secret_lookup(username))
        print(f"[agent] (--demo) computed current TOTP code locally: {otp}")
    else:
        otp = input("Enter 6-digit authenticator code: ").strip()

    device_id = device_attestation.get_local_device_id()
    attestation = _do_attestation(device_id, simulate_compromised) if use_attestation else {}

    body = {
        "username": username,
        "password": password,
        "otp": otp,
        "device_trust_score": posture["score"],
        "device_id": device_id,
        "attestation_signature": attestation.get("attestation_signature"),
    }
    if attestation.get("pcr_quote"):
        body["pcr_quote"] = attestation["pcr_quote"]
    if attestation.get("posture_report"):
        body["posture_report"] = attestation["posture_report"]

    resp = requests.post(f"{IDP_URL}/login", json=body, verify=_VERIFY, timeout=5)

    if resp.status_code != 200:
        print(f"[agent] AUTH FAILED: {resp.status_code} {resp.json()}")
        return None
    data = resp.json()
    claims = data["claims"]
    attested = claims.get("attested", False)
    bound = bool(claims.get("cnf"))
    print(f"[agent] authenticated OK (attested={attested}, token_bound={bound}, "
          f"boot_integrity={claims.get('boot_integrity')}, "
          f"posture_verified={claims.get('posture_verified')}), "
          f"token expires in {data['expires_in']}s")
    if bound:
        print("[agent] token is bound to this device's key -- it cannot be used elsewhere")
    return data["access_token"]


def _build_device_proof(claims: dict, method: str, path: str):
    """Produce the X-Device-Proof headers for a bound token.

    Returns {} when the token carries no `cnf` claim, so an unenrolled or
    unapproved device keeps working exactly as before rather than being
    locked out by a feature it cannot participate in.
    """
    if not claims.get("cnf"):
        return {}
    try:
        device_id = device_attestation.get_local_device_id()
        info = device_attestation.ensure_enrolled(device_id)
        nonce = secrets.token_hex(16)
        timestamp = int(time.time())
        payload = token_binding.build_proof_payload(
            claims["jti"], method, path, timestamp, nonce
        )
        signature = device_attestation.sign_bytes(
            device_id, payload, info["hardware_backed"]
        )
        return {
            token_binding.PROOF_HEADER: base64.b64encode(signature).decode("ascii"),
            token_binding.PROOF_DATA_HEADER: base64.b64encode(payload).decode("ascii"),
        }
    except Exception as e:  # noqa: BLE001
        # Do not silently proceed unsigned -- the request will be denied at
        # the Gateway and "device_proof_missing" is a far more confusing
        # thing to debug than the actual signing error.
        print(f"[agent] WARNING: could not build device proof ({e}); "
              f"the Gateway will reject this bound token.")
        return {}


def _decode_claims_unverified(token: str) -> dict:
    """Read our own token's claims to decide whether a proof is needed.

    Unverified is fine here and only here: this is the client reading a
    token it was just handed, purely to shape its next request. Nothing is
    authorized on the basis of it -- the Gateway independently verifies the
    signature. Never use this pattern server-side.
    """
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload))
    except Exception:  # noqa: BLE001
        return {}


def request_resource(resource: str, token: str):
    path = f"/access/{resource}"
    headers = {"Authorization": f"Bearer {token}"}
    headers.update(_build_device_proof(_decode_claims_unverified(token), "GET", path))
    resp = requests.get(f"{GATEWAY_URL}{path}", headers=headers, verify=_VERIFY, timeout=5)
    return resp.status_code, resp.json()


def report_network_context(token: str):
    """Context-awareness revision: best-effort, non-fatal. A context
    report failing (network hiccup, older gateway without the route)
    must never block the access request it's informational for -- callers
    catch exceptions around this and continue."""
    from agent.network_detector import detect_network_type
    ctx = detect_network_type()
    resp = requests.post(f"{GATEWAY_URL}/context",
                          headers={"Authorization": f"Bearer {token}"},
                          json=ctx, verify=_VERIFY, timeout=5)
    return resp.status_code, ctx


def run_once(args):
    password = args.password or getpass.getpass(f"Password for {args.user}: ")
    token = authenticate(args.user, password, args.demo, args.simulate_compromised,
                          use_attestation=not args.no_attestation)
    if token is None:
        return
    try:
        _, ctx = report_network_context(token)
        print(f"[agent] reported network context: {ctx['network_type']} "
              f"(interface={ctx['interface']}, ip={ctx['ip_address']})")
    except Exception as e:  # noqa: BLE001 - informational only, see docstring
        print(f"[agent] network context report skipped: {e}")
    status, payload = request_resource(args.resource, token)
    verdict = "ALLOWED" if status == 200 else "DENIED"
    print(f"[agent] access to '{args.resource}': {verdict} (HTTP {status})")
    print(json.dumps(payload, indent=2))


def run_watch(args):
    password = args.password or getpass.getpass(f"Password for {args.user}: ")
    cycle = 0
    print(f"[agent] watch mode: re-authenticating every {args.interval}s. Ctrl+C to stop.")
    if args.compromise_after > 0:
        print(f"[agent] device will report itself COMPROMISED starting at cycle {args.compromise_after} "
              f"to demonstrate continuous verification revoking a previously-trusted session.")
    try:
        while True:
            cycle += 1
            compromised = args.simulate_compromised or (
                args.compromise_after > 0 and cycle >= args.compromise_after
            )
            print(f"\n--- cycle {cycle} ---")
            token = authenticate(args.user, password, args.demo, compromised,
                                  use_attestation=not args.no_attestation)
            if token is not None:
                try:
                    report_network_context(token)
                except Exception:  # noqa: BLE001 - informational only
                    pass
                status, payload = request_resource(args.resource, token)
                verdict = "ALLOWED" if status == 200 else "DENIED"
                print(f"[agent] access to '{args.resource}': {verdict} (HTTP {status}) -> {payload}")
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\n[agent] stopped.")


def main():
    parser = argparse.ArgumentParser(description="PyZTNA client agent")
    parser.add_argument("--user", required=True, help="username, e.g. alice/bob/carol/admin")
    parser.add_argument("--password", help="omit to be prompted securely")
    parser.add_argument("--resource", required=True, choices=["docs-app", "finance-app"])
    parser.add_argument("--demo", action="store_true",
                         help="auto-compute the TOTP code locally instead of prompting "
                              "(classroom convenience; not how a real deployment works)")
    parser.add_argument("--simulate-compromised", action="store_true",
                         help="force device posture checks to fail, to demo denial despite a valid role")
    parser.add_argument("--watch", action="store_true", help="repeat the auth+access cycle continuously")
    parser.add_argument("--interval", type=float, default=10.0, help="seconds between --watch cycles")
    parser.add_argument("--compromise-after", type=int, default=0,
                         help="in --watch mode, start reporting a compromised device at this cycle number")
    parser.add_argument("--no-attestation", action="store_true",
                         help="skip cryptographic device attestation entirely")
    args = parser.parse_args()

    if args.watch:
        run_watch(args)
    else:
        run_once(args)


if __name__ == "__main__":
    main()
