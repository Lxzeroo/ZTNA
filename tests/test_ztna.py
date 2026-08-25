"""
Integration test suite proving the ZTNA implementation actually enforces
the properties a Zero Trust Network Access system is supposed to guarantee.

This spins up all four services (IdP, Gateway, docs-app, finance-app) as
real subprocesses listening on real (loopback) sockets and drives them over
real HTTPS requests -- it is deliberately NOT a set of mocked unit tests.

Hardening revision (see docs/HARDENING.md): the original 19 tests are
preserved unchanged in intent (same scenarios, same expected outcomes);
what changed underneath is RS256 signing, mTLS-protected resources, and
the new TestHardenedTokens / TestTokenRevocation / TestRateLimiting /
TestAuditLogIntegrity / TestPolicyExternalization / TestMTLSIsolation
classes added at the bottom of this file.

Run:
    python -m unittest tests.test_ztna -v
    (or, if pytest is installed:  pytest tests/test_ztna.py -v)
"""
import atexit
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_ROOT)

# Short TTL so the token-expiry test doesn't need to sleep long.
os.environ.setdefault("ZTNA_TOKEN_TTL_SECONDS", "3")

import requests
# NOTE (BUG-02 fix): requests now verifies the server certificate against
# the project's internal CA (CA_CERT_PATH, see below) on every call in this
# suite instead of passing verify=False. urllib3.disable_warnings() is no
# longer needed -- if a genuine InsecureRequestWarning appears again it
# means a request slipped back to unverified TLS and should be fixed, not
# silenced.

from common.totp import current_totp
from common.tls_utils import scheme as _tls_scheme
from common.config import GATEWAY_CLIENT_CERT_CN, RESOURCES, CA_CERT_PATH
from idp.users_db import USERS

_SCHEME = _tls_scheme()
IDP_URL = f"{_SCHEME}://127.0.0.1:9000"
GATEWAY_URL = f"{_SCHEME}://127.0.0.1:9200"
ADMIN_URL = f"{_SCHEME}://127.0.0.1:9103"

_procs = {}
_service_logs = {}  # module name -> captured stdout/stderr file path
_log_handles = []   # kept alive so the OS handles outlive the subprocesses
_gateway_client_cert = None  # (cert_path, key_path), built once services can generate it


def _start(mod, env_extra=None):
    """Launch a service subprocess.

    `env_extra` (dict) merges additional environment variables over the
    inherited environment -- used by TestMultiInstance to point extra
    IdP/Gateway instances at their own ports, state directory and backend.

    stdout/stderr go to a temporary FILE, not a PIPE. This is not cosmetic.
    A pipe nobody reads has a finite buffer -- about 4 KB on Windows, 64 KB
    on Linux -- and once it fills, the child blocks forever inside write().
    The service simply stops answering, and every subsequent request fails
    with a connection timeout pointing at the network rather than at the
    real cause. A file has no such limit, and unlike DEVNULL it keeps the
    output available for diagnosing a service that failed to start.
    """
    fd, path = tempfile.mkstemp(prefix="ztna-test-",
                                suffix=f"-{mod.replace('.', '_')}.log")
    os.close(fd)
    _service_logs[mod] = path
    # Open a plain file object we control the lifetime of. NamedTemporaryFile
    # would be garbage-collected the moment this function returns, closing the
    # handle and emitting a ResourceWarning.
    log_handle = open(path, "w", encoding="utf-8", errors="replace")
    _log_handles.append(log_handle)
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    proc = subprocess.Popen(
        [sys.executable, "-u", "-m", mod],
        cwd=PROJECT_ROOT,
        stdout=log_handle, stderr=subprocess.STDOUT, text=True,
        env=env,
    )
    proc._ztna_log_path = path
    return proc


def _assert_ports_free(ports):
    """Refuse to run if a previous run left services holding our ports.

    Without this the suite is actively misleading. On Windows a fresh
    service can bind a port that a stale process already holds (see
    common/http_utils._ExclusiveThreadingHTTPServer), so requests get split
    between the new process and the old one and the run fails intermittently
    somewhere unrelated. Better to stop here and say exactly what is wrong.
    """
    busy = []
    for port in ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.5)
            if s.connect_ex(("127.0.0.1", port)) == 0:
                busy.append(port)
    if busy:
        ports_list = ", ".join(str(p) for p in busy)
        raise RuntimeError(
            f"\n\nPort(s) already in use: {ports_list}\n"
            f"A PyZTNA service from an earlier run is still running -- most likely\n"
            f"that run was interrupted with Ctrl+C before it could shut down.\n\n"
            f"Windows:\n"
            f"  Get-Process python | Stop-Process        # or, more surgically:\n"
            f"  Get-NetTCPConnection -LocalPort {busy[0]} | Select-Object OwningProcess\n"
            f"  Stop-Process -Id <pid>\n\n"
            f"Linux/macOS:\n"
            f"  lsof -ti :{busy[0]} | xargs kill\n"
        )


def _dump_service_logs():
    """Print captured service output. Called when startup fails, since the
    reason is almost always in there (a preflight refusal, a port already in
    use, a missing certificate)."""
    for mod, path in _service_logs.items():
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                content = f.read().strip()
        except OSError:
            continue
        if content:
            print(f"\n----- {mod} output -----\n{content}", file=sys.stderr)


def _wait_ready_idp_gateway(url, tries=40):
    for _ in range(tries):
        try:
            r = requests.get(url, verify=CA_CERT_PATH, timeout=1)
            if r.status_code == 200:
                return True
        except Exception:
            pass
        time.sleep(0.25)
    return False


def _wait_ready_resource(host, port, tries=40):
    """Resources require an mTLS client cert as of this hardening
    revision -- a plain requests.get without `cert=` would fail the TLS
    handshake before ever reaching /health. Uses the same client cert the
    Gateway itself uses."""
    cert_path, key_path = _gateway_client_cert
    url = f"https://{host}:{port}/health"
    for _ in range(tries):
        try:
            r = requests.get(url, verify=CA_CERT_PATH, cert=(cert_path, key_path), timeout=1)
            if r.status_code == 200:
                return True
        except Exception:
            pass
        time.sleep(0.25)
    return False


def setUpModule():
    global _gateway_client_cert

    # Fresh audit log for this test run.
    log_path = os.path.join(PROJECT_ROOT, "logs", "access_log.jsonl")
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    open(log_path, "w").close()

    # Also start fresh on revocation/token-store state between full runs.
    # Overwrite rather than delete -- some sandboxed/managed filesystems
    # (e.g. a locked-down CI workspace) permit truncating a file's
    # contents but not removing the file itself; this achieves the same
    # "fresh state" goal either way.
    for fname in ("revoked_tokens.json", "issued_tokens.json"):
        p = os.path.join(PROJECT_ROOT, "logs", fname)
        if os.path.exists(p):
            with open(p, "w", encoding="utf-8") as f:
                f.write("{}" if fname == "revoked_tokens.json" else "[]")

    # HA pass: revocation and the issued-token index now live in the state
    # backend, so their namespaces must be reset too -- truncating the
    # legacy files alone would let a stale non-empty legacy file re-import
    # old state on the first call (common/revocation.py::_ensure_migrated).
    from common import revocation, token_store
    revocation.reset_for_tests()
    token_store.reset_for_tests()

    # Build (or reuse) the CA + the Gateway's mTLS client cert directly in
    # THIS process so the test suite can talk to docs-app/finance-app the
    # same way the Gateway does, for readiness checks and the mTLS
    # isolation test below.
    from common import ca_utils
    _gateway_client_cert = ca_utils.issue_cert(GATEWAY_CLIENT_CERT_CN, is_client=True)[::-1]
    # issue_cert returns (key_path, cert_path); readiness helper wants (cert_path, key_path)

    # Check BEFORE starting anything -- a stale service on one of these ports
    # would otherwise silently serve some of our requests. 9010/9011/9210/9211
    # are the TestMultiInstance ports (HA pass); 9103 is the admin portal
    # (Phase 2).
    _assert_ports_free([9000, 9200, 9101, 9102, 9103, 9010, 9011, 9210, 9211])

    # Ctrl+C during a long run must not orphan the services; without this the
    # next run inherits four zombies holding the ports.
    atexit.register(tearDownModule)

    _procs["idp"] = _start("idp.idp_server")
    _procs["gateway"] = _start("gateway.gateway_server")
    _procs["docs"] = _start("resources.docs_app")
    _procs["finance"] = _start("resources.finance_app")
    _procs["admin"] = _start("admin.admin_server")

    ready = (
        _wait_ready_idp_gateway(f"{IDP_URL}/health")
        and _wait_ready_idp_gateway(f"{GATEWAY_URL}/health")
        and _wait_ready_idp_gateway(f"{ADMIN_URL}/health")
        and _wait_ready_resource("127.0.0.1", 9101)
        and _wait_ready_resource("127.0.0.1", 9102)
    )
    if not ready:
        _dump_service_logs()
        tearDownModule()
        raise RuntimeError("one or more ZTNA services failed to start within the timeout "
                           "-- see the captured service output above")


def tearDownModule():
    """Stop every service and release its port.

    Registered with atexit as well as being called by unittest, because a
    Ctrl+C during a long run otherwise leaves four services holding ports
    9000/9200/9101/9102 -- which then breaks the *next* run in a way that
    looks nothing like the actual cause. Idempotent, so being called twice
    is harmless.
    """
    for p in list(_procs.values()):
        if p.poll() is not None:
            continue
        try:
            p.terminate()
        except OSError:
            pass
    time.sleep(0.3)
    for p in list(_procs.values()):
        try:
            p.communicate(timeout=3)
        except Exception:
            try:
                p.kill()
                p.communicate(timeout=3)
            except Exception:
                pass
    _procs.clear()

    for handle in _log_handles:
        try:
            handle.close()
        except OSError:
            pass
    _log_handles.clear()

    for path in list(_service_logs.values()):
        try:
            os.remove(path)
        except OSError:
            pass
    _service_logs.clear()


def login(username, password, device_trust_score, otp=None, device_id=None, attestation_signature=None):
    code = otp if otp is not None else current_totp(USERS[username]["totp_secret"])
    body = {
        "username": username, "password": password, "otp": code,
        "device_trust_score": device_trust_score,
    }
    if device_id is not None:
        body["device_id"] = device_id
    if attestation_signature is not None:
        body["attestation_signature"] = attestation_signature
    return requests.post(f"{IDP_URL}/login", json=body, verify=CA_CERT_PATH, timeout=5)


def enroll_only(device_id):
    """Enroll a device WITHOUT approving it. Returns (public_key_pem, response).

    Separated from enroll_and_sign() so tests can exercise the pending state
    on its own -- an enrolled-but-unapproved device is now a distinct,
    security-relevant condition rather than an intermediate step nobody sees.
    """
    from agent import device_attestation
    info = device_attestation.ensure_enrolled(device_id)
    resp = requests.post(f"{IDP_URL}/enroll", json={
        "device_id": device_id, "public_key_pem": info["public_key_pem"],
        "hardware_backed": info["hardware_backed"],
    }, verify=CA_CERT_PATH, timeout=5)
    return info, resp


def approve(device_id):
    """Perform the administrator approval step (tools/manage_devices.py).

    Called directly rather than over HTTP because approval is deliberately
    NOT an network-exposed endpoint -- if a remote caller could approve its
    own device, the control would be worthless. The IdP subprocess sees the
    change because the device registry is shared through common/storage.py.
    """
    from idp import device_registry
    return device_registry.approve_device(device_id, approved_by="test-suite")


def enroll_and_sign(device_id, do_approve=True):
    """Enroll, approve, and produce a valid attestation signature.

    `do_approve` defaults True so existing tests read as before; the
    approval step is what a real administrator does out of band after
    confirming the device thumbprint.
    """
    from agent import device_attestation
    info, _ = enroll_only(device_id)
    if do_approve:
        approve(device_id)
    chal = requests.post(f"{IDP_URL}/challenge", json={"device_id": device_id},
                          verify=CA_CERT_PATH, timeout=5).json()
    sig = device_attestation.sign_nonce(device_id, chal["nonce"], info["hardware_backed"])
    return info["public_key_pem"], sig


def device_proof_headers(token, method="GET", path=""):
    """Build X-Device-Proof headers for a bound token, as the agent does."""
    import base64 as _b64
    import json as _json
    import secrets as _secrets
    import time as _time
    from agent import device_attestation
    from common import token_binding

    payload_part = token.split(".")[1]
    payload_part += "=" * (-len(payload_part) % 4)
    claims = _json.loads(_b64.urlsafe_b64decode(payload_part))
    if not claims.get("cnf"):
        return {}

    device_id = claims["device_id"]
    info = device_attestation.ensure_enrolled(device_id)
    nonce = _secrets.token_hex(16)
    ts = int(_time.time())
    payload = token_binding.build_proof_payload(claims["jti"], method, path, ts, nonce)
    sig = device_attestation.sign_bytes(device_id, payload, info["hardware_backed"])
    return {
        token_binding.PROOF_HEADER: _b64.b64encode(sig).decode("ascii"),
        token_binding.PROOF_DATA_HEADER: _b64.b64encode(payload).decode("ascii"),
    }


def access(resource, token, with_proof=True):
    """Call the Gateway. Attaches a device proof when the token is bound.

    `with_proof=False` simulates an attacker who has stolen the token string
    but does not hold the device key.
    """
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    path = f"/access/{resource}"
    if token and with_proof:
        headers.update(device_proof_headers(token, "GET", path))
    return requests.get(f"{GATEWAY_URL}{path}", headers=headers, verify=CA_CERT_PATH, timeout=5)


# ---------------------------------------------------------------------------
# Device-trust revision helpers: fabricated boot-integrity quotes and signed
# posture reports. The PCR VALUES are fake -- tests exercise the protocol and
# the policy, never the real TPM, so CI stays hardware-independent (GitHub
# runners have no vTPM). Real PCR reading is covered by the documented
# real-hardware procedure in docs/DEVICE_ATTESTATION.md section 8.
# ---------------------------------------------------------------------------

def fake_pcrs(seed="00"):
    """Eight distinct, well-formed 32-byte SHA-256 digests (lowercase hex)."""
    return [f"{seed}{i:02x}" * 16 for i in range(8)]


def build_pcr_quote(device_id, nonce_b64, pcrs=None):
    """Build a quote envelope signed with the device's enrolled key.

    `pcrs` defaults to fake_pcrs(); passing different values (still signed
    by the right key) is how tests simulate a boot-state change.
    """
    import base64 as _b64
    import time as _time
    from agent import device_attestation
    from common import tpm_quote

    info = device_attestation.ensure_enrolled(device_id)
    pcrs = pcrs if pcrs is not None else fake_pcrs()
    timestamp = int(_time.time())
    payload = tpm_quote.canonical_quote_payload(pcrs, nonce_b64, timestamp)
    signature = _b64.b64encode(
        device_attestation.sign_bytes(device_id, payload, info["hardware_backed"])
    ).decode("ascii")
    return {"pcrs": pcrs, "nonce": nonce_b64,
            "timestamp": timestamp, "signature": signature}


def build_posture_report(device_id, nonce_b64, report=None):
    """Build a signed posture envelope with the device's enrolled key."""
    import base64 as _b64
    from agent import device_attestation
    from common import signed_posture

    info = device_attestation.ensure_enrolled(device_id)
    report = report if report is not None else {
        "score": 95,
        "checks": {"os_supported": True, "antivirus_running": True,
                   "disk_encryption": True, "firewall_enabled": True},
    }
    payload = signed_posture.build_posture_payload(report, nonce_b64)
    signature = _b64.b64encode(
        device_attestation.sign_bytes(device_id, payload, info["hardware_backed"])
    ).decode("ascii")
    return {"report": report, "nonce": nonce_b64, "signature": signature}


def challenge_for(device_id):
    """Issue an attestation challenge for a device; return the nonce."""
    return requests.post(f"{IDP_URL}/challenge", json={"device_id": device_id},
                         verify=CA_CERT_PATH, timeout=5).json()["nonce"]


def enroll_with_boot_reference(device_id, pcrs=None, do_approve=True):
    """Enroll a device WITH a signed PCR quote, so the IdP captures a
    boot-integrity reference -- mirroring the real agent's enrollment flow
    (reference capture is part of enrollment, not a separate admin step).
    """
    import base64 as _b64
    import secrets as _secrets
    from agent import device_attestation

    pcrs = pcrs if pcrs is not None else fake_pcrs()
    info = device_attestation.ensure_enrolled(device_id)
    client_nonce = _b64.b64encode(_secrets.token_bytes(32)).decode("ascii")
    quote = build_pcr_quote(device_id, client_nonce, pcrs=pcrs)
    resp = requests.post(f"{IDP_URL}/enroll", json={
        "device_id": device_id, "public_key_pem": info["public_key_pem"],
        "hardware_backed": info["hardware_backed"], "pcr_quote": quote,
    }, verify=CA_CERT_PATH, timeout=5)
    if do_approve:
        approve(device_id)
    return info, resp


def enroll_challenge_and_sign(device_id, do_approve=True):
    """Enroll, approve, and issue a challenge. Returns
    (public_key_pem, signature, nonce_b64) -- the nonce is returned so the
    caller can bind a quote/posture report to the SAME challenge."""
    from agent import device_attestation
    info, _ = enroll_only(device_id)
    if do_approve:
        approve(device_id)
    nonce = challenge_for(device_id)
    sig = device_attestation.sign_nonce(device_id, nonce, info["hardware_backed"])
    return info["public_key_pem"], sig, nonce


def login_full(username, password, score=95, device_id=None, attestation_signature=None,
               pcr_quote=None, posture_report=None):
    """login() plus the device-trust revision's optional fields."""
    code = current_totp(USERS[username]["totp_secret"])
    body = {
        "username": username, "password": password, "otp": code,
        "device_trust_score": score,
    }
    if device_id is not None:
        body["device_id"] = device_id
    if attestation_signature is not None:
        body["attestation_signature"] = attestation_signature
    if pcr_quote is not None:
        body["pcr_quote"] = pcr_quote
    if posture_report is not None:
        body["posture_report"] = posture_report
    return requests.post(f"{IDP_URL}/login", json=body, verify=CA_CERT_PATH, timeout=5)


class TestAuthentication(unittest.TestCase):

    def test_valid_credentials_and_mfa_issue_token(self):
        r = login("alice", "Intern#2026", 90)
        self.assertEqual(r.status_code, 200)
        self.assertIn("access_token", r.json())

    def test_wrong_password_rejected(self):
        r = login("alice", "WrongPassword!", 90)
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.json()["error"], "invalid_credentials")

    def test_wrong_otp_rejected(self):
        r = login("alice", "Intern#2026", 90, otp="000000")
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.json()["error"], "invalid_otp")

    def test_unknown_user_rejected(self):
        r = login("mallory-nonexistent", "whatever", 90, otp="000000")
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.json()["error"], "invalid_credentials")


class TestLeastPrivilegeAccessControl(unittest.TestCase):

    def test_intern_can_reach_low_sensitivity_resource(self):
        token = login("alice", "Intern#2026", 95).json()["access_token"]
        r = access("docs-app", token)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["resource"], "docs-app")

    def test_intern_cannot_reach_high_sensitivity_resource(self):
        token = login("alice", "Intern#2026", 95).json()["access_token"]
        r = access("finance-app", token)
        self.assertEqual(r.status_code, 403)
        self.assertIn("insufficient_role", r.json()["reason"])

    def test_finance_manager_with_healthy_device_reaches_finance_app(self):
        device_id = f"test-device-role-{id(self)}"
        _, signature = enroll_and_sign(device_id)
        token = login("bob", "Manager#2026", 95, device_id=device_id,
                       attestation_signature=signature).json()["access_token"]
        r = access("finance-app", token)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["resource"], "finance-app")


class TestContextAwareAccessControl(unittest.TestCase):

    def test_correct_role_but_compromised_device_is_still_denied(self):
        token = login("carol", "Manager#2026", 35).json()["access_token"]
        r = access("finance-app", token)
        self.assertEqual(r.status_code, 403)
        self.assertIn("insufficient_device_trust", r.json()["reason"])

    def test_low_trust_device_denied_even_for_low_sensitivity_resource(self):
        token = login("carol", "Manager#2026", 35).json()["access_token"]
        r = access("docs-app", token)
        self.assertEqual(r.status_code, 403)
        self.assertIn("insufficient_device_trust", r.json()["reason"])


class TestTokenIntegrityAndContinuousVerification(unittest.TestCase):

    def test_missing_token_rejected(self):
        r = access("docs-app", None)
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.json()["error"], "missing_bearer_token")

    def test_tampered_token_rejected(self):
        token = login("alice", "Intern#2026", 95).json()["access_token"]
        tampered = token[:-4] + "abcd"
        r = access("docs-app", tampered)
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.json()["error"], "token_signature_invalid")

    def test_token_expires_and_is_rejected_after_ttl(self):
        device_id = f"test-device-ttl-{id(self)}"
        _, signature = enroll_and_sign(device_id)
        token = login("bob", "Manager#2026", 95, device_id=device_id,
                       attestation_signature=signature).json()["access_token"]
        r1 = access("finance-app", token)
        self.assertEqual(r1.status_code, 200)

        ttl = int(os.environ.get("ZTNA_TOKEN_TTL_SECONDS", "3"))
        time.sleep(ttl + 1.5)

        r2 = access("finance-app", token)
        self.assertEqual(r2.status_code, 401)
        self.assertEqual(r2.json()["error"], "token_expired")


class TestUnknownResource(unittest.TestCase):

    def test_request_for_undefined_resource_is_rejected(self):
        token = login("admin", "Admin#2026", 95).json()["access_token"]
        r = access("does-not-exist", token)
        self.assertEqual(r.status_code, 403)
        self.assertEqual(r.json()["reason"], "unknown_resource")


class TestDeviceAttestation(unittest.TestCase):

    def test_high_trust_correct_role_but_no_attestation_is_denied(self):
        token = login("bob", "Manager#2026", 95).json()["access_token"]
        r = access("finance-app", token)
        self.assertEqual(r.status_code, 403)
        self.assertEqual(r.json()["reason"], "attestation_required")

    def test_valid_attestation_signature_is_accepted(self):
        device_id = f"test-device-{id(self)}"
        _, signature = enroll_and_sign(device_id)
        resp = login("bob", "Manager#2026", 95, device_id=device_id, attestation_signature=signature)
        self.assertTrue(resp.json()["claims"]["attested"])
        token = resp.json()["access_token"]
        r = access("finance-app", token)
        self.assertEqual(r.status_code, 200)

    def test_forged_attestation_signature_is_rejected(self):
        device_id = f"test-device-forge-{id(self)}"
        _, signature = enroll_and_sign(device_id)
        tampered = signature[:-4] + ("AAAA" if signature[-4:] != "AAAA" else "BBBB")
        resp = login("bob", "Manager#2026", 95, device_id=device_id, attestation_signature=tampered)
        self.assertFalse(resp.json()["claims"]["attested"])
        token = resp.json()["access_token"]
        r = access("finance-app", token)
        self.assertEqual(r.status_code, 403)
        self.assertEqual(r.json()["reason"], "attestation_required")

    def test_attestation_signature_cannot_be_replayed(self):
        device_id = f"test-device-replay-{id(self)}"
        _, signature = enroll_and_sign(device_id)

        first = login("bob", "Manager#2026", 95, device_id=device_id, attestation_signature=signature)
        self.assertTrue(first.json()["claims"]["attested"])

        second = login("bob", "Manager#2026", 95, device_id=device_id, attestation_signature=signature)
        self.assertFalse(second.json()["claims"]["attested"])

    def test_unenrolled_device_gets_unattested_not_an_error(self):
        resp = login("bob", "Manager#2026", 95, device_id="never-enrolled-device",
                      attestation_signature="bm90LWEtcmVhbC1zaWduYXR1cmU=")
        self.assertEqual(resp.status_code, 200)
        self.assertFalse(resp.json()["claims"]["attested"])


class TestAuditTrail(unittest.TestCase):

    def test_every_decision_is_logged(self):
        log_path = os.path.join(PROJECT_ROOT, "logs", "access_log.jsonl")

        with open(log_path) as f:
            before = f.readlines()

        token = login("alice", "Intern#2026", 95).json()["access_token"]
        access("docs-app", token)
        access("finance-app", token)  # will be denied, must still be logged

        with open(log_path) as f:
            after = f.readlines()

        self.assertGreater(len(after), len(before))
        new_events = [json.loads(l) for l in after[len(before):]]
        decisions = [e["decision"] for e in new_events if e.get("event") == "access"]
        self.assertIn("allow", decisions)
        self.assertIn("deny", decisions)


# ---------------------------------------------------------------------------
# New in this hardening revision -- see docs/HARDENING.md
# ---------------------------------------------------------------------------

class TestHardenedTokens(unittest.TestCase):
    """RS256 asymmetric signing (docs/HARDENING.md item 1)."""

    def test_token_is_signed_with_rs256(self):
        import jwt as pyjwt
        token = login("alice", "Intern#2026", 95).json()["access_token"]
        header = pyjwt.get_unverified_header(token)
        self.assertEqual(header["alg"], "RS256")

    def test_token_carries_a_unique_jti(self):
        r1 = login("alice", "Intern#2026", 95).json()
        r2 = login("alice", "Intern#2026", 95).json()
        self.assertIn("jti", r1["claims"])
        self.assertNotEqual(r1["claims"]["jti"], r2["claims"]["jti"])


class TestTokenRevocation(unittest.TestCase):
    """Explicit revocation (docs/HARDENING.md item 3)."""

    def test_revoked_token_is_denied_even_though_still_unexpired(self):
        from common import revocation

        resp = login("alice", "Intern#2026", 95).json()
        token = resp["access_token"]
        jti = resp["claims"]["jti"]

        # Works before revocation.
        r1 = access("docs-app", token)
        self.assertEqual(r1.status_code, 200)

        revocation.revoke(jti, reason="test_revocation")

        # Same still-unexpired token is now denied.
        r2 = access("docs-app", token)
        self.assertEqual(r2.status_code, 401)
        self.assertEqual(r2.json()["error"], "token_revoked")

    def test_revoke_by_username_finds_active_jti(self):
        from common import revocation, token_store

        resp = login("alice", "Intern#2026", 95).json()
        jti = resp["claims"]["jti"]

        active = token_store.active_jtis_for_user("alice")
        self.assertIn(jti, active)

        for j in active:
            revocation.revoke(j, reason="test_bulk_revocation")
        self.assertTrue(revocation.is_revoked(jti))


class TestRateLimiting(unittest.TestCase):
    """Login rate limiting / lockout (docs/HARDENING.md item 2). Uses a
    disposable username so it can't lock out alice/bob/carol/admin used by
    every other test class sharing this same IdP process."""

    def test_repeated_failed_logins_trigger_lockout(self):
        username = f"ratelimit-test-user-{id(self)}"
        last = None
        for _ in range(6):  # default ZTNA_LOGIN_MAX_ATTEMPTS=5
            last = login(username, "wrong-password-always", 90, otp="000000")
        self.assertEqual(last.status_code, 429)
        self.assertEqual(last.json()["error"], "account_locked")
        self.assertIn("retry_after_seconds", last.json())


class TestAuditLogIntegrity(unittest.TestCase):
    """Hash-chained audit log (docs/HARDENING.md item 6)."""

    def test_current_log_chain_is_intact(self):
        from common.audit_log import verify_chain
        # Generate at least one fresh event so there's something to check.
        token = login("alice", "Intern#2026", 95).json()["access_token"]
        access("docs-app", token)

        ok, details = verify_chain()
        self.assertTrue(ok, details)
        self.assertGreater(details["count"], 0)

    def test_tampering_with_a_historical_line_is_detected(self):
        from common.audit_log import read_events, verify_events_chain

        events = read_events()
        self.assertGreater(len(events), 0)

        tampered = [dict(e) for e in events]
        # Mutate a field in the middle of the chain, WITHOUT recomputing
        # hashes -- simulating exactly the kind of after-the-fact edit the
        # hash chain exists to catch. Appending a marker (rather than
        # setting a fixed value) guarantees the content actually changes
        # regardless of what the original value happened to be.
        mid = len(tampered) // 2
        tampered[mid]["reason"] = str(tampered[mid].get("reason", "")) + "_TAMPERED"

        ok, details = verify_events_chain(tampered)
        self.assertFalse(ok)
        self.assertIn("break_line", details)


class TestPolicyExternalization(unittest.TestCase):
    """PDP policy loaded from pdp/policies.json (docs/HARDENING.md item 7)."""

    def test_editing_policy_file_changes_enforcement_after_reload(self):
        import json as _json
        import tempfile
        import pdp.policy_engine as pe

        original_file = pe.POLICIES_FILE
        original_cache = dict(pe._policy_cache)
        try:
            tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False)
            _json.dump({
                "resources": {
                    "docs-app": {
                        "min_role_level": 1,
                        "min_device_trust": 999,  # impossibly high -- everyone denied
                        "require_attestation": False,
                        "require_mtls": True,
                    }
                }
            }, tmp)
            tmp.close()

            pe.POLICIES_FILE = tmp.name
            pe.reload_policies()

            allow, reason = pe.evaluate({"role": "admin", "device_trust_score": 100}, "docs-app")
            self.assertFalse(allow)
            self.assertIn("insufficient_device_trust", reason)
        finally:
            pe.POLICIES_FILE = original_file
            pe._policy_cache = original_cache
            os.unlink(tmp.name)


class TestMTLSIsolation(unittest.TestCase):
    """mTLS between Gateway and resources (docs/HARDENING.md item 5)."""

   
    def test_direct_resource_connection_without_client_cert_is_refused(self):
        """A client without the Gateway's certificate must never access /data.

        TLS stacks differ slightly in where an mTLS rejection becomes visible:
        some raise during the handshake, some on the first write/read, and some
        close the connection without returning application data.

        The security invariant is therefore that an unauthenticated TLS client
        must never receive a successful HTTP response from the resource.
        """
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        response = b""

        try:
            with socket.create_connection(
                ("127.0.0.1", 9101),
                timeout=3,
            ) as sock:
                with ctx.wrap_socket(
                    sock,
                    server_hostname="127.0.0.1",
                ) as tls_sock:

                    tls_sock.settimeout(3)

                    tls_sock.sendall(
                        b"GET /data HTTP/1.1\r\n"
                        b"Host: 127.0.0.1\r\n"
                        b"Connection: close\r\n"
                        b"\r\n"
                    )

                    response = tls_sock.recv(4096)

        except (
            ssl.SSLError,
            ConnectionResetError,
            ConnectionAbortedError,
            BrokenPipeError,
            TimeoutError,
            OSError,
        ):
            # Expected: resource rejected the unauthenticated client.
            return

        # Some TLS implementations report rejection as a clean EOF.
        if response == b"":
            return

        self.fail(
            "resource returned application data to a client "
            "that did not present a client certificate: "
            f"{response[:200]!r}"
        )


class TestDeviceApproval(unittest.TestCase):
    """Trust-on-first-use closure (production-readiness revision).

    Previously the first enrollment for any device_id was accepted
    unconditionally, so anyone who could reach /enroll could register their
    own key and thereafter produce valid attestations. The cryptography was
    never the weak part -- the binding to a device anyone had actually
    vouched for was.
    """

    def test_enrollment_lands_in_pending_not_approved(self):
        device_id = f"test-pending-{id(self)}"
        _, resp = enroll_only(device_id)
        self.assertEqual(resp.status_code, 202,
                         "a device awaiting approval must not report 200 OK")
        self.assertEqual(resp.json()["approval_status"], "pending")

    def test_unapproved_device_cannot_attest(self):
        from agent import device_attestation
        device_id = f"test-unapproved-{id(self)}"
        info, _ = enroll_only(device_id)  # deliberately NOT approved
        chal = requests.post(f"{IDP_URL}/challenge", json={"device_id": device_id},
                              verify=CA_CERT_PATH, timeout=5).json()
        sig = device_attestation.sign_nonce(device_id, chal["nonce"], info["hardware_backed"])
        resp = login("bob", "Manager#2026", 95, device_id=device_id,
                     attestation_signature=sig)
        # The signature is cryptographically perfect. It is refused anyway,
        # because nobody approved this device.
        self.assertFalse(resp.json()["claims"]["attested"])

    def test_unapproved_device_is_denied_the_gated_resource(self):
        from agent import device_attestation
        device_id = f"test-unapproved-gate-{id(self)}"
        info, _ = enroll_only(device_id)
        chal = requests.post(f"{IDP_URL}/challenge", json={"device_id": device_id},
                              verify=CA_CERT_PATH, timeout=5).json()
        sig = device_attestation.sign_nonce(device_id, chal["nonce"], info["hardware_backed"])
        token = login("bob", "Manager#2026", 95, device_id=device_id,
                      attestation_signature=sig).json()["access_token"]
        r = access("finance-app", token)
        self.assertEqual(r.status_code, 403)
        self.assertEqual(r.json()["reason"], "attestation_required")

    def test_approval_then_attestation_succeeds(self):
        device_id = f"test-approved-{id(self)}"
        _, signature = enroll_and_sign(device_id)  # enrolls AND approves
        resp = login("bob", "Manager#2026", 95, device_id=device_id,
                     attestation_signature=signature)
        self.assertTrue(resp.json()["claims"]["attested"])

    def test_reenrolling_with_a_different_key_resets_approval(self):
        """Otherwise approval is trivially bypassable: enroll honestly, get
        approved, then swap in any key you like."""
        from idp import device_registry
        device_id = f"test-rekey-{id(self)}"
        enroll_and_sign(device_id)
        self.assertTrue(device_registry.is_approved(device_id))

        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        attacker_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        attacker_pem = attacker_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        requests.post(f"{IDP_URL}/enroll", json={
            "device_id": device_id, "public_key_pem": attacker_pem,
        }, verify=CA_CERT_PATH, timeout=5)

        self.assertFalse(device_registry.is_approved(device_id),
                         "swapping the key must force re-approval")


class TestTokenBinding(unittest.TestCase):
    """A stolen token must be useless without the device key."""

    def test_token_for_approved_device_carries_cnf_claim(self):
        device_id = f"test-cnf-{id(self)}"
        _, signature = enroll_and_sign(device_id)
        claims = login("bob", "Manager#2026", 95, device_id=device_id,
                       attestation_signature=signature).json()["claims"]
        self.assertIn("cnf", claims)
        self.assertTrue(claims["cnf"].get("jkt"))

    def test_bound_token_without_proof_is_rejected(self):
        """The core exfiltration scenario: attacker has the token string
        (from a log, a dump, a proxy) but not the device's private key."""
        device_id = f"test-steal-{id(self)}"
        _, signature = enroll_and_sign(device_id)
        token = login("bob", "Manager#2026", 95, device_id=device_id,
                      attestation_signature=signature).json()["access_token"]

        self.assertEqual(access("finance-app", token).status_code, 200)

        stolen = access("finance-app", token, with_proof=False)
        self.assertEqual(stolen.status_code, 401)
        self.assertEqual(stolen.json()["error"], "device_proof_missing")

    def test_proof_cannot_be_replayed(self):
        device_id = f"test-replay-{id(self)}"
        _, signature = enroll_and_sign(device_id)
        token = login("bob", "Manager#2026", 95, device_id=device_id,
                      attestation_signature=signature).json()["access_token"]

        headers = {"Authorization": f"Bearer {token}"}
        headers.update(device_proof_headers(token, "GET", "/access/finance-app"))

        first = requests.get(f"{GATEWAY_URL}/access/finance-app", headers=headers,
                             verify=CA_CERT_PATH, timeout=5)
        self.assertEqual(first.status_code, 200)

        replayed = requests.get(f"{GATEWAY_URL}/access/finance-app", headers=headers,
                                verify=CA_CERT_PATH, timeout=5)
        self.assertEqual(replayed.status_code, 401)
        self.assertEqual(replayed.json()["error"], "device_proof_replayed")

    def test_proof_for_one_resource_cannot_be_used_for_another(self):
        device_id = f"test-crossuse-{id(self)}"
        _, signature = enroll_and_sign(device_id)
        token = login("bob", "Manager#2026", 95, device_id=device_id,
                      attestation_signature=signature).json()["access_token"]

        headers = {"Authorization": f"Bearer {token}"}
        headers.update(device_proof_headers(token, "GET", "/access/docs-app"))
        r = requests.get(f"{GATEWAY_URL}/access/finance-app", headers=headers,
                         verify=CA_CERT_PATH, timeout=5)
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.json()["error"], "device_proof_wrong_request")


class TestStepUpAuthentication(unittest.TestCase):
    """`auth_time` freshness, distinct from token expiry."""

    def test_token_carries_auth_time_and_amr(self):
        claims = login("alice", "Intern#2026", 90).json()["claims"]
        self.assertIsInstance(claims.get("auth_time"), int)
        self.assertIn("pwd", claims.get("amr", []))
        self.assertIn("otp", claims.get("amr", []))

    def test_stale_auth_time_triggers_step_up(self):
        from pdp import policy_engine
        claims = {
            "role": "finance_manager", "device_trust_score": 95, "attested": True,
            "auth_time": int(time.time()) - 9999, "amr": ["pwd", "otp", "device"],
        }
        allow, reason = policy_engine.evaluate(claims, "finance-app")
        self.assertFalse(allow)
        self.assertTrue(reason.startswith("step_up_required"), reason)

    def test_fresh_auth_time_passes(self):
        from pdp import policy_engine
        claims = {
            "role": "finance_manager", "device_trust_score": 95, "attested": True,
            "auth_time": int(time.time()), "amr": ["pwd", "otp", "device"],
        }
        allow, reason = policy_engine.evaluate(claims, "finance-app")
        self.assertTrue(allow, reason)

    def test_token_without_auth_time_fails_closed(self):
        """A token predating this feature must NOT bypass step-up policy."""
        from pdp import policy_engine
        claims = {
            "role": "finance_manager", "device_trust_score": 95, "attested": True,
            "amr": ["pwd", "otp", "device"],
        }
        allow, reason = policy_engine.evaluate(claims, "finance-app")
        self.assertFalse(allow)
        self.assertIn("step_up_required", reason)

    def test_missing_required_auth_method_is_denied(self):
        from pdp import policy_engine
        claims = {
            "role": "finance_manager", "device_trust_score": 95, "attested": True,
            "auth_time": int(time.time()), "amr": ["pwd"],  # no OTP
        }
        allow, reason = policy_engine.evaluate(claims, "finance-app")
        self.assertFalse(allow)
        self.assertIn("insufficient_auth_method", reason)


class TestHardwareAttestationPolicy(unittest.TestCase):
    """GAP-02 (bug/gap report): a resource can require TPM-backed
    attestation specifically, not just "attested at all"."""

    def test_attested_but_software_backed_is_denied_when_hardware_required(self):
        from pdp import policy_engine as pe
        original = dict(pe._policy_cache)
        try:
            pe._policy_cache["finance-app"] = {**original["finance-app"],
                                                "require_hardware_attestation": True}
            claims = {
                "role": "finance_manager", "device_trust_score": 95,
                "attested": True, "hardware_backed": False,
                "auth_time": int(time.time()), "amr": ["pwd", "otp", "device"],
            }
            allow, reason = pe.evaluate(claims, "finance-app")
            self.assertFalse(allow)
            self.assertEqual(reason, "hardware_attestation_required")
        finally:
            pe._policy_cache = original

    def test_hardware_backed_attestation_passes_when_required(self):
        from pdp import policy_engine as pe
        original = dict(pe._policy_cache)
        try:
            pe._policy_cache["finance-app"] = {**original["finance-app"],
                                                "require_hardware_attestation": True}
            claims = {
                "role": "finance_manager", "device_trust_score": 95,
                "attested": True, "hardware_backed": True,
                "auth_time": int(time.time()), "amr": ["pwd", "otp", "device"],
            }
            allow, reason = pe.evaluate(claims, "finance-app")
            self.assertTrue(allow, reason)
        finally:
            pe._policy_cache = original

    def test_login_token_carries_hardware_backed_claim(self):
        """A software-fallback device (this sandbox has no real TPM -- see
        docs/DEVICE_ATTESTATION.md) should get hardware_backed=False, not
        an absent claim, so policy can rely on it always being present."""
        device_id = f"test-hw-claim-{id(self)}"
        _, signature = enroll_and_sign(device_id)
        claims = login("bob", "Manager#2026", 95, device_id=device_id,
                        attestation_signature=signature).json()["claims"]
        self.assertIn("hardware_backed", claims)
        # The claim must always be present and boolean; its VALUE depends on
        # the host (this machine has a real TPM -> True; CI sandboxes ->
        # False). Asserting either value would make the suite host-specific.
        self.assertIsInstance(claims["hardware_backed"], bool)


class TestOperationalEndpoints(unittest.TestCase):

    def test_health_endpoint_reports_liveness(self):
        for url in (IDP_URL, GATEWAY_URL):
            r = requests.get(f"{url}/health", verify=CA_CERT_PATH, timeout=5)
            self.assertEqual(r.status_code, 200)
            self.assertEqual(r.json()["status"], "ok")

    def test_ready_endpoint_reports_dependency_state(self):
        r = requests.get(f"{GATEWAY_URL}/ready", verify=CA_CERT_PATH, timeout=5)
        self.assertIn(r.status_code, (200, 503))
        body = r.json()
        self.assertIn("checks", body)
        self.assertIn("state_store", body["checks"])

    def test_correlation_id_is_echoed_back(self):
        from common.config import CORRELATION_HEADER
        sent = "test-correlation-abc123"
        r = requests.get(f"{GATEWAY_URL}/health", headers={CORRELATION_HEADER: sent},
                         verify=CA_CERT_PATH, timeout=5)
        self.assertEqual(r.headers.get(CORRELATION_HEADER), sent)

    def test_correlation_id_is_generated_when_absent(self):
        from common.config import CORRELATION_HEADER
        r = requests.get(f"{GATEWAY_URL}/health", verify=CA_CERT_PATH, timeout=5)
        generated = r.headers.get(CORRELATION_HEADER)
        self.assertTrue(generated and generated != "-")


class TestDemoCredentialOverride(unittest.TestCase):
    """GAP-13 (bug/gap report): demo passwords/TOTP secrets must be
    overridable via env vars, and preflight must flag accounts still on
    shipped defaults, rather than this file's hardcoded values being the
    only option."""

    def test_password_override_env_var_changes_effective_password(self):
        import importlib
        import bcrypt as _bcrypt

        os.environ["ZTNA_DEMO_PASSWORD_ALICE"] = "Different#Pass1"
        try:
            from idp import users_db
            importlib.reload(users_db)
            self.assertTrue(_bcrypt.checkpw(
                b"Different#Pass1", users_db.USERS["alice"]["password_hash"]))
            self.assertNotIn("alice", users_db.DEFAULT_CREDENTIAL_USERS)
        finally:
            del os.environ["ZTNA_DEMO_PASSWORD_ALICE"]
            importlib.reload(users_db)  # restore defaults for later tests

    def test_default_credential_users_lists_unoverridden_accounts(self):
        from idp import users_db
        # None of this process's env vars are set, so every shipped demo
        # account should still show up as "on its default".
        self.assertEqual(set(users_db.DEFAULT_CREDENTIAL_USERS),
                          {"alice", "bob", "carol", "admin"})




    def test_file_backend_round_trip_and_health(self):
        import tempfile
        from common.storage import FileBackend
        with tempfile.TemporaryDirectory() as tmp:
            backend = FileBackend(tmp)
            backend.set("ns", "key", {"value": 1})
            self.assertEqual(backend.get("ns", "key"), {"value": 1})
            backend.delete("ns", "key")
            self.assertIsNone(backend.get("ns", "key"))
            ok, _ = backend.health()
            self.assertTrue(ok)

    def test_atomic_write_retries_transient_windows_lock(self):
        """Regression: os.replace fails with PermissionError (WinError 5) when
        a cloud-sync client (OneDrive/Dropbox/Drive) momentarily holds the
        destination open. This is not hypothetical -- this project's own
        working folder is OneDrive-synced, and it broke device approval.
        The lock is released within milliseconds, so we retry."""
        import tempfile as _tf
        import common.storage as _storage

        real_replace = os.replace
        attempts = {"n": 0}

        def flaky_replace(src, dst):
            attempts["n"] += 1
            if attempts["n"] < 3:
                raise PermissionError(5, "Access is denied")
            return real_replace(src, dst)

        os.replace = flaky_replace
        try:
            with _tf.TemporaryDirectory() as tmp:
                target = os.path.join(tmp, "state.json")
                _storage.atomic_write_json(target, {"survived": True})
                with open(target, encoding="utf-8") as f:
                    self.assertEqual(json.load(f), {"survived": True})
        finally:
            os.replace = real_replace

        self.assertEqual(attempts["n"], 3, "should have retried past the transient lock")

    def test_atomic_write_gives_up_with_an_actionable_error(self):
        """A permanent lock must not retry forever, and the error must name
        the likely cause rather than surfacing a bare 'Access is denied'."""
        import tempfile as _tf
        import common.storage as _storage

        real_replace = os.replace

        def always_locked(src, dst):
            raise PermissionError(5, "Access is denied")

        os.replace = always_locked
        try:
            with _tf.TemporaryDirectory() as tmp:
                with self.assertRaises(OSError) as ctx:
                    _storage.atomic_write_json(os.path.join(tmp, "s.json"), {"a": 1})
                self.assertIn("cloud-sync", str(ctx.exception))
                leftovers = [f for f in os.listdir(tmp) if f.endswith(".tmp")]
                self.assertEqual(leftovers, [], "temp file should be cleaned up on failure")
        finally:
            os.replace = real_replace

    def test_corrupt_state_file_does_not_crash_the_service(self):
        """It must degrade to empty rather than raise -- but see
        common/storage.py: this is logged loudly because for the revocation
        namespace 'empty' means 'nothing is revoked'."""
        import tempfile, os as _os
        from common.storage import FileBackend
        with tempfile.TemporaryDirectory() as tmp:
            backend = FileBackend(tmp)
            backend.set("ns", "k", 1)
            with open(_os.path.join(tmp, "ns.json"), "w", encoding="utf-8") as f:
                f.write("{not json")
            self.assertEqual(backend.all("ns"), {})


class TestPreflightValidation(unittest.TestCase):

    def test_preflight_reports_findings_without_raising(self):
        from common.preflight import collect_findings
        findings = collect_findings("gateway")
        self.assertIsInstance(findings, list)
        for f in findings:
            self.assertIn(f["severity"], ("ERROR", "WARN"))
            self.assertTrue(f["detail"])

    def test_missing_policy_file_is_a_blocking_error(self):
        """A malformed or absent policy file must stop startup, not be
        silently ignored -- an authorization system that cannot read its
        policy has no business accepting requests."""
        import common.preflight as preflight
        original = preflight.POLICIES_FILE
        try:
            preflight.POLICIES_FILE = "/nonexistent/policies.json"
            findings = preflight.collect_findings("gateway")
            checks = [f["check"] for f in findings if f["severity"] == "ERROR"]
            self.assertIn("policies_missing", checks)
        finally:
            preflight.POLICIES_FILE = original


class TestBootIntegrity(unittest.TestCase):
    """Device-trust revision: measured-boot PCR quotes signed by the
    enrolled device key, verified against the reference captured at
    enrollment (common/tpm_quote.py), surfaced as the boot_integrity token
    claim and independently enforceable by pdp/policy_engine.py's
    require_boot_integrity flag."""

    def _attested_login_with_quote(self, device_id, pcrs=None):
        """Attested login whose quote, posture-side nonce, and attestation
        signature are all bound to ONE challenge (challenges are
        single-slot per device -- a stray intermediate challenge would
        overwrite the one everything else is bound to)."""
        from agent import device_attestation
        nonce = challenge_for(device_id)
        info = device_attestation.ensure_enrolled(device_id)
        sig = device_attestation.sign_nonce(device_id, nonce, info["hardware_backed"])
        quote = build_pcr_quote(device_id, nonce, pcrs=pcrs)
        return login_full("bob", "Manager#2026", 95, device_id=device_id,
                          attestation_signature=sig, pcr_quote=quote)

    def test_valid_quote_yields_verified_claim(self):
        device_id = f"test-boot-valid-{id(self)}"
        enroll_with_boot_reference(device_id)
        r = self._attested_login_with_quote(device_id)
        self.assertEqual(r.status_code, 200)
        claims = r.json()["claims"]
        self.assertTrue(claims["attested"])
        self.assertEqual(claims["boot_integrity"], "verified")

    def test_tampered_quote_yields_invalid_signature(self):
        device_id = f"test-boot-tamper-{id(self)}"
        enroll_with_boot_reference(device_id)
        from agent import device_attestation
        nonce = challenge_for(device_id)
        info = device_attestation.ensure_enrolled(device_id)
        sig = device_attestation.sign_nonce(device_id, nonce, info["hardware_backed"])
        quote = build_pcr_quote(device_id, nonce)
        # Tamper AFTER signing: flip one hex digit in the first PCR value.
        first = quote["pcrs"][0]
        quote["pcrs"][0] = ("1" if first[0] != "1" else "0") + first[1:]
        r = login_full("bob", "Manager#2026", 95, device_id=device_id,
                       attestation_signature=sig, pcr_quote=quote)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["claims"]["boot_integrity"], "invalid_signature")

    def test_wrong_pcr_values_yield_mismatch_claim(self):
        device_id = f"test-boot-mismatch-{id(self)}"
        enroll_with_boot_reference(device_id)
        # Validly SIGNED, but different values than the stored reference --
        # what a legitimate firmware/OS update looks like before re-baseline.
        r = self._attested_login_with_quote(device_id, pcrs=fake_pcrs(seed="ff"))
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["claims"]["boot_integrity"], "mismatch")

    def test_absent_quote_yields_unavailable_claim(self):
        device_id = f"test-boot-absent-{id(self)}"
        _, sig = enroll_and_sign(device_id)
        r = login_full("bob", "Manager#2026", 95, device_id=device_id,
                       attestation_signature=sig)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["claims"]["boot_integrity"], "unavailable")

    def test_quote_without_reference_yields_unavailable_claim(self):
        device_id = f"test-boot-noref-{id(self)}"
        _, sig, nonce = enroll_challenge_and_sign(device_id)  # enrollment carried no quote
        quote = build_pcr_quote(device_id, nonce)
        r = login_full("bob", "Manager#2026", 95, device_id=device_id,
                       attestation_signature=sig, pcr_quote=quote)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["claims"]["boot_integrity"], "unavailable")

    def test_reenrollment_recaptures_reference(self):
        """Re-enrolling with a fresh quote re-baselines the reference --
        the documented remedy after an authorized firmware/OS change."""
        device_id = f"test-boot-rebaseline-{id(self)}"
        enroll_with_boot_reference(device_id, pcrs=fake_pcrs(seed="aa"))
        enroll_with_boot_reference(device_id, pcrs=fake_pcrs(seed="bb"))

        r = self._attested_login_with_quote(device_id, pcrs=fake_pcrs(seed="aa"))
        self.assertEqual(r.json()["claims"]["boot_integrity"], "mismatch")

        r = self._attested_login_with_quote(device_id, pcrs=fake_pcrs(seed="bb"))
        self.assertEqual(r.json()["claims"]["boot_integrity"], "verified")

    def test_quote_and_signed_posture_travel_together(self):
        """One login carrying both envelopes -- the real agent path."""
        device_id = f"test-boot-both-{id(self)}"
        enroll_with_boot_reference(device_id)
        _, sig, nonce = enroll_challenge_and_sign(device_id)
        quote = build_pcr_quote(device_id, nonce)
        envelope = build_posture_report(device_id, nonce)
        r = login_full("bob", "Manager#2026", 10, device_id=device_id,
                       attestation_signature=sig, pcr_quote=quote,
                       posture_report=envelope)
        self.assertEqual(r.status_code, 200)
        claims = r.json()["claims"]
        self.assertEqual(claims["boot_integrity"], "verified")
        self.assertTrue(claims["posture_verified"])
        self.assertEqual(claims["device_trust_score"], 95)  # report wins over body

    @staticmethod
    def _pdp_claims(boot_integrity):
        return {
            "role": "finance_manager", "device_trust_score": 95,
            "attested": True, "hardware_backed": True,
            "boot_integrity": boot_integrity, "posture_verified": True,
            "auth_time": int(time.time()), "amr": ["pwd", "otp", "device"],
        }

    def test_pdp_require_boot_integrity_allows_verified(self):
        from pdp import policy_engine as pe
        original = dict(pe._policy_cache)
        # Default (flag off): no boot_integrity claim needed at all.
        allow, reason = pe.evaluate(self._pdp_claims(None), "finance-app")
        self.assertTrue(allow, reason)
        try:
            pe._policy_cache["finance-app"] = {
                **original["finance-app"], "require_boot_integrity": True}
            allow, reason = pe.evaluate(self._pdp_claims("verified"), "finance-app")
            self.assertTrue(allow, reason)
            self.assertEqual(reason, "policy_match")
        finally:
            pe._policy_cache = original

    def test_pdp_boot_integrity_denials(self):
        """Denied on its own -- regardless of the (high) posture score."""
        from pdp import policy_engine as pe
        with open(pe.POLICIES_FILE, "r", encoding="utf-8") as f:
            original_text = f.read()
        cases = {
            "mismatch": "boot_integrity_mismatch",
            "invalid_signature": "boot_integrity_invalid",
            "unavailable": "boot_integrity_required",
            None: "boot_integrity_required",
        }
        try:
            # Through the real file + reload_policies(), not a direct
            # _policy_cache mutation -- pdp/policy_engine.py's
            # _reload_if_file_changed() (control-plane pass) means ANY
            # process noticing pdp/policies.json's mtime move reloads
            # from disk, which would otherwise silently clobber an
            # in-process-only cache edit made without touching the file.
            # Going through the file is also simply what a real policy
            # change looks like -- see docs/CONTROL_PLANE.md.
            data = json.loads(original_text)
            data["resources"]["finance-app"]["require_boot_integrity"] = True
            with open(pe.POLICIES_FILE, "w", encoding="utf-8") as f:
                json.dump(data, f)
            pe.reload_policies()
            for value, expected_reason in cases.items():
                allow, reason = pe.evaluate(self._pdp_claims(value), "finance-app")
                self.assertFalse(allow, f"boot_integrity={value!r} must deny")
                self.assertEqual(reason, expected_reason)
        finally:
            with open(pe.POLICIES_FILE, "w", encoding="utf-8") as f:
                f.write(original_text)
            pe.reload_policies()


class TestSignedPosture(unittest.TestCase):
    """Device-trust revision: the posture report is signed with the
    enrolled device key and bound to the IdP's single-use challenge nonce,
    so it can be neither forged nor replayed (common/signed_posture.py).
    The --simulate-compromised report is still VALIDLY signed -- it tests
    policy, not signature validity."""

    def test_valid_signed_report_yields_verified_claim_and_report_score(self):
        device_id = f"test-posture-valid-{id(self)}"
        _, sig, nonce = enroll_challenge_and_sign(device_id)
        envelope = build_posture_report(device_id, nonce)  # score 95
        r = login_full("bob", "Manager#2026", 10, device_id=device_id,
                       attestation_signature=sig, posture_report=envelope)
        self.assertEqual(r.status_code, 200)
        claims = r.json()["claims"]
        self.assertTrue(claims["posture_verified"])
        self.assertEqual(claims["device_trust_score"], 95, "verified report wins over the body field")

    def test_unsigned_report_means_posture_unverified(self):
        device_id = f"test-posture-unsigned-{id(self)}"
        _, sig = enroll_and_sign(device_id)
        r = login_full("bob", "Manager#2026", 80, device_id=device_id,
                       attestation_signature=sig)
        self.assertEqual(r.status_code, 200)
        claims = r.json()["claims"]
        self.assertFalse(claims["posture_verified"])
        self.assertEqual(claims["device_trust_score"], 80)

    def test_wrong_key_signature_rejected(self):
        device_id = f"test-posture-wrongkey-{id(self)}"
        other_id = f"test-posture-otherkey-{id(self)}"
        _, sig, nonce = enroll_challenge_and_sign(device_id)
        enroll_only(other_id)
        approve(other_id)
        # Envelope signed by ANOTHER enrolled device's key.
        envelope = build_posture_report(other_id, nonce)
        r = login_full("bob", "Manager#2026", 90, device_id=device_id,
                       attestation_signature=sig, posture_report=envelope)
        self.assertEqual(r.status_code, 200)
        self.assertFalse(r.json()["claims"]["posture_verified"])

    def test_replayed_old_envelope_rejected(self):
        device_id = f"test-posture-replay-{id(self)}"
        _, sig1, nonce1 = enroll_challenge_and_sign(device_id)
        envelope = build_posture_report(device_id, nonce1)
        r = login_full("bob", "Manager#2026", 90, device_id=device_id,
                       attestation_signature=sig1, posture_report=envelope)
        self.assertTrue(r.json()["claims"]["posture_verified"])

        # Fresh login, fresh challenge -- replay the OLD envelope verbatim.
        # Its nonce is consumed/gone, so the signature is sound but the
        # binding is stale: the report must not be trusted.
        _, sig2, nonce2 = enroll_challenge_and_sign(device_id)
        self.assertNotEqual(nonce1, nonce2)
        r = login_full("bob", "Manager#2026", 90, device_id=device_id,
                       attestation_signature=sig2, posture_report=envelope)
        self.assertEqual(r.status_code, 200)
        self.assertFalse(r.json()["claims"]["posture_verified"])

    def test_simulate_compromised_report_is_signed_and_denied_on_trust(self):
        """The --simulate-compromised path end to end: the report matches
        agent/device_posture.py's simulated shape, it is VALIDLY signed
        (posture_verified=True), and the denial is the TRUST check -- not a
        signature failure."""
        device_id = f"test-posture-compromised-{id(self)}"
        _, sig, nonce = enroll_challenge_and_sign(device_id)
        compromised = {
            "score": 20,
            "checks": {
                "os_supported": False, "antivirus_running": False,
                "disk_encryption": False, "firewall_enabled": False,
                "note": "SIMULATED COMPROMISE (--simulate-compromised)",
            },
        }
        envelope = build_posture_report(device_id, nonce, report=compromised)
        r = login_full("bob", "Manager#2026", 95, device_id=device_id,
                       attestation_signature=sig, posture_report=envelope)
        claims = r.json()["claims"]
        self.assertTrue(claims["posture_verified"],
                        "compromised report is still validly signed")
        self.assertEqual(claims["device_trust_score"], 20)
        resp = access("finance-app", r.json()["access_token"])
        self.assertEqual(resp.status_code, 403)
        self.assertIn("insufficient_device_trust", resp.json()["reason"])

    @staticmethod
    def _pdp_claims(posture_verified):
        return {
            "role": "finance_manager", "device_trust_score": 95,
            "attested": True, "hardware_backed": True,
            "posture_verified": posture_verified,
            "auth_time": int(time.time()), "amr": ["pwd", "otp", "device"],
        }

    def test_pdp_require_signed_posture_denies_unverified(self):
        from pdp import policy_engine as pe
        original = dict(pe._policy_cache)
        try:
            pe._policy_cache["finance-app"] = {
                **original["finance-app"], "require_signed_posture": True}
            allow, reason = pe.evaluate(self._pdp_claims(False), "finance-app")
            self.assertFalse(allow)
            self.assertEqual(reason, "signed_posture_required")
        finally:
            pe._policy_cache = original

    def test_pdp_require_signed_posture_allows_verified(self):
        from pdp import policy_engine as pe
        original = dict(pe._policy_cache)
        # Default (flag off): an unverified report is still accepted.
        allow, reason = pe.evaluate(self._pdp_claims(False), "finance-app")
        self.assertTrue(allow, reason)
        try:
            pe._policy_cache["finance-app"] = {
                **original["finance-app"], "require_signed_posture": True}
            allow, reason = pe.evaluate(self._pdp_claims(True), "finance-app")
            self.assertTrue(allow, reason)
        finally:
            pe._policy_cache = original


class TestMultiInstance(unittest.TestCase):
    """HA pass (docs/HARDENING.md items 13-14): two IdP instances and two
    Gateway instances over ONE shared SQLite state database, with
    per-instance segmented audit logs. Proves that the state which used to
    be single-instance-only -- rate-limit lockouts, revocation, enrollment
    challenges -- is now shared, and that the segment merge produces one
    valid, idempotent canonical chain."""

    MI_IDP_A_URL = f"{_SCHEME}://127.0.0.1:9010"
    MI_IDP_B_URL = f"{_SCHEME}://127.0.0.1:9011"
    MI_GW_A_URL = f"{_SCHEME}://127.0.0.1:9210"
    MI_GW_B_URL = f"{_SCHEME}://127.0.0.1:9211"

    @classmethod
    def setUpClass(cls):
        import shutil
        cls.tmpdir = tempfile.mkdtemp(prefix="ztna-mi-")
        cls.state_dir = os.path.join(cls.tmpdir, "state")
        cls.seg_dir = os.path.join(cls.tmpdir, "segments")

        base_env = {
            "ZTNA_STATE_BACKEND": "sqlite",
            "ZTNA_STATE_DIR": cls.state_dir,
            "ZTNA_AUDIT_SEGMENTED": "1",
            "ZTNA_AUDIT_SEGMENT_DIR": cls.seg_dir,
            # No admin in this fixture: devices auto-approve (the approval
            # flow itself is exercised by the module-level services).
            "ZTNA_REQUIRE_DEVICE_APPROVAL": "0",
            # Longer than the module-level 3s so the CLI-revocation test has
            # room for a subprocess round-trip.
            "ZTNA_TOKEN_TTL_SECONDS": "30",
        }
        cls._mi_procs = []
        try:
            cls._mi_procs.append(_start("idp.idp_server",
                                        env_extra={**base_env, "ZTNA_IDP_PORT": "9010"}))
            cls._mi_procs.append(_start("idp.idp_server",
                                        env_extra={**base_env, "ZTNA_IDP_PORT": "9011"}))
            cls._mi_procs.append(_start("gateway.gateway_server",
                                        env_extra={**base_env, "ZTNA_GATEWAY_PORT": "9210"}))
            cls._mi_procs.append(_start("gateway.gateway_server",
                                        env_extra={**base_env, "ZTNA_GATEWAY_PORT": "9211"}))
        except Exception:
            cls._teardown_procs()
            shutil.rmtree(cls.tmpdir, ignore_errors=True)
            raise

        ready = (
            _wait_ready_idp_gateway(f"{cls.MI_IDP_A_URL}/health")
            and _wait_ready_idp_gateway(f"{cls.MI_IDP_B_URL}/health")
            and _wait_ready_idp_gateway(f"{cls.MI_GW_A_URL}/health")
            and _wait_ready_idp_gateway(f"{cls.MI_GW_B_URL}/health")
        )
        if not ready:
            _dump_service_logs()
            cls._teardown_procs()
            shutil.rmtree(cls.tmpdir, ignore_errors=True)
            raise RuntimeError("multi-instance services failed to start within the timeout")

    @classmethod
    def tearDownClass(cls):
        import shutil
        cls._teardown_procs()
        shutil.rmtree(cls.tmpdir, ignore_errors=True)

    @classmethod
    def _teardown_procs(cls):
        for p in getattr(cls, "_mi_procs", []):
            if p.poll() is not None:
                continue
            try:
                p.terminate()
                p.wait(timeout=10)
            except Exception:  # noqa: BLE001 - best-effort cleanup
                try:
                    p.kill()
                except Exception:  # noqa: BLE001
                    pass
        cls._mi_procs = []

    @staticmethod
    def _mi_login(base_url, username, password, score, otp=None, **extra):
        code = otp if otp is not None else current_totp(USERS[username]["totp_secret"])
        body = {
            "username": username, "password": password, "otp": code,
            "device_trust_score": score,
        }
        body.update(extra)
        return requests.post(f"{base_url}/login", json=body, verify=CA_CERT_PATH, timeout=5)

    @staticmethod
    def _mi_access(base_url, resource, token):
        headers = {"Authorization": f"Bearer {token}"}
        return requests.get(f"{base_url}/access/{resource}", headers=headers,
                            verify=CA_CERT_PATH, timeout=5)

    def test_lockout_on_idp_a_is_enforced_by_idp_b(self):
        """A lockout triggered against instance A must be enforced by
        instance B -- the failure counter lives in the shared store, not in
        either process's memory."""
        username = f"mi-lockout-{id(self)}"
        for _ in range(5):
            r = self._mi_login(self.MI_IDP_A_URL, username, "Wrong#Pass", 90,
                               otp="000000")
            self.assertEqual(r.status_code, 401)
        r = self._mi_login(self.MI_IDP_B_URL, username, "Wrong#Pass", 90,
                           otp="000000")
        self.assertEqual(r.status_code, 429)
        self.assertEqual(r.json()["error"], "account_locked")
        self.assertIn("retry_after_seconds", r.json())

    def test_revocation_via_cli_enforced_by_other_gateway(self):
        r = self._mi_login(self.MI_IDP_A_URL, "alice", "Intern#2026", 90)
        token = r.json()["access_token"]
        jti = r.json()["claims"]["jti"]
        self.assertEqual(self._mi_access(self.MI_GW_A_URL, "docs-app", token).status_code, 200)

        # Revoke through the admin CLI as a SEPARATE process pointed at the
        # same sqlite database: the CLI must see what the IdP wrote, and
        # Gateway B (yet another process) must see what the CLI wrote. A
        # subprocess rather than an in-process call keeps this test's own
        # file-backend view of the world out of the picture entirely.
        env = {**os.environ, "ZTNA_STATE_BACKEND": "sqlite",
               "ZTNA_STATE_DIR": self.state_dir}
        result = subprocess.run(
            [sys.executable, "-m", "tools.revoke_token", "--jti", jti],
            cwd=PROJECT_ROOT, env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)

        r = self._mi_access(self.MI_GW_B_URL, "docs-app", token)
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.json()["error"], "token_revoked")

    def test_segment_merge_yields_one_valid_chain(self):
        from common import audit_merge
        from common.audit_log import verify_events_chain, read_events_from_path

        # Drive traffic through BOTH pairs so every instance's segment has
        # events of its own to contribute.
        r = self._mi_login(self.MI_IDP_A_URL, "alice", "Intern#2026", 90)
        self.assertEqual(
            self._mi_access(self.MI_GW_A_URL, "docs-app", r.json()["access_token"]).status_code, 200)
        r = self._mi_login(self.MI_IDP_B_URL, "alice", "Intern#2026", 90)
        self.assertEqual(
            self._mi_access(self.MI_GW_B_URL, "docs-app", r.json()["access_token"]).status_code, 200)

        # Let in-flight appends land before merging.
        time.sleep(0.5)

        out = os.path.join(self.tmpdir, "merged.jsonl")
        first = audit_merge.merge_segments(segment_dir=self.seg_dir, output=out)
        self.assertGreater(first["count"], 0)
        ok, details = verify_events_chain(read_events_from_path(out))
        self.assertTrue(ok, details)
        with open(out, "rb") as f:
            first_bytes = f.read()

        # Idempotent: a second merge over the same segments is byte-identical.
        audit_merge.merge_segments(segment_dir=self.seg_dir, output=out)
        with open(out, "rb") as f:
            self.assertEqual(f.read(), first_bytes)

        # Every segment's own chain is intact before any merge.
        report = audit_merge.verify_segments(segment_dir=self.seg_dir)
        self.assertTrue(report["ok"], report)
        self.assertEqual(first["count"], report["count"])

    def test_challenge_issued_by_idp_a_attested_against_idp_b(self):
        """A challenge handed out by instance A must be consumable by
        instance B -- challenges live in the shared store under sqlite.
        On the file/memory backends this flow would fail with
        no_outstanding_challenge, which is exactly the contrast this test
        pins down."""
        import base64 as _b64
        from cryptography.hazmat.primitives.asymmetric import rsa, padding
        from cryptography.hazmat.primitives import hashes, serialization

        device_id = f"mi-challenge-{id(self)}"
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pub_pem = key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("ascii")

        r = requests.post(f"{self.MI_IDP_A_URL}/enroll", json={
            "device_id": device_id, "public_key_pem": pub_pem,
            "hardware_backed": False,
        }, verify=CA_CERT_PATH, timeout=5)
        self.assertEqual(r.status_code, 200)  # auto-approved in this fixture

        chal = requests.post(f"{self.MI_IDP_A_URL}/challenge",
                             json={"device_id": device_id},
                             verify=CA_CERT_PATH, timeout=5)
        self.assertEqual(chal.status_code, 200)
        nonce_b64 = chal.json()["nonce"]
        sig_b64 = _b64.b64encode(key.sign(
            _b64.b64decode(nonce_b64), padding.PKCS1v15(), hashes.SHA256())).decode("ascii")

        r = self._mi_login(self.MI_IDP_B_URL, "bob", "Manager#2026", 95,
                           device_id=device_id, attestation_signature=sig_b64)
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.json()["claims"]["attested"])

    def test_ready_reports_sqlite_state_store_on_both_idps(self):
        for url in (self.MI_IDP_A_URL, self.MI_IDP_B_URL):
            r = requests.get(f"{url}/ready", verify=CA_CERT_PATH, timeout=5)
            self.assertEqual(r.status_code, 200)
            store = r.json()["checks"]["state_store"]
            self.assertTrue(store.startswith("sqlite"), store)


@unittest.skipUnless(os.environ.get("ZTNA_REDIS_URL"),
                     "needs a live redis: docker run -p 6379:6379 redis:7-alpine "
                     "(or docker compose -f docker-compose.redis-test.yml up -d) and "
                     "ZTNA_REDIS_URL=redis://127.0.0.1:6379/0")
class TestRedisBackend(unittest.TestCase):
    """GAP-07: the RedisBackend's StorageBackend contract, its two
    concurrency primitives (atomic_update / pop), and its fail-closed
    behavior -- exercised against a REAL redis server, not a mock.

    Pure unit tests: RedisBackend instances are constructed directly and
    never installed via storage.set_backend, so the module-level services
    (which run on the default file backend) and every other test are
    untouched. Skipped wholesale when ZTNA_REDIS_URL is unset -- the CI
    redis-tests job sets it; the regular matrix job shows skipped=8.
    """

    def _backend(self):
        from common.storage import RedisBackend
        backend = RedisBackend(os.environ["ZTNA_REDIS_URL"])
        self.addCleanup(backend.close)
        return backend

    def test_get_set_delete_roundtrip(self):
        backend = self._backend()
        ns = f"rb-roundtrip-{id(self)}"
        value = {"a": 1, "b": [2, 3], "unicode": "héllo"}
        backend.set(ns, "k", value)
        self.assertEqual(backend.get(ns, "k"), value)
        self.assertIsNone(backend.get(ns, "missing"))
        self.assertEqual(backend.get(ns, "missing", "fallback"), "fallback")
        backend.delete(ns, "k")
        self.assertIsNone(backend.get(ns, "k"))
        backend.replace_namespace(ns, {})

    def test_all_lists_namespace_keys_only(self):
        backend = self._backend()
        ns1, ns2 = f"rb-all-1-{id(self)}", f"rb-all-2-{id(self)}"
        backend.set(ns1, "a", {"n": 1})
        backend.set(ns1, "b", {"n": 2})
        backend.set(ns2, "c", {"n": 3})
        self.assertEqual(backend.all(ns1), {"a": {"n": 1}, "b": {"n": 2}})
        self.assertEqual(backend.all(ns2), {"c": {"n": 3}})
        backend.replace_namespace(ns1, {})
        backend.replace_namespace(ns2, {})

    def test_replace_namespace_replaces_old_keys(self):
        backend = self._backend()
        ns = f"rb-replace-{id(self)}"
        backend.set(ns, "old1", 1)
        backend.set(ns, "old2", 2)
        backend.replace_namespace(ns, {"new": {"x": 1}})
        self.assertEqual(backend.all(ns), {"new": {"x": 1}})
        backend.replace_namespace(ns, {})

    def test_atomic_update_increments_across_two_backends(self):
        """Two backend objects = two sockets = two 'processes'. Interleaved
        atomic_update calls must not lose updates -- WATCH contention is
        exercised for real."""
        backend_a = self._backend()
        backend_b = self._backend()
        ns, key = f"rb-au-{id(self)}", "counter"
        total = 20
        for i in range(total):
            target = backend_a if i % 2 == 0 else backend_b
            target.atomic_update(ns, key, lambda: 0, lambda n: n + 1)
        self.assertEqual(backend_a.get(ns, key), total)
        backend_a.replace_namespace(ns, {})

    def test_atomic_update_mutator_applies_on_first_insert(self):
        backend = self._backend()
        ns, key = f"rb-first-{id(self)}", "failures"
        first = backend.atomic_update(ns, key, lambda: [],
                                      lambda entries: entries + ["t1"])
        self.assertEqual(first, ["t1"], "first increment must count")
        second = backend.atomic_update(ns, key, lambda: [],
                                       lambda entries: entries + ["t2"])
        self.assertEqual(second, ["t1", "t2"])
        backend.replace_namespace(ns, {})

    def test_pop_returns_value_once(self):
        backend = self._backend()
        ns, key = f"rb-pop-{id(self)}", "challenge"
        backend.set(ns, key, {"nonce_b64": "abc", "expires_at": 999})
        self.assertEqual(backend.pop(ns, key), {"nonce_b64": "abc", "expires_at": 999})
        self.assertIsNone(backend.pop(ns, key), "single-use: second pop is None")
        self.assertIsNone(backend.get(ns, key))
        backend.replace_namespace(ns, {})

    def test_health_ping_ok(self):
        backend = self._backend()
        ok, detail = backend.health()
        self.assertTrue(ok, detail)
        self.assertIn("redis backend", detail)

    def test_dead_port_fails_closed(self):
        """The deliberate fail-closed decision: an unreachable store raises
        RedisUnavailable (request path -> 500 deny) and health() reports
        unhealthy (/ready -> 503)."""
        from common.storage import RedisBackend, RedisUnavailable
        dead = RedisBackend("redis://127.0.0.1:9/0")
        with self.assertRaises(RedisUnavailable):
            dead.get("ns", "k")
        ok, detail = dead.health()
        self.assertFalse(ok)
        self.assertIn("unavailable", detail)


class TestAdminPortal(unittest.TestCase):
    """Phase 2 (GAP-04/05/06): the admin portal service -- session auth,
    device/session/policy actions over HTTP, derived metrics (JSON +
    Prometheus text) and heuristic alerting. The portal is the FIFTH
    service, started in setUpModule alongside the other four, sharing the
    same state backend."""

    def _portal_login(self, username, password, otp=None):
        code = otp if otp is not None else current_totp(USERS[username]["totp_secret"])
        return requests.post(f"{ADMIN_URL}/login", json={
            "username": username, "password": password, "otp": code,
        }, verify=CA_CERT_PATH, timeout=5)

    def _portal(self, method, path, token=None, json_body=None):
        headers = {}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return requests.request(method, f"{ADMIN_URL}{path}", headers=headers,
                                json=json_body, verify=CA_CERT_PATH, timeout=5)

    @staticmethod
    def _admin_token():
        return requests.post(f"{ADMIN_URL}/login", json={
            "username": "admin", "password": "Admin#2026",
            "otp": current_totp(USERS["admin"]["totp_secret"]),
        }, verify=CA_CERT_PATH, timeout=5).json()["token"]

    def test_portal_login_wrong_password_rejected(self):
        r = self._portal_login("admin", "Wrong#Pass1")
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.json()["error"], "invalid_credentials")

    def test_portal_login_wrong_otp_rejected(self):
        r = self._portal_login("admin", "Admin#2026", otp="000000")
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.json()["error"], "invalid_otp")

    def test_portal_login_non_admin_role_forbidden(self):
        r = self._portal_login("alice", "Intern#2026")
        self.assertEqual(r.status_code, 403)
        self.assertEqual(r.json()["error"], "not_admin")

    def test_portal_login_success_returns_token(self):
        r = self._portal_login("admin", "Admin#2026")
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertTrue(body["token"])
        self.assertEqual(body["expires_in"], 900)

    def test_api_requires_session_token(self):
        r = requests.get(f"{ADMIN_URL}/api/overview", verify=CA_CERT_PATH, timeout=5)
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.json()["error"], "session_required")
        r = self._portal("GET", "/api/overview", token="garbage-token")
        self.assertEqual(r.status_code, 401)

    def test_portal_approve_device_enables_attested_login(self):
        device_id = f"portal-approve-{id(self)}"
        _, enroll_resp = enroll_only(device_id)
        self.assertEqual(enroll_resp.status_code, 202)  # pending, as expected

        token = self._admin_token()
        r = self._portal("POST", "/api/devices/approve",
                         token=token, json_body={"device_id": device_id})
        self.assertEqual(r.status_code, 200)

        _, sig = enroll_and_sign(device_id)
        login_resp = login("bob", "Manager#2026", 95, device_id=device_id,
                           attestation_signature=sig)
        self.assertTrue(login_resp.json()["claims"]["attested"])

    def test_portal_revoke_device_sweeps_live_tokens(self):
        device_id = f"portal-revoke-{id(self)}"
        _, sig = enroll_and_sign(device_id)
        login_resp = login("bob", "Manager#2026", 95, device_id=device_id,
                           attestation_signature=sig)
        access_token = login_resp.json()["access_token"]
        self.assertEqual(access("docs-app", access_token).status_code, 200)

        token = self._admin_token()
        r = self._portal("POST", "/api/devices/revoke", token=token,
                         json_body={"device_id": device_id, "reason": "test_revoke"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["swept_tokens"], 1)

        resp = access("docs-app", access_token)
        self.assertEqual(resp.status_code, 401)
        self.assertEqual(resp.json()["error"], "token_revoked")

    def test_portal_revoke_session_by_jti_and_username(self):
        # By jti.
        login_resp = login("alice", "Intern#2026", 90)
        jti = login_resp.json()["claims"]["jti"]
        access_token = login_resp.json()["access_token"]
        token = self._admin_token()
        r = self._portal("POST", "/api/sessions/revoke", token=token,
                         json_body={"jti": jti})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(access("docs-app", access_token).status_code, 401)

        # By username ("log out everywhere" -- partial GAP-15).
        fresh = login("alice", "Intern#2026", 90)
        fresh_token = fresh.json()["access_token"]
        r = self._portal("POST", "/api/sessions/revoke", token=token,
                         json_body={"username": "alice"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(access("docs-app", fresh_token).status_code, 401)

    def test_portal_policies_list_and_reload(self):
        token = self._admin_token()
        r = self._portal("GET", "/api/policies", token=token)
        self.assertEqual(r.status_code, 200)
        policies = r.json()["policies"]
        self.assertIn("docs-app", policies)
        self.assertIn("finance-app", policies)

        # Mutate the policy file on disk, reload through the PORTAL process,
        # confirm its view changed -- then restore everything. Binary mode
        # both ways (a text-mode str written to a "wb" handle raises, and a
        # truncated policy file blocks every service's preflight); the
        # mutation goes through a temp file + os.replace so a crash can
        # never leave a half-written policy on disk.
        policy_path = os.path.join(PROJECT_ROOT, "pdp", "policies.json")
        tmp_path = policy_path + ".portal_test"
        with open(policy_path, "rb") as f:
            original_bytes = f.read()
        original = json.loads(original_bytes)
        try:
            mutated = json.loads(original_bytes)
            mutated["resources"]["docs-app"]["min_device_trust"] = 999
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(mutated, f)
            os.replace(tmp_path, policy_path)
            r = self._portal("POST", "/api/policies/reload", token=token)
            self.assertEqual(r.status_code, 200)
            r = self._portal("GET", "/api/policies", token=token)
            self.assertEqual(r.json()["policies"]["docs-app"]["min_device_trust"], 999)
        finally:
            with open(policy_path, "wb") as f:
                f.write(original_bytes)
            try:
                os.remove(tmp_path)
            except OSError:
                pass
            self._portal("POST", "/api/policies/reload", token=token)  # portal back to baseline
        r = self._portal("GET", "/api/policies", token=token)
        self.assertEqual(r.json()["policies"]["docs-app"]["min_device_trust"],
                         original["resources"]["docs-app"]["min_device_trust"])

    def test_portal_metrics_json_and_prometheus_text(self):
        token = self._admin_token()
        r = self._portal("GET", "/api/metrics", token=token)
        self.assertEqual(r.status_code, 200)
        snap = r.json()["metrics"]
        for key in ("counts", "devices", "issued_tokens", "revocations",
                    "access_attempts", "window_seconds"):
            self.assertIn(key, snap)

        r = requests.get(f"{ADMIN_URL}/metrics", verify=CA_CERT_PATH, timeout=5)
        self.assertEqual(r.status_code, 200)
        self.assertIn("text/plain", r.headers.get("Content-Type", ""))
        text = r.text
        self.assertIn("# HELP pyztna_events_total", text)
        self.assertIn("# TYPE pyztna_devices gauge", text)
        self.assertIn("pyztna_devices_total ", text)

    def test_portal_audit_tail_limit(self):
        token = self._admin_token()
        r = self._portal("GET", "/api/audit?limit=3", token=token)
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual(body["count"], 3)
        events = body["events"]
        self.assertEqual(events[0].get("event"), "admin_action",
                         "newest event is this test's own admin action")
        stamps = [e.get("timestamp", 0) for e in events]
        self.assertEqual(stamps, sorted(stamps, reverse=True), "newest first")

    def test_alerts_warning_on_failure_storm_and_clear(self):
        username = f"alerttest-{id(self)}"
        # Drive 5 failed IdP logins (6th triggers the lockout + a 429 with
        # an account_locked audit event). Disposable username so no shared
        # account is harmed.
        for _ in range(5):
            self.assertEqual(login(username, "Wrong#Pass", 90, otp="000000").status_code, 401)
        self.assertEqual(login(username, "Wrong#Pass", 90, otp="000000").status_code, 429)

        # Clear any pre-existing open alerts so cooldown dedup cannot mask
        # this test's own alert.
        from common.storage import get_backend
        get_backend().replace_namespace("alerts", {})

        token = self._admin_token()
        r = self._portal("GET", "/api/alerts", token=token)
        self.assertEqual(r.status_code, 200)
        alerts = r.json()["alerts"]
        self.assertTrue(
            any(a.get("rule") == "login_failure_storm" and a.get("subject") == username
                for a in alerts),
            f"expected a login_failure_storm alert for {username}, got: {alerts}")

        r = self._portal("POST", "/api/alerts/clear", token=token)
        self.assertEqual(r.status_code, 200)
        r = self._portal("GET", "/api/alerts", token=token)
        self.assertEqual(r.json()["alerts"], [])



# ---------------------------------------------------------------------------
# Control-plane pass: network context, risk engine, continuous verification,
# session view, and security simulation (see docs/CONTROL_PLANE.md). Added
# at the end of this file per the module docstring's own convention for
# extending the suite. Uses the SAME running services (IdP/Gateway) as
# every class above; unit-style pieces (risk math, classification) don't
# need a live service and are marked as such.
# ---------------------------------------------------------------------------

class TestNetworkContextAndRiskIntegration(unittest.TestCase):
    """Real HTTP against the live Gateway: report context, then confirm a
    low-trust device on a risky network actually gets denied by
    pdp.policy_engine.evaluate()'s new risk_score check -- not just that
    the risk math produces a number, but that the number changes what the
    Gateway does."""

    def test_context_report_requires_bearer_token(self):
        r = requests.post(f"{GATEWAY_URL}/context", json={"network_type": "lan"},
                          verify=CA_CERT_PATH, timeout=5)
        self.assertEqual(r.status_code, 401)

    def test_context_report_accepted_with_valid_token_and_visible_to_risk_engine(self):
        device_id = f"ctx-dev-{id(self)}"
        r = login("alice", "Intern#2026", 90, device_id=device_id)
        self.assertEqual(r.status_code, 200)
        token = r.json()["access_token"]

        r = requests.post(f"{GATEWAY_URL}/context",
                          headers={"Authorization": f"Bearer {token}"},
                          json={"network_type": "wifi_public", "interface": "wlan0"},
                          verify=CA_CERT_PATH, timeout=5)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["context"]["network_type"], "wifi_public")

        from common import network_context
        stored = network_context.get_context(device_id)
        self.assertIsNotNone(stored)
        self.assertEqual(stored["network_type"], "wifi_public")

    def test_low_trust_device_on_risky_network_denied_by_max_risk_score_policy(self):
        """End-to-end: set a tight max_risk_score on docs-app (written to
        the real pdp/policies.json, exactly as the admin portal / Django
        control plane do it -- NOT by poking this test process's own
        _policy_cache, which the Gateway subprocess never sees), report a
        risky network context for the device, then confirm the Gateway's
        real /access call is denied for risk -- proving the wiring in
        gateway/gateway_server.py (compute risk -> pass to evaluate())
        actually runs on the request path, not just in isolation, AND that
        a policy file change made by one process reaches the Gateway
        process enforcing it (see pdp/policy_engine.py's
        _reload_if_file_changed)."""
        from common.config import POLICIES_FILE
        with open(POLICIES_FILE, "r", encoding="utf-8") as f:
            original_text = f.read()
        try:
            data = json.loads(original_text)
            data["resources"]["docs-app"]["max_risk_score"] = 5  # near-impossible to stay under
            with open(POLICIES_FILE, "w", encoding="utf-8") as f:
                json.dump(data, f)

            device_id = f"risk-dev-{id(self)}"
            r = login("alice", "Intern#2026", 55, device_id=device_id)
            self.assertEqual(r.status_code, 200)
            token = r.json()["access_token"]

            requests.post(f"{GATEWAY_URL}/context",
                         headers={"Authorization": f"Bearer {token}"},
                         json={"network_type": "tor_or_proxy"},
                         verify=CA_CERT_PATH, timeout=5)

            r = access("docs-app", token)
            self.assertEqual(r.status_code, 403)
            self.assertIn("risk_threshold_exceeded", r.json().get("reason", ""))
        finally:
            with open(POLICIES_FILE, "w", encoding="utf-8") as f:
                f.write(original_text)


class TestRiskEngineUnit(unittest.TestCase):
    """Pure function tests -- no live services needed."""

    def setUp(self):
        from common.storage import MemoryBackend, set_backend, reset_backend
        set_backend(MemoryBackend())
        self.addCleanup(reset_backend)

    def test_classify_risk_known_and_unknown_types(self):
        from common import network_context
        self.assertEqual(network_context.classify_risk("lan"), 0)
        self.assertGreater(network_context.classify_risk("wifi_public"),
                           network_context.classify_risk("lan"))
        self.assertEqual(network_context.classify_risk("totally-made-up"),
                         network_context.classify_risk("unknown"))

    def test_record_context_logs_network_change_only_on_actual_change(self):
        from common import network_context
        from common.audit_log import read_events
        network_context.record_context("dev-1", "lan")
        network_context.record_context("dev-1", "lan")  # same type again
        network_context.record_context("dev-1", "wifi_public")  # actual change
        changes = [e for e in read_events()
                  if e.get("event") == "network_change" and e.get("device_id") == "dev-1"]
        self.assertEqual(len(changes), 2, "one for the first-ever report, one for the actual change")

    def test_compute_risk_higher_for_low_trust_and_risky_network(self):
        from common import risk_engine, network_context
        network_context.record_context("dev-a", "lan")
        network_context.record_context("dev-b", "tor_or_proxy")

        good = risk_engine.compute_risk(
            {"sub": "alice", "device_id": "dev-a", "device_trust_score": 95, "attested": True},
            "docs-app", persist=False)
        bad = risk_engine.compute_risk(
            {"sub": "alice", "device_id": "dev-b", "device_trust_score": 10, "attested": False},
            "docs-app", persist=False)
        self.assertLess(good["score"], bad["score"])
        self.assertEqual(good["level"], "low")
        self.assertIn(bad["level"], ("high", "critical"))

    def test_evaluate_backward_compatible_without_risk_score(self):
        """The original two-argument call (used by every pre-existing test
        in this file) must keep working unmodified."""
        from pdp.policy_engine import evaluate
        allow, reason = evaluate(
            {"role": "intern", "device_trust_score": 60, "attested": False}, "docs-app")
        self.assertTrue(allow)
        self.assertEqual(reason, "policy_match")

    def test_evaluate_denies_on_risk_threshold_when_configured(self):
        from pdp import policy_engine
        original = dict(policy_engine._policy_cache["docs-app"])
        try:
            policy_engine._policy_cache["docs-app"]["max_risk_score"] = 10
            allow, reason = policy_engine.evaluate(
                {"role": "intern", "device_trust_score": 60, "attested": False},
                "docs-app", risk_score=50)
            self.assertFalse(allow)
            self.assertIn("risk_threshold_exceeded", reason)
        finally:
            policy_engine._policy_cache["docs-app"] = original


class TestDeviceContextUnit(unittest.TestCase):
    def setUp(self):
        from common.storage import MemoryBackend, set_backend, reset_backend
        set_backend(MemoryBackend())
        self.addCleanup(reset_backend)
        from idp import device_registry
        device_registry.reset_for_tests()

    def test_touch_device_activity_updates_enrolled_device(self):
        from idp import device_registry
        device_registry.register_device("dev-touch", _fake_pem(), hardware_backed=False)
        device_registry.touch_device_activity("dev-touch", ip_address="10.0.0.5",
                                               network_type="lan", username="alice")
        record = device_registry.get_device("dev-touch")
        self.assertEqual(record["current_ip"], "10.0.0.5")
        self.assertEqual(record["current_user"], "alice")
        self.assertIsNotNone(record["last_seen"])

    def test_touch_device_activity_noop_for_unenrolled_device(self):
        from idp import device_registry
        # Must not raise and must not create a phantom registry entry.
        device_registry.touch_device_activity("never-enrolled", ip_address="1.2.3.4")
        self.assertIsNone(device_registry.get_device("never-enrolled"))

    def test_trust_state_mapping(self):
        from idp import device_registry
        device_registry.register_device("dev-ts", _fake_pem(), hardware_backed=False)
        record = device_registry.get_device("dev-ts")
        self.assertEqual(device_registry.trust_state_for(record), device_registry.TRUST_STATE_UNTRUSTED)
        device_registry.approve_device("dev-ts")
        self.assertEqual(device_registry.trust_state_for(device_registry.get_device("dev-ts")),
                         device_registry.TRUST_STATE_TRUSTED)
        device_registry.revoke_device("dev-ts")
        self.assertEqual(device_registry.trust_state_for(device_registry.get_device("dev-ts")),
                         device_registry.TRUST_STATE_REVOKED)
        self.assertEqual(device_registry.trust_state_for(None), device_registry.TRUST_STATE_UNKNOWN)


class TestContinuousVerificationUnit(unittest.TestCase):
    def setUp(self):
        from common.storage import MemoryBackend, set_backend, reset_backend
        set_backend(MemoryBackend())
        self.addCleanup(reset_backend)
        from idp import device_registry
        from common import token_store, revocation
        device_registry.reset_for_tests()
        token_store.reset_for_tests()
        revocation.reset_for_tests()

    def test_sweep_revokes_session_of_a_device_revoked_after_issuance(self):
        from idp import device_registry
        from common import token_store, revocation, continuous_verifier

        device_registry.register_device("dev-sweep", _fake_pem(), hardware_backed=False)
        device_registry.approve_device("dev-sweep")
        token_store.record_issued("jti-sweep", "bob", time.time() + 3600, device_id="dev-sweep")

        self.assertFalse(revocation.is_revoked("jti-sweep"))
        device_registry.revoke_device("dev-sweep", reason="stolen")
        actions = continuous_verifier.sweep_once()

        self.assertEqual(len(actions), 1)
        self.assertEqual(actions[0]["reason"], "device_revoked_since_issuance")
        self.assertTrue(revocation.is_revoked("jti-sweep"))

    def test_sweep_no_action_for_healthy_session(self):
        from idp import device_registry
        from common import token_store, continuous_verifier

        device_registry.register_device("dev-healthy", _fake_pem(), hardware_backed=False)
        device_registry.approve_device("dev-healthy")
        token_store.record_issued("jti-healthy", "carol", time.time() + 3600, device_id="dev-healthy")

        actions = continuous_verifier.sweep_once()
        self.assertEqual(actions, [])


class TestSessionViewUnit(unittest.TestCase):
    def setUp(self):
        from common.storage import MemoryBackend, set_backend, reset_backend
        set_backend(MemoryBackend())
        self.addCleanup(reset_backend)
        from common import token_store, revocation
        token_store.reset_for_tests()
        revocation.reset_for_tests()

    def test_list_active_sessions_and_revoke(self):
        from common import token_store, session_view, revocation
        token_store.record_issued("jti-view-1", "bob", time.time() + 3600, device_id="dev-1")
        sessions = session_view.list_active_sessions()
        self.assertEqual(len(sessions), 1)
        self.assertEqual(sessions[0]["username"], "bob")
        self.assertFalse(sessions[0]["revoked"])

        session_view.revoke_session("jti-view-1", actor="test-admin")
        self.assertTrue(revocation.is_revoked("jti-view-1"))
        sessions = session_view.list_active_sessions()
        self.assertTrue(sessions[0]["revoked"])

    def test_revoke_all_for_user(self):
        from common import token_store, session_view, revocation
        token_store.record_issued("jti-a", "carol", time.time() + 3600, device_id="dev-a")
        token_store.record_issued("jti-b", "carol", time.time() + 3600, device_id="dev-b")
        count = session_view.revoke_all_for_user("carol", actor="test-admin")
        self.assertEqual(count, 2)
        self.assertTrue(revocation.is_revoked("jti-a"))
        self.assertTrue(revocation.is_revoked("jti-b"))


class TestSecuritySimulationUnit(unittest.TestCase):
    def setUp(self):
        from common.storage import MemoryBackend, set_backend, reset_backend
        set_backend(MemoryBackend())
        self.addCleanup(reset_backend)

    def test_rejects_non_demo_username(self):
        from common import security_simulation
        with self.assertRaises(security_simulation.SimulationError):
            security_simulation.simulate_brute_force_login("not_a_demo_user")

    def test_brute_force_simulation_locks_account_via_real_rate_limiter(self):
        from common import security_simulation, rate_limiter
        result = security_simulation.simulate_brute_force_login("alice", attempts=6)
        self.assertTrue(result["locked_out"])
        locked, _ = rate_limiter.is_locked_out("alice")
        self.assertTrue(locked)

    def test_high_risk_access_simulation_produces_denial_when_capped(self):
        from common import security_simulation
        from pdp import policy_engine
        original = dict(policy_engine._policy_cache["finance-app"])
        try:
            policy_engine._policy_cache["finance-app"]["max_risk_score"] = 5
            result = security_simulation.simulate_high_risk_access_attempt(
                "bob", "sim-dev-hr", "finance-app", network_type="tor_or_proxy",
                device_trust_score=10)
            self.assertEqual(result["policy_decision"], "deny")
            self.assertEqual(result["response"], "ACCESS_DENIED")
        finally:
            policy_engine._policy_cache["finance-app"] = original

    def test_abnormal_burst_simulation_flags_and_revokes(self):
        from common import security_simulation, token_store, revocation
        token_store.reset_for_tests()
        revocation.reset_for_tests()
        token_store.record_issued("jti-burst", "admin", time.time() + 3600, device_id="sim-dev-burst")
        result = security_simulation.simulate_abnormal_activity_burst(
            "admin", "sim-dev-burst", "docs-app", request_count=25)
        self.assertTrue(result["flagged"])
        self.assertTrue(revocation.is_revoked("jti-burst"))


def _fake_pem():
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives import serialization
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()


if __name__ == "__main__":
    unittest.main(verbosity=2)
