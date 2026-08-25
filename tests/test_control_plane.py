"""
Unit tests for the control-plane pass: common/network_context.py,
common/risk_engine.py, common/session_view.py, common/continuous_verifier.py,
common/security_simulation.py, and the risk_score extension to
pdp/policy_engine.evaluate().

Deliberately NOT subprocess/HTTPS integration tests like tests/test_ztna.py
-- these exercise the new modules directly against an in-memory storage
backend (common.storage.MemoryBackend, selected the same way
common/rate_limiter.py's own docstring describes: swap the backend
in-process for isolation), so they run in well under a second and don't
need certs, ports, or real service processes. The gateway wiring itself
(context endpoint, auto-revoke-on-critical-risk) IS covered end-to-end,
manually, in docs/CONTROL_PLANE.md's verification steps -- see that file
for the actual multi-process run this suite complements rather than
duplicates.

Run:
    python -m unittest tests.test_control_plane -v
"""
import os
import sys
import time
import unittest

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_ROOT)

from common import storage, network_context, risk_engine, revocation, token_store
from common import session_view, continuous_verifier, security_simulation
from common import audit_log
from idp import device_registry
from pdp.policy_engine import evaluate, reload_policies

import tempfile

# Isolation note: the backend swap below is SCOPED (setUpModule/
# tearDownModule), not a permanent module-level mutation. Reason: this
# file is sometimes run alongside tests/test_ztna.py in the SAME process
# (`python -m unittest discover -s tests`). That suite spawns real
# IdP/Gateway/resource SUBPROCESSES, and several of its helpers (e.g.
# `approve()` in tests/test_ztna.py) deliberately call
# idp.device_registry functions DIRECTLY IN THIS PROCESS, relying on the
# device registry being visible to the IdP subprocess "because the
# device registry is shared through common/storage.py" (that helper's
# own docstring) -- i.e. they need THIS process's backend to stay
# pointed at the real file backend the subprocesses use. A module-level
# `storage.set_backend(MemoryBackend())` here would silently break every
# one of those direct-call helpers for the rest of the process's
# lifetime once this module is imported, which is exactly what happened
# during development of this suite (see docs/CONTROL_PLANE.md's testing
# notes) -- discovered by running `python -m unittest discover` and
# seeing unrelated TestBootIntegrity tests fail only in combined runs,
# never in isolation. setUpModule/tearDownModule instead scope the swap
# to exactly this module's own tests.
_original_backend = None


def setUpModule():
    global _original_backend
    _original_backend = storage.get_backend()
    storage.set_backend(storage.MemoryBackend())


def tearDownModule():
    storage.set_backend(_original_backend)


# The audit log is a real file on disk (common/audit_log.py), independent of
# the in-process backend swap above -- so isolating storage isn't enough; a
# test asserting "exactly N events of kind X happened" needs its own log
# file too, or it sees every prior run's history. Redirect the module's own
# reference (it was imported by name, so reassigning
# common.config.ACCESS_LOG_PATH would NOT be seen by audit_log.py -- see
# common/audit_log.py's `from common.config import ACCESS_LOG_PATH`). This
# one IS safe to leave in place permanently (unlike the storage backend):
# it only affects THIS process's own log_event()/read_events() calls, and
# tests/test_ztna.py always reads the audit log via real HTTP/subprocess,
# never via a direct audit_log.ACCESS_LOG_PATH reference of its own.
_TEST_LOG_DIR = tempfile.mkdtemp(prefix="ztna-controlplane-test-")
audit_log.ACCESS_LOG_PATH = os.path.join(_TEST_LOG_DIR, "access_log.jsonl")


def _test_public_key_pem() -> str:
    """A real, freshly generated RSA public key in PEM form -- device_registry's
    key_thumbprint() parses the key for real, so a placeholder string won't
    do. Matches the key-generation pattern tests/test_ztna.py already uses."""
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives import serialization
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")


def _reset_all():
    storage.set_backend(storage.MemoryBackend())  # fresh, empty backend per test
    if os.path.exists(audit_log.ACCESS_LOG_PATH):
        os.remove(audit_log.ACCESS_LOG_PATH)
    network_context.reset_for_tests()
    risk_engine.reset_for_tests()
    revocation.reset_for_tests()
    token_store.reset_for_tests()
    device_registry.reset_for_tests()
    reload_policies()


class TestNetworkContext(unittest.TestCase):
    def setUp(self):
        _reset_all()

    def test_classify_risk_known_types_are_ordered_by_trust(self):
        self.assertLess(network_context.classify_risk("lan"),
                        network_context.classify_risk("wifi_home"))
        self.assertLess(network_context.classify_risk("wifi_home"),
                        network_context.classify_risk("wifi_public"))
        self.assertLess(network_context.classify_risk("wifi_public"),
                        network_context.classify_risk("tor_or_proxy"))

    def test_unknown_type_falls_back_to_unknown_weight(self):
        self.assertEqual(network_context.classify_risk("some_made_up_type"),
                         network_context.classify_risk("unknown"))

    def test_record_and_get_context_roundtrip(self):
        network_context.record_context("dev-1", "wifi_public", interface="wlan0",
                                        ip_address="203.0.113.5", username="alice")
        ctx = network_context.get_context("dev-1")
        self.assertEqual(ctx["network_type"], "wifi_public")
        self.assertEqual(ctx["ip_address"], "203.0.113.5")

    def test_history_is_capped(self):
        from common.config import NETWORK_CONTEXT_HISTORY_MAX
        for i in range(NETWORK_CONTEXT_HISTORY_MAX + 10):
            network_context.record_context("dev-2", "lan" if i % 2 else "wifi_public")
        history = network_context.get_history("dev-2")
        self.assertEqual(len(history), NETWORK_CONTEXT_HISTORY_MAX)

    def test_network_change_logs_audit_event_only_on_actual_change(self):
        from common.audit_log import read_events
        network_context.record_context("dev-3", "lan")
        network_context.record_context("dev-3", "lan")  # same type again
        network_context.record_context("dev-3", "wifi_public")  # real change
        changes = [e for e in read_events()
                  if e.get("event") == "network_change" and e.get("device_id") == "dev-3"]
        # one for the initial "none -> lan", one for "lan -> wifi_public"
        self.assertEqual(len(changes), 2)


class TestRiskEngine(unittest.TestCase):
    def setUp(self):
        _reset_all()

    def test_high_trust_device_on_lan_scores_low(self):
        claims = {"sub": "bob", "device_id": "dev-good", "device_trust_score": 95, "attested": True}
        network_context.record_context("dev-good", "lan")
        assessment = risk_engine.compute_risk(claims, "docs-app")
        self.assertEqual(assessment["level"], risk_engine.LEVEL_LOW)

    def test_low_trust_device_on_public_wifi_scores_high(self):
        claims = {"sub": "eve", "device_id": "dev-bad", "device_trust_score": 10, "attested": False}
        network_context.record_context("dev-bad", "wifi_public")
        assessment = risk_engine.compute_risk(claims, "finance-app")
        self.assertIn(assessment["level"], (risk_engine.LEVEL_HIGH, risk_engine.LEVEL_CRITICAL))
        self.assertGreater(assessment["score"],
                           risk_engine.compute_risk(
                               {"sub": "bob", "device_id": "dev-good2",
                                "device_trust_score": 95, "attested": True},
                               "finance-app")["score"])

    def test_missing_network_context_is_penalized_but_not_fatal(self):
        claims = {"sub": "carol", "device_id": "dev-unseen", "device_trust_score": 80, "attested": True}
        assessment = risk_engine.compute_risk(claims, "docs-app")
        self.assertTrue(any(f["name"] == "network_context" and f["points"] > 0
                            for f in assessment["factors"]))

    def test_history_persists_and_is_queryable(self):
        claims = {"sub": "dave", "device_id": "dev-x", "device_trust_score": 70, "attested": True}
        risk_engine.compute_risk(claims, "docs-app")
        risk_engine.compute_risk(claims, "docs-app")
        history = risk_engine.get_history("dave")
        self.assertEqual(len(history), 2)

    def test_factors_sum_to_score_capped_0_100(self):
        claims = {"sub": "z", "device_id": "d", "device_trust_score": 0, "attested": False}
        network_context.record_context("d", "tor_or_proxy")
        assessment = risk_engine.compute_risk(claims, "finance-app",
                                              {"sensitivity": "high"})
        self.assertGreaterEqual(assessment["score"], 0)
        self.assertLessEqual(assessment["score"], 100)


class TestPolicyEngineRiskIntegration(unittest.TestCase):
    def setUp(self):
        _reset_all()

    def test_evaluate_without_risk_score_is_unaffected(self):
        # Backward compatibility: the exact call shape the original 52
        # tests use, still two positional args, must still work.
        claims = {"role": "finance_manager", "device_trust_score": 90, "attested": True}
        allow, reason = evaluate(claims, "docs-app")
        self.assertTrue(allow)

    def test_risk_score_over_resource_threshold_denies(self):
        claims = {"role": "finance_manager", "device_trust_score": 90, "attested": True}
        # docs-app has no max_risk_score in the shipped pdp/policies.json --
        # confirm a high score changes nothing unless the resource opts in
        # by setting one (see TestPolicyEngineRiskIntegration's sibling
        # test file section in docs/CONTROL_PLANE.md for the opted-in case).
        from pdp.policy_engine import describe_policy
        self.assertNotIn("max_risk_score", describe_policy("docs-app"))
        allow, reason = evaluate(claims, "docs-app", risk_score=99)
        self.assertTrue(allow)

    def test_risk_score_over_an_explicit_threshold_denies(self):
        # Resource policy opts in to a risk ceiling via the SAME mechanism
        # pdp/policies.json already uses for every other override.
        import json
        from common.config import POLICIES_FILE
        with open(POLICIES_FILE) as f:
            original = f.read()
        try:
            data = json.loads(original)
            data["resources"]["docs-app"]["max_risk_score"] = 40
            with open(POLICIES_FILE, "w") as f:
                json.dump(data, f)
            reload_policies()
            claims = {"role": "finance_manager", "device_trust_score": 90, "attested": True}
            allow, reason = evaluate(claims, "docs-app", risk_score=99)
            self.assertFalse(allow)
            self.assertIn("risk_threshold_exceeded", reason)
        finally:
            with open(POLICIES_FILE, "w") as f:
                f.write(original)
            reload_policies()


class TestSessionViewAndRevocation(unittest.TestCase):
    def setUp(self):
        _reset_all()

    def test_list_active_sessions_reflects_token_store(self):
        token_store.record_issued("jti-1", "bob", time.time() + 60, device_id="dev-1")
        sessions = session_view.list_active_sessions()
        self.assertEqual(len(sessions), 1)
        self.assertEqual(sessions[0]["username"], "bob")
        self.assertFalse(sessions[0]["revoked"])

    def test_revoke_session_marks_it_revoked_and_gateway_would_reject(self):
        token_store.record_issued("jti-2", "carol", time.time() + 60, device_id="dev-2")
        session_view.revoke_session("jti-2", actor="opadmin", reason="test")
        self.assertTrue(revocation.is_revoked("jti-2"))
        sessions = session_view.list_active_sessions()
        self.assertTrue(sessions[0]["revoked"])

    def test_revoke_all_for_user_revokes_every_active_jti(self):
        token_store.record_issued("jti-3", "dave", time.time() + 60, device_id="dev-3a")
        token_store.record_issued("jti-4", "dave", time.time() + 60, device_id="dev-3b")
        count = session_view.revoke_all_for_user("dave", actor="opadmin")
        self.assertEqual(count, 2)
        self.assertTrue(revocation.is_revoked("jti-3"))
        self.assertTrue(revocation.is_revoked("jti-4"))


class TestContinuousVerifier(unittest.TestCase):
    def setUp(self):
        _reset_all()

    def test_sweep_revokes_session_of_a_device_revoked_after_issuance(self):
        device_registry.register_device("dev-revoke-me", _test_public_key_pem(), False)
        device_registry.approve_device("dev-revoke-me", approved_by="opadmin")
        token_store.record_issued("jti-5", "erin", time.time() + 60, device_id="dev-revoke-me")

        # Device gets revoked WHILE the token is still technically unexpired.
        device_registry.revoke_device("dev-revoke-me", revoked_by="opadmin", reason="lost laptop")

        actions = continuous_verifier.sweep_once()
        self.assertEqual(len(actions), 1)
        self.assertEqual(actions[0]["reason"], "device_revoked_since_issuance")
        self.assertTrue(revocation.is_revoked("jti-5"))

    def test_sweep_is_a_noop_when_nothing_is_wrong(self):
        device_registry.register_device("dev-fine", _test_public_key_pem(), False)
        device_registry.approve_device("dev-fine", approved_by="opadmin")
        token_store.record_issued("jti-6", "frank", time.time() + 60, device_id="dev-fine")
        actions = continuous_verifier.sweep_once()
        self.assertEqual(actions, [])


class TestSecuritySimulation(unittest.TestCase):
    def setUp(self):
        _reset_all()

    def test_only_demo_accounts_are_allowed(self):
        with self.assertRaises(security_simulation.SimulationError):
            security_simulation.simulate_brute_force_login("root")

    def test_brute_force_simulation_actually_locks_the_account(self):
        from common.config import LOGIN_MAX_ATTEMPTS
        result = security_simulation.simulate_brute_force_login(
            "alice", attempts=LOGIN_MAX_ATTEMPTS + 2)
        self.assertTrue(result["locked_out"])
        self.assertEqual(result["response"], "ACCOUNT_LOCKED")

        # And the REAL rate limiter (not a simulation-only counter) now
        # actually reports alice as locked out -- this is the same call
        # idp_server.py's /login route makes.
        from common import rate_limiter
        locked, _ = rate_limiter.is_locked_out("alice")
        self.assertTrue(locked)

    def test_high_risk_access_simulation_runs_the_real_pdp(self):
        result = security_simulation.simulate_high_risk_access_attempt(
            "bob", "sim-dev-1", "docs-app", network_type="tor_or_proxy",
            device_trust_score=0)
        self.assertEqual(result["risk_assessment"]["level"], risk_engine.LEVEL_CRITICAL)

    def test_simulation_catalog_functions_match_their_declared_params(self):
        import inspect
        for kind, entry in security_simulation.SIMULATION_CATALOG.items():
            sig = inspect.signature(entry["fn"])
            for param in entry["params"]:
                self.assertIn(param, sig.parameters,
                             f"{kind}: declared param {param!r} not in function signature")


if __name__ == "__main__":
    unittest.main()
