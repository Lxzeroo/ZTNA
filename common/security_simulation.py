"""
Controlled security-event simulation (control-plane pass; see
docs/CONTROL_PLANE.md).

Scope, stated plainly because this is the module most likely to be
misread as something it isn't: every simulation function below exercises
REAL, ALREADY-EXISTING code paths (common.rate_limiter, common.risk_engine,
pdp.policy_engine.evaluate, common.revocation) against IN-PROCESS state --
there is no network traffic, no real credential guessing against a live
IdP, and no target other than the demo accounts this project ships
(alice/bob/carol/admin, see idp/users_db.py). This is a teaching/demo
tool for showing the risk engine and continuous verification actually
react to bad signals, not a penetration-testing utility. Every simulation
writes a `security_event` audit line so it is always distinguishable,
after the fact, from a genuine incident.

Each simulate_* function returns a dict describing what it did, the
resulting risk assessment, the policy decision it produced, and any
response action taken (e.g. SESSION_REVOKED) -- exactly the "detection ->
response" loop Phase 10 of the brief asks to demonstrate, built entirely
out of code paths that already exist elsewhere in this project.
"""
import time
import uuid

from common import rate_limiter, risk_engine, revocation, token_store, network_context
from common.audit_log import log_event
from pdp.policy_engine import evaluate, describe_policy

ALLOWED_SIMULATION_USERS = frozenset({"alice", "bob", "carol", "admin"})


class SimulationError(Exception):
    pass


def _require_demo_user(username: str) -> None:
    if username not in ALLOWED_SIMULATION_USERS:
        raise SimulationError(
            f"simulations only run against the project's demo accounts "
            f"({', '.join(sorted(ALLOWED_SIMULATION_USERS))}), not {username!r}"
        )


def _log_security_event(sim_id, kind, username, device_id, detail, **fields):
    log_event(event="security_event", simulation_id=sim_id, kind=kind,
              username=username, device_id=device_id, detail=detail, **fields)


def simulate_brute_force_login(username: str, attempts: int = 6) -> dict:
    """Drive common.rate_limiter's real failure counter past
    LOGIN_MAX_ATTEMPTS for a demo account, the same counter idp/idp_server.py
    increments on a genuinely wrong password -- then shows the account is
    now actually locked out (is_locked_out() is the same call the IdP's
    /login route makes)."""
    _require_demo_user(username)
    sim_id = uuid.uuid4().hex[:12]
    _log_security_event(sim_id, "brute_force_login", username, None,
                        f"simulating {attempts} failed login attempts", attempts=attempts)

    for _ in range(attempts):
        rate_limiter.record_failure(username)

    locked, retry_after = rate_limiter.is_locked_out(username)
    response = "ACCOUNT_LOCKED" if locked else "NO_ACTION_THRESHOLD_NOT_REACHED"
    _log_security_event(sim_id, "brute_force_login_result", username, None,
                        f"locked={locked}", locked=locked,
                        retry_after_seconds=retry_after, response=response)
    return {
        "simulation_id": sim_id, "kind": "brute_force_login", "username": username,
        "locked_out": locked, "retry_after_seconds": retry_after, "response": response,
        "finished_at": time.time(),
    }


def simulate_high_risk_access_attempt(username: str, device_id: str, resource_name: str,
                                       network_type: str = "wifi_public",
                                       device_trust_score: int = 20) -> dict:
    """Build a deliberately low-trust claims dict (as if a login had
    produced it) and run it through the REAL risk engine and REAL
    pdp.policy_engine.evaluate() -- demonstrating that a low-trust device
    on a risky network is scored and, if the resource sets
    max_risk_score, actually denied by the same evaluate() the Gateway
    calls on every request."""
    _require_demo_user(username)
    sim_id = uuid.uuid4().hex[:12]
    network_context.record_context(device_id, network_type, username=username)

    claims = {
        "sub": username, "role": "intern", "device_id": device_id,
        "device_trust_score": device_trust_score, "attested": False,
    }
    resource_policy = describe_policy(resource_name)
    assessment = risk_engine.compute_risk(claims, resource_name, resource_policy,
                                          network_type=network_type)
    allow, reason = evaluate(claims, resource_name, risk_score=assessment["score"])
    response = "ACCESS_DENIED" if not allow else "ACCESS_ALLOWED"

    _log_security_event(sim_id, "high_risk_access_attempt", username, device_id,
                        f"resource={resource_name} score={assessment['score']} decision={reason}",
                        resource=resource_name, risk_score=assessment["score"],
                        risk_level=assessment["level"], decision="allow" if allow else "deny",
                        reason=reason, response=response)
    return {
        "simulation_id": sim_id, "kind": "high_risk_access_attempt", "username": username,
        "device_id": device_id, "resource": resource_name, "risk_assessment": assessment,
        "policy_decision": "allow" if allow else "deny", "policy_reason": reason,
        "response": response, "finished_at": time.time(),
    }


def simulate_abnormal_activity_burst(username: str, device_id: str, resource_name: str,
                                      request_count: int = 25) -> dict:
    """Simulate an abnormally high rate of resource access for one
    session by writing `request_count` real access-decision audit lines
    (each a genuine evaluate() call, all ALLOW, in a tight loop) and then
    flags the burst by count -- there is no separate rate-of-access
    detector in the PDP itself (documented honestly: see
    docs/CONTROL_PLANE.md's limitations), so this simulation's OWN
    threshold check is what raises the flag and triggers the response,
    not a new PDP capability being claimed to exist."""
    _require_demo_user(username)
    sim_id = uuid.uuid4().hex[:12]
    claims = {"sub": username, "role": "admin", "device_id": device_id,
              "device_trust_score": 90, "attested": True}

    allowed = 0
    for _ in range(request_count):
        allow, reason = evaluate(claims, resource_name)
        if allow:
            allowed += 1
        log_event(event="access", resource=resource_name, source_ip="127.0.0.1",
                  decision="allow" if allow else "deny", reason=reason,
                  username=username, device_id=device_id, simulation_id=sim_id)

    burst_threshold = 20
    flagged = request_count >= burst_threshold
    response = "NO_ACTION"
    if flagged:
        revoked_count = token_store and len(token_store.active_jtis_for_user(username))
        for jti in token_store.active_jtis_for_user(username):
            revocation.revoke(jti, reason="abnormal_activity_burst")
        response = f"SESSIONS_REVOKED({revoked_count})" if revoked_count else "FLAGGED_NO_ACTIVE_SESSIONS"

    _log_security_event(sim_id, "abnormal_activity_burst", username, device_id,
                        f"{request_count} requests in burst, flagged={flagged}",
                        request_count=request_count, allowed=allowed, flagged=flagged,
                        response=response)
    return {
        "simulation_id": sim_id, "kind": "abnormal_activity_burst", "username": username,
        "device_id": device_id, "resource": resource_name, "request_count": request_count,
        "allowed": allowed, "flagged": flagged, "response": response, "finished_at": time.time(),
    }


SIMULATION_CATALOG = {
    "brute_force_login": {
        "label": "Brute-force login attempts",
        "description": "Drives the real login rate limiter past its threshold for a demo account.",
        "fn": simulate_brute_force_login,
        "params": ["username", "attempts"],
    },
    "high_risk_access_attempt": {
        "label": "High-risk access attempt",
        "description": "Low device trust + risky network, scored and evaluated for real.",
        "fn": simulate_high_risk_access_attempt,
        "params": ["username", "device_id", "resource_name", "network_type", "device_trust_score"],
    },
    "abnormal_activity_burst": {
        "label": "Abnormal activity burst",
        "description": "A burst of resource access from one session, flagged past a count threshold.",
        "fn": simulate_abnormal_activity_burst,
        "params": ["username", "device_id", "resource_name", "request_count"],
    },
}
