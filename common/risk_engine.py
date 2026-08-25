"""
Composite risk scoring -- the missing "how risky is this request, right
now" number the original PDP never computed (control-plane pass, see
docs/CONTROL_PLANE.md).

This deliberately does NOT replace pdp/policy_engine.py's ABAC checks.
Those remain the authoritative allow/deny for role, device trust,
attestation, boot integrity, step-up, business hours. Risk scoring is an
ADDITIONAL, orthogonal signal layered on top: a resource can now also
declare `max_risk_score` in pdp/policies.json, and evaluate() (see
pdp/policy_engine.py) denies when the composite score exceeds it -- one
more dimension in the same evaluate() call, not a second authorization
system living beside the first.

Score = sum of independently-explainable factors, each capped, so a
denial or a dashboard can always show its work ("why is this 72?") rather
than an opaque model output. This is a rule-based heuristic, not a
trained classifier -- appropriate for a classroom ZTNA project, and it
keeps the same "policy or state file, not process source" precedent
common/config.NETWORK_TYPE_RISK and pdp/policies.json set: an operator
can retune the weights via ZTNA_NETWORK_RISK_JSON / ZTNA_RISK_LEVEL_*
without touching this file.
"""
import time

from common.config import (RISK_LEVEL_MEDIUM, RISK_LEVEL_HIGH, RISK_LEVEL_CRITICAL,
                            RISK_ASSESSMENT_HISTORY_NAMESPACE,
                            RISK_ASSESSMENT_HISTORY_MAX)
from common import network_context, rate_limiter
from common.storage import get_backend

LEVEL_LOW, LEVEL_MEDIUM, LEVEL_HIGH, LEVEL_CRITICAL = "low", "medium", "high", "critical"


def _level_for(score: int) -> str:
    if score >= RISK_LEVEL_CRITICAL:
        return LEVEL_CRITICAL
    if score >= RISK_LEVEL_HIGH:
        return LEVEL_HIGH
    if score >= RISK_LEVEL_MEDIUM:
        return LEVEL_MEDIUM
    return LEVEL_LOW


def compute_risk(claims: dict, resource_name: str, resource_policy: dict = None,
                  network_type: str = None, persist: bool = True) -> dict:
    """Compute a composite 0-100 risk score for one access attempt.

    `claims` -- the verified JWT claims for the caller (role,
        device_trust_score, attested, device_id, sub, ...), the same dict
        pdp/policy_engine.evaluate() receives.
    `resource_policy` -- the merged policy dict for this resource
        (pdp.policy_engine.describe_policy(resource_name)), used for the
        sensitivity weighting. Optional -- if omitted, sensitivity is
        skipped rather than guessed.
    `network_type` -- override; if not given, the caller's most recently
        reported network context (common.network_context) is used.
    `persist` -- append this assessment to the bounded per-subject history
        (used by the control plane's risk timeline). Set False for
        read-only "what-if" calls (e.g. a dashboard preview) that
        shouldn't pollute history.

    Returns {score, level, factors: [{name, points, detail}], reason}.
    """
    factors = []
    device_id = claims.get("device_id")
    username = claims.get("sub")

    # -- device trust: invert the existing 0-100 posture score into a risk
    # contribution capped at 35 points, so a fully-untrusted device (score
    # 0) cannot alone push a request to CRITICAL -- it takes a second
    # factor (bad network, recent failures) to get there, which matches
    # this module's job of layering signals rather than re-deciding what
    # policy_engine already decides on device_trust_score alone.
    trust = claims.get("device_trust_score")
    if isinstance(trust, (int, float)):
        device_points = round((100 - max(0, min(100, trust))) * 0.35)
        factors.append({"name": "device_trust", "points": device_points,
                        "detail": f"device_trust_score={trust}"})
    else:
        factors.append({"name": "device_trust", "points": 20,
                        "detail": "device_trust_score missing/invalid"})

    if not claims.get("attested"):
        factors.append({"name": "unattested_device", "points": 10,
                        "detail": "no cryptographic device attestation on this token"})

    # -- network context (common/network_context.py) -- capped at 40.
    net_type = network_type
    if net_type is None and device_id:
        ctx = network_context.get_context(device_id)
        net_type = ctx.get("network_type") if ctx else None
    if net_type:
        net_points = min(40, network_context.classify_risk(net_type))
        factors.append({"name": "network_context", "points": net_points,
                        "detail": f"network_type={net_type}"})
    else:
        factors.append({"name": "network_context", "points": 15,
                        "detail": "no network context reported for this device"})

    # -- recent authentication trouble for this user -- capped at 20.
    if username:
        locked, retry_after = rate_limiter.is_locked_out(username)
        if locked:
            factors.append({"name": "recent_auth_failures", "points": 20,
                            "detail": f"account currently rate-limited (retry in {int(retry_after)}s)"})

    # -- resource sensitivity -- capped at 15. A borderline score matters
    # more on a high-sensitivity resource than a low one.
    if resource_policy:
        sensitivity = (resource_policy.get("sensitivity") or "").lower()
        sens_points = {"high": 15, "medium": 8, "low": 0}.get(sensitivity, 5)
        if sens_points:
            factors.append({"name": "resource_sensitivity", "points": sens_points,
                            "detail": f"resource sensitivity={sensitivity or 'unspecified'}"})

    score = max(0, min(100, sum(f["points"] for f in factors)))
    level = _level_for(score)
    reason = "; ".join(f"{f['name']}=+{f['points']}" for f in factors if f["points"])
    if not reason:
        reason = "no risk factors observed"

    assessment = {
        "username": username,
        "device_id": device_id,
        "resource": resource_name,
        "score": score,
        "level": level,
        "factors": factors,
        "reason": reason,
        "assessed_at": time.time(),
    }

    if persist and (username or device_id):
        _record_history(assessment)

    return assessment


def _record_history(assessment: dict) -> None:
    backend = get_backend()
    key = assessment.get("username") or assessment.get("device_id")
    history = backend.get(RISK_ASSESSMENT_HISTORY_NAMESPACE, key, default=[])
    history = list(history) + [assessment]
    if len(history) > RISK_ASSESSMENT_HISTORY_MAX:
        history = history[-RISK_ASSESSMENT_HISTORY_MAX:]
    backend.set(RISK_ASSESSMENT_HISTORY_NAMESPACE, key, history)


def get_history(subject: str) -> list:
    """subject is a username or device_id, whichever compute_risk keyed on."""
    return get_backend().get(RISK_ASSESSMENT_HISTORY_NAMESPACE, subject, default=[])


def list_all_history() -> dict:
    return get_backend().all(RISK_ASSESSMENT_HISTORY_NAMESPACE)


def reset_for_tests() -> None:
    get_backend().replace_namespace(RISK_ASSESSMENT_HISTORY_NAMESPACE, {})
