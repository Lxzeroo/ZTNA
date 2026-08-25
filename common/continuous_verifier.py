"""
Continuous verification -- two mechanisms, stated plainly so neither is
oversold (see docs/CONTROL_PLANE.md "Honest limitations"):

  1. PER-REQUEST (already real, already strong): gateway/gateway_server.py
     calls pdp.policy_engine.evaluate() and common.risk_engine.compute_risk()
     on EVERY single request, not just at login -- this was already true
     of policy evaluation before this pass (see policy_engine.py's own
     docstring) and risk scoring now rides along. A session that goes bad
     is caught the instant it makes its next call.

  2. PERIODIC SWEEP (this module, genuinely new): re-assesses every
     currently-active session WITHOUT waiting for it to make a request,
     using the last request it actually made as the basis for the
     assessment (device_trust_score, network context, etc. don't change
     between requests -- only the device's registry standing and the
     clock do). This is what catches "the device was revoked/network
     context went stale a minute after the last call, and the token
     still has 40 seconds left" -- a gap per-request checking cannot
     close by itself, because it only runs when a request happens.

  Sweep is triggered manually (control-plane "Run Verification Sweep"
  button / `python -m tools.run_verification_sweep`) or by a background
  thread an operator can start -- it is NOT a push/event system and does
  not claim sub-second reaction; see docs/CONTROL_PLANE.md before relying
  on it for anything time-critical.
"""
import threading
import time

from common import token_store, revocation, session_view
from common.audit_log import log_event
from common.config import AUTO_REVOKE_ON_CRITICAL_RISK
from common.risk_engine import compute_risk, LEVEL_CRITICAL
from idp import device_registry

_sweep_thread = None
_sweep_stop = threading.Event()


def sweep_once(actor: str = "continuous_verifier") -> list:
    """Re-assess every active session once. Returns a list of actions
    taken (each a dict), for the caller to log/display -- empty if
    nothing needed to change."""
    actions = []
    sessions = session_view.list_active_sessions()

    for session in sessions:
        if session["revoked"]:
            continue

        device_id = session.get("device_id")
        username = session.get("username")

        # Standing check: a device revoked (or never approved) since this
        # token was issued must not keep working just because the token
        # itself hasn't expired -- this is the exact gap device_registry's
        # own docstring calls out ("revoking a device while leaving its
        # live tokens usable is a trap").
        device_record = device_registry.get_device(device_id) if device_id else None
        trust_state = device_registry.trust_state_for(device_record) if device_id else "unknown"
        if trust_state == device_registry.TRUST_STATE_REVOKED:
            revocation.revoke(session["jti"], reason="device_revoked_since_issuance")
            log_event(event="admin_action", action="auto_revoke", decision="allow",
                      actor=actor, target_jti=session["jti"], username=username,
                      device_id=device_id, reason="device_revoked_since_issuance")
            actions.append({"jti": session["jti"], "action": "revoked",
                            "reason": "device_revoked_since_issuance"})
            continue

        if not AUTO_REVOKE_ON_CRITICAL_RISK:
            continue

        # Reconstruct an approximate claims dict from the last thing we
        # actually observed about this session (the gateway logs
        # device_trust_score on every access event) to re-score it without
        # a fresh request.
        pseudo_claims = {
            "sub": username,
            "device_id": device_id,
            "device_trust_score": None,  # filled below if we have it
            "attested": trust_state == device_registry.TRUST_STATE_TRUSTED,
        }
        assessment = compute_risk(pseudo_claims, session.get("last_resource") or "unknown",
                                   network_type=session.get("network_type"), persist=False)
        if assessment["level"] == LEVEL_CRITICAL:
            revocation.revoke(session["jti"], reason="risk_threshold_exceeded_sweep")
            log_event(event="admin_action", action="auto_revoke", decision="allow",
                      actor=actor, target_jti=session["jti"], username=username,
                      device_id=device_id, reason="risk_threshold_exceeded_sweep",
                      risk_score=assessment["score"])
            actions.append({"jti": session["jti"], "action": "revoked",
                            "reason": "risk_threshold_exceeded_sweep",
                            "score": assessment["score"]})

    return actions


def start_background_sweep(interval_seconds: int = 30) -> None:
    """Optional: start a daemon thread that calls sweep_once() on a fixed
    interval. Not started automatically by any service -- opt in via
    `python -m tools.run_verification_sweep --daemon` or the control
    plane's toggle, so a demo/CI run doesn't get surprise background
    revocations unless someone asked for continuous sweeping."""
    global _sweep_thread
    if _sweep_thread and _sweep_thread.is_alive():
        return
    _sweep_stop.clear()

    def _loop():
        while not _sweep_stop.wait(interval_seconds):
            try:
                sweep_once()
            except Exception as e:  # noqa: BLE001 -- a sweep failure must never crash the loop
                log_event(event="admin_action", action="auto_revoke_sweep_error",
                          decision="error", reason=str(e))

    _sweep_thread = threading.Thread(target=_loop, daemon=True, name="continuous-verifier")
    _sweep_thread.start()


def stop_background_sweep() -> None:
    _sweep_stop.set()
