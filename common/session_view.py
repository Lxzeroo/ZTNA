"""
Session view: a read-friendly join over state that already exists, for
the control plane's Sessions page (control-plane pass; see
docs/CONTROL_PLANE.md).

There is deliberately no new "Session" table here. A live session IS a
non-expired common/token_store.py record; its human-readable enrichment
(last resource touched, last risk score, allow/deny history) comes from
the hash-chained audit log (common/audit_log.py). Revocation calls the
SAME function tools/revoke_token.py and admin/admin_server.py already
call (common/revocation.py) -- so a session revoked from the Django
control plane is enforced by the Gateway on its very next request, with
no separate enforcement path to keep in sync.
"""
import time

from common import token_store, revocation, network_context
from common.audit_log import read_events
from idp import device_registry


def _latest_access_by_jti(events: list) -> dict:
    """jti -> most recent access event, scanning newest-first and keeping
    the first (i.e. latest) match per jti. Access events don't carry jti
    directly (verify_token strips it before the gateway logs), so this
    joins on username+device_id+time proximity is NOT attempted --
    instead we key by (username, device_id) since that's what the audit
    log actually has, and present it per active token via that pair."""
    latest = {}
    for event in reversed(events):
        if event.get("event") != "access":
            continue
        key = (event.get("username"), event.get("device_id"))
        if key not in latest:
            latest[key] = event
    return latest


def list_active_sessions() -> list:
    """Every non-expired issued token, enriched with the caller's most
    recent access decision/resource/risk (if any) and device trust state.
    """
    now = time.time()
    tokens = token_store.load_all()
    events = read_events()
    latest_by_pair = _latest_access_by_jti(events)

    sessions = []
    for record in tokens:
        jti = record["jti"]
        username = record.get("username")
        device_id = record.get("device_id")
        last_event = latest_by_pair.get((username, device_id))
        device_record = device_registry.get_device(device_id) if device_id else None
        net_ctx = network_context.get_context(device_id) if device_id else None

        sessions.append({
            "jti": jti,
            "username": username,
            "device_id": device_id,
            "issued_at": record.get("issued_at"),
            "expires_at": record.get("exp"),
            "seconds_remaining": max(0, round(record.get("exp", 0) - now, 1)),
            "revoked": revocation.is_revoked(jti),
            "last_resource": last_event.get("resource") if last_event else None,
            "last_decision": last_event.get("decision") if last_event else None,
            "last_reason": last_event.get("reason") if last_event else None,
            "last_seen": last_event.get("timestamp") if last_event else record.get("issued_at"),
            "device_trust_state": (device_registry.trust_state_for(device_record)
                                    if device_id else "unknown"),
            "network_type": net_ctx.get("network_type") if net_ctx else None,
        })

    sessions.sort(key=lambda s: s.get("last_seen") or 0, reverse=True)
    return sessions


def revoke_session(jti: str, actor: str, reason: str = "admin_revocation") -> bool:
    """Revoke one session by jti. Returns True (revocation.revoke() is
    idempotent and always succeeds for a well-formed jti -- there's no
    "not found" case worth distinguishing, matching tools/revoke_token.py's
    own behaviour)."""
    revocation.revoke(jti, reason=reason)
    from common.audit_log import log_event
    log_event(event="admin_action", action="session_revoke", decision="allow",
              actor=actor, target_jti=jti, reason=reason)
    return True


def revoke_all_for_user(username: str, actor: str, reason: str = "admin_revocation") -> int:
    jtis = token_store.active_jtis_for_user(username)
    for jti in jtis:
        revocation.revoke(jti, reason=reason)
    from common.audit_log import log_event
    log_event(event="admin_action", action="session_revoke_user", decision="allow",
              actor=actor, target_user=username, reason=reason, count=len(jtis))
    return len(jtis)
