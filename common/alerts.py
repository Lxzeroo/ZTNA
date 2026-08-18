"""
Heuristic alerting on top of the derived metrics (GAP-06).

Rules are evaluated against the audit-log window and the metrics snapshot
(common/metrics.py), so they need nothing beyond what the admin service
already reads. Each rule is a threshold over evidence the audit trail
itself carries -- this is alerting you can defend afterwards, because
every count behind an alert is an entry in the hash-chained log.

Alerts live in the shared state backend (namespace "alerts"), so they
survive restarts and are visible to every admin portal instance. Dedup is
cooldown-based: an identical open alert (same rule + subject) raised
within ZTNA_ALERT_COOLDOWN_SECONDS is not re-raised. Clearing is a human
action (the portal's "Clear alerts" button) -- there is no automatic
resolution model, and that is stated rather than hidden: a real SOC
workflow (acknowledge/resolve/escalate, webhook/email channels) is out of
scope for this pass, noted in docs/HARDENING.md.
"""
import time
import uuid

from common import obs
from common.config import (LOGIN_MAX_ATTEMPTS, ACCESS_DENY_SPIKE_THRESHOLD,
                           ACCESS_DENY_RATE_MIN_ATTEMPTS, ACCESS_DENY_RATE_MAX,
                           ATTESTATION_DENY_THRESHOLD, ALERT_COOLDOWN_SECONDS)
from common.storage import get_backend

NAMESPACE = "alerts"
CLEARED_NAMESPACE = "alerts_cleared"


def _dedup_key(rule: str, subject) -> str:
    return f"{rule}|{subject or ''}"


def _is_duplicate(rule: str, subject, now: float) -> bool:
    """True when an identical alert is still OPEN, or was cleared within
    the cooldown -- clearing dismisses the alert, it does not re-arm the
    underlying condition instantly (the portal would otherwise clear a
    storm and watch it pop straight back)."""
    key = _dedup_key(rule, subject)
    for alert in get_backend().all(NAMESPACE).values():
        if _dedup_key(alert.get("rule"), alert.get("subject")) != key:
            continue
        if now - alert.get("raised_at", 0) < ALERT_COOLDOWN_SECONDS:
            return True
    for alert in get_backend().all(CLEARED_NAMESPACE).values():
        if _dedup_key(alert.get("rule"), alert.get("subject")) != key:
            continue
        if now - alert.get("cleared_at", 0) < ALERT_COOLDOWN_SECONDS:
            return True
    return False


def _make(rule, severity, title, detail, window_seconds, sample_counts, subject):
    return {
        "alert_id": uuid.uuid4().hex,
        "rule": rule,
        "severity": severity,
        "title": title,
        "detail": detail,
        "raised_at": time.time(),
        "window_seconds": window_seconds,
        "sample_counts": sample_counts,
        "subject": subject,
    }


def evaluate_alerts(snapshot: dict, now: float = None) -> list:
    """Evaluate all rules against a metrics snapshot; return the NEW
    alerts raised (after cooldown dedup). The snapshot already carries the
    windowed audit-derived counts (common.metrics.snapshot) -- this
    function only applies thresholds."""
    now = now if now is not None else time.time()
    window_seconds = snapshot.get("window_seconds", 0)
    new_alerts = []

    def raise_if(condition, rule, severity, title, detail, sample_counts, subject=None):
        if not condition or _is_duplicate(rule, subject, now):
            return
        new_alerts.append(_make(rule, severity, title, detail,
                                window_seconds, sample_counts, subject))

    # (a) Credential-stuffing / lockout: one username failing repeatedly,
    # or the lockout itself firing -- both are per-username audit facts.
    for username, count in snapshot["login_attempts"]["failed_usernames"].items():
        if count >= LOGIN_MAX_ATTEMPTS:
            raise_if(True, "login_failure_storm", "warning",
                     "repeated login failures for one account",
                     f"{count} failed logins for '{username}' within "
                     f"{window_seconds}s -- possible credential stuffing.",
                     {"failed_logins": count}, subject=username)
    if snapshot["account_locked_events"] > 0:
        raise_if(True, "login_failure_storm", "warning",
                 "account lockout triggered",
                 f"{snapshot['account_locked_events']} account-lockout "
                 f"event(s) within {window_seconds}s.",
                 {"lockout_events": snapshot["account_locked_events"]})

    # (b) Policy-violation spike: unusually many (or an unusually high rate
    # of) access denials.
    attempts = snapshot["access_attempts"]
    raise_if(
        attempts["denied"] >= ACCESS_DENY_SPIKE_THRESHOLD,
        "policy_violation_spike", "warning",
        "access-denial spike",
        f"{attempts['denied']} access denials within {window_seconds}s "
        f"(threshold {ACCESS_DENY_SPIKE_THRESHOLD}).",
        {"denied": attempts["denied"]})
    raise_if(
        attempts["total"] >= ACCESS_DENY_RATE_MIN_ATTEMPTS
        and attempts["deny_rate"] > ACCESS_DENY_RATE_MAX,
        "policy_violation_spike", "warning",
        "unusually high access-denial rate",
        f"{attempts['deny_rate']:.0%} of {attempts['total']} access attempts "
        f"denied within {window_seconds}s.",
        {"deny_rate": attempts["deny_rate"], "total": attempts["total"]})

    # (c) Attestation / boot-integrity denials: the highest-value signal in
    # the whole system -- a device failing cryptographic checks repeatedly
    # is either broken or someone is poking at it.
    raise_if(
        snapshot["attestation_denials"] >= ATTESTATION_DENY_THRESHOLD,
        "device_tampering", "critical",
        "repeated attestation / boot-integrity denials",
        f"{snapshot['attestation_denials']} attestation or boot-integrity "
        f"denials within {window_seconds}s -- possible device tampering.",
        {"denials": snapshot["attestation_denials"]})

    # (d) Backend unreachable: operational, and always worth an alert.
    raise_if(
        snapshot["backend_unreachable"] > 0,
        "backend_unreachable", "error",
        "protected backend unreachable",
        f"{snapshot['backend_unreachable']} backend-unreachable event(s) "
        f"within {window_seconds}s.",
        {"events": snapshot["backend_unreachable"]})

    return new_alerts


def record_alerts(alerts: list) -> None:
    backend = get_backend()
    for alert in alerts:
        backend.set(NAMESPACE, alert["alert_id"], alert)
        obs.warning("admin", "alert_raised", rule=alert["rule"],
                    severity=alert["severity"], title=alert["title"],
                    subject=alert.get("subject"))


def open_alerts() -> list:
    alerts = list(get_backend().all(NAMESPACE).values())
    return sorted(alerts, key=lambda a: a.get("raised_at", 0))


def clear_alerts() -> int:
    """Dismiss every open alert: move them into the cleared graveyard
    (with a cleared_at stamp) so cooldown dedup keeps suppressing the same
    condition for a while -- otherwise the next evaluation would re-raise
    a storm the admin just dismissed."""
    backend = get_backend()
    now = time.time()
    cleared = 0
    for alert_id, alert in backend.all(NAMESPACE).items():
        entry = dict(alert)
        entry["cleared_at"] = now
        backend.set(CLEARED_NAMESPACE, alert_id, entry)
        cleared += 1
    backend.replace_namespace(NAMESPACE, {})
    return cleared


def reset_for_tests() -> None:
    get_backend().replace_namespace(NAMESPACE, {})
    get_backend().replace_namespace(CLEARED_NAMESPACE, {})
