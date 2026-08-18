"""
Derived metrics for the live monitoring dashboard (GAP-05) and alerting
(GAP-06).

Design decision, stated plainly: metrics are DERIVED, not instrumented.
Every security-relevant decision in PyZTNA is already recorded in the
hash-chained audit log (`event`, `decision`, `reason`, `username`, `role`,
`device_id`, `boot_integrity`, ...), and every piece of state is already
in the shared backend. So the admin service computes its metrics from
those two sources on demand, instead of adding counter increments to the
IdP/Gateway request paths. That buys:

  * zero per-request overhead in the enforcement path;
  * identical numbers regardless of which storage backend is in use
    (counters in process memory would need a shared store anyway);
  * no drift between what the audit trail proves and what the dashboard
    shows -- the dashboard IS the audit trail, windowed and counted.

The honest cost: metrics reflect the audit log. In HA mode the canonical
chain is rebuilt by a merge step, so metrics lag the segments until a
merge runs -- the same eventual-consistency model the audit chain itself
documents (docs/HARDENING.md item 14). When `ZTNA_AUDIT_SEGMENTED` is on,
snapshot() best-effort merges first.

Prometheus compatibility: render_prometheus() emits the text exposition
format, hand-written (no dependency), so a standard Prometheus scraper
can pull `GET /metrics` from the admin service -- closing the
"no metrics endpoint" item in docs/PRODUCTION_READINESS.md.
"""
import time

from common.audit_log import read_events_from_path
from common.config import ACCESS_LOG_PATH, AUDIT_SEGMENTED, METRICS_WINDOW_SECONDS


def snapshot(window_seconds: int = None) -> dict:
    """Compute one consistent metrics snapshot.

    Windowed counters cover the last `window_seconds` of audit events;
    gauges are read from the shared state backend as they are right now.
    Never raises: every state read degrades to a zero/None value, because
    a metrics endpoint must not take the admin service down.
    """
    window_seconds = window_seconds or METRICS_WINDOW_SECONDS
    events = audit_events()

    now = time.time()
    cutoff = now - window_seconds
    recent = [e for e in events if e.get("timestamp", 0) >= cutoff]

    counts = {
        "events_total": len(recent),
        "auth_allow": 0, "auth_deny": 0,
        "access_allow": 0, "access_deny": 0, "access_error": 0,
        "admin_actions": 0, "device_enrollments": 0,
    }
    by_user = {}
    by_resource = {}
    deny_reasons = {}
    attestation_denials = 0
    account_locked_events = 0
    login_failed_usernames = {}
    login_failures = 0
    access_total = 0
    access_denied = 0
    backend_unreachable = 0

    for event in recent:
        kind = event.get("event")
        decision = event.get("decision")
        reason = event.get("reason", "")
        username = event.get("username") or "-"

        if kind == "authentication":
            if decision == "allow":
                counts["auth_allow"] += 1
            else:
                counts["auth_deny"] += 1
                login_failures += 1
                login_failed_usernames[username] = login_failed_usernames.get(username, 0) + 1
                if reason == "account_locked":
                    account_locked_events += 1
        elif kind == "access":
            access_total += 1
            user_entry = by_user.setdefault(username, {"allow": 0, "deny": 0})
            resource_entry = by_resource.setdefault(
                event.get("resource") or "-", {"allow": 0, "deny": 0})
            if decision == "allow":
                counts["access_allow"] += 1
                user_entry["allow"] += 1
                resource_entry["allow"] += 1
            elif decision == "error":
                counts["access_error"] += 1
                if "backend_unreachable" in reason:
                    backend_unreachable += 1
            else:
                counts["access_deny"] += 1
                access_denied += 1
                user_entry["deny"] += 1
                resource_entry["deny"] += 1
                deny_reasons[reason] = deny_reasons.get(reason, 0) + 1
                if "attestation" in reason or "boot_integrity" in reason:
                    attestation_denials += 1
        elif kind == "admin_action":
            counts["admin_actions"] += 1
        elif kind == "device_enrollment":
            counts["device_enrollments"] += 1

    deny_rate = (access_denied / access_total) if access_total else 0.0

    return {
        "generated_at": now,
        "window_seconds": window_seconds,
        "counts": counts,
        "by_user": by_user,
        "by_resource": by_resource,
        "deny_reasons": deny_reasons,
        "attestation_denials": attestation_denials,
        "account_locked_events": account_locked_events,
        "backend_unreachable": backend_unreachable,
        "login_attempts": {
            "total": counts["auth_allow"] + counts["auth_deny"],
            "failed": login_failures,
            "failed_usernames": login_failed_usernames,
        },
        "access_attempts": {
            "total": access_total,
            "denied": access_denied,
            "deny_rate": round(deny_rate, 4),
        },
        "devices": _devices_by_status(),
        "issued_tokens": _issued_tokens_count(),
        "revocations": _revocations_count(),
        "rate_limits": _rate_limit_state(),
        "pcr_references": _pcr_reference_state(),
        "alerts_open": _alerts_open_count(),
    }


# ---------------------------------------------------------------------------
# State-derived gauges -- each degrades to a safe value rather than raising.
# ---------------------------------------------------------------------------

def audit_events() -> list:
    """The canonical audit chain as event dicts -- best-effort merge first
    in HA (segmented) mode. Shared with the alert evaluator and the admin
    portal's audit view so all three see identical data."""
    try:
        if AUDIT_SEGMENTED:
            from common import audit_merge
            try:
                audit_merge.merge_segments()  # best-effort canonical rebuild
            except Exception:  # noqa: BLE001
                pass
        return read_events_from_path(ACCESS_LOG_PATH)
    except Exception:  # noqa: BLE001
        return []


def _devices_by_status() -> dict:
    try:
        from idp import device_registry
        devices = device_registry.list_devices()
    except Exception:  # noqa: BLE001
        return {"pending": 0, "approved": 0, "revoked": 0, "total": 0}
    statuses = {"pending": 0, "approved": 0, "revoked": 0}
    for record in devices.values():
        statuses[record.get("status", "pending")] = statuses.get(record.get("status"), 0) + 1
    statuses["total"] = len(devices)
    return statuses


def _issued_tokens_count() -> int:
    try:
        from common import token_store
        return len(token_store.load_all())
    except Exception:  # noqa: BLE001
        return 0


def _revocations_count() -> int:
    try:
        from common.storage import get_backend
        return len(get_backend().all("revocations"))
    except Exception:  # noqa: BLE001
        return 0


def _rate_limit_state():
    """Lockout state is only visible cross-process when the backend is
    shared (sqlite/redis expose atomic_update/pop); under file/memory each
    process holds its own in-memory limiter, so this reports None rather
    than a misleading empty picture."""
    try:
        from common.storage import get_backend
        backend = get_backend()
        if not (hasattr(backend, "atomic_update") and hasattr(backend, "pop")):
            return None
        entries = backend.all("rate_limits")
    except Exception:  # noqa: BLE001
        return None
    locked = {u: e for u, e in entries.items() if e.get("locked_until", 0) > time.time()}
    return {"locked_count": len(locked), "locked_usernames": sorted(locked)}


def _pcr_reference_state() -> dict:
    try:
        from common import tpm_quote
        from idp import device_registry
        ages = []
        for device_id in device_registry.list_devices():
            age = tpm_quote.reference_age_seconds(device_id)
            if age is not None:
                ages.append(age)
    except Exception:  # noqa: BLE001
        return {"count": 0, "min_age_seconds": None, "max_age_seconds": None}
    return {
        "count": len(ages),
        "min_age_seconds": min(ages) if ages else None,
        "max_age_seconds": max(ages) if ages else None,
    }


def _alerts_open_count() -> int:
    try:
        from common.storage import get_backend
        return len(get_backend().all("alerts"))
    except Exception:  # noqa: BLE001
        return 0


# ---------------------------------------------------------------------------
# Prometheus text exposition format, hand-written (no dependency).
# ---------------------------------------------------------------------------

def _escape_label(value) -> str:
    return (str(value)
            .replace("\\", "\\\\")
            .replace("\n", "\\n")
            .replace('"', '\\"'))


def render_prometheus(snap: dict) -> str:
    """Render a snapshot() dict as Prometheus text-format lines."""
    lines = []
    help_text = {}

    def emit(name, help_, type_, samples):
        help_text[name] = (help_, type_)
        for labels, value in samples:
            if labels:
                label_str = ",".join(
                    f'{k}="{_escape_label(v)}"' for k, v in sorted(labels.items()))
                lines.append(f"{name}{{{label_str}}} {value}")
            else:
                lines.append(f"{name} {value}")

    counts = snap["counts"]
    emit("pyztna_events_total", "Audit events in the metrics window.", "counter",
         [(None, counts["events_total"])])
    emit("pyztna_auth_allow_total", "Successful authentications in the window.", "counter",
         [(None, counts["auth_allow"])])
    emit("pyztna_auth_deny_total", "Failed authentications in the window.", "counter",
         [(None, counts["auth_deny"])])
    emit("pyztna_access_allow_total", "Allowed resource accesses in the window.", "counter",
         [(None, counts["access_allow"])])
    emit("pyztna_access_deny_total", "Denied resource accesses in the window.", "counter",
         [(None, counts["access_deny"])])
    emit("pyztna_access_error_total", "Backend errors in the window.", "counter",
         [(None, counts["access_error"])])
    emit("pyztna_admin_actions_total", "Admin portal actions in the window.", "counter",
         [(None, counts["admin_actions"])])
    emit("pyztna_denied_total", "Access denials by policy reason.", "counter",
         [(None, 0)] + [({"reason": r}, c) for r, c in sorted(snap["deny_reasons"].items())])
    emit("pyztna_attestation_denials_total",
         "Denials for attestation/boot-integrity reasons in the window.", "counter",
         [(None, snap["attestation_denials"])])
    emit("pyztna_account_locked_events_total", "Account lockout events in the window.", "counter",
         [(None, snap["account_locked_events"])])
    emit("pyztna_backend_unreachable_total", "Backend-unreachable events in the window.", "counter",
         [(None, snap["backend_unreachable"])])
    emit("pyztna_login_attempts_total", "Login attempts in the window.", "counter",
         [(None, snap["login_attempts"]["total"])])
    emit("pyztna_login_failures_total", "Login failures in the window.", "counter",
         [(None, snap["login_attempts"]["failed"])])
    for username, count in sorted(snap["login_attempts"]["failed_usernames"].items()):
        emit("pyztna_login_failures_total",
             "Login failures in the window, per username.", "counter",
             [({"username": username}, count)])

    devices = snap["devices"]
    emit("pyztna_devices", "Enrolled devices by status.", "gauge",
         [({"status": s}, devices[s]) for s in ("pending", "approved", "revoked")])
    emit("pyztna_devices_total", "Enrolled devices.", "gauge", [(None, devices["total"])])
    emit("pyztna_issued_tokens", "Non-expired issued-token records.", "gauge",
         [(None, snap["issued_tokens"])])
    emit("pyztna_revocations", "Entries in the revocation list.", "gauge",
         [(None, snap["revocations"])])
    if snap["rate_limits"] is not None:
        emit("pyztna_locked_users", "Currently locked-out usernames (shared backend only).",
             "gauge", [(None, snap["rate_limits"]["locked_count"])])
    pcr = snap["pcr_references"]
    emit("pyztna_pcr_references", "Devices with a boot-integrity PCR reference.", "gauge",
         [(None, pcr["count"])])
    if pcr["max_age_seconds"] is not None:
        emit("pyztna_pcr_reference_age_seconds",
             "Age of the oldest boot-integrity PCR reference.", "gauge",
             [(None, int(pcr["max_age_seconds"]))])
    emit("pyztna_alerts_open", "Open alerts.", "gauge", [(None, snap["alerts_open"])])
    emit("pyztna_up", "Admin metrics endpoint reachable.", "gauge", [(None, 1)])

    out = []
    emitted_help = set()
    for line in lines:
        metric_name = line.split("{", 1)[0].split(" ", 1)[0]
        if metric_name in help_text and metric_name not in emitted_help:
            h, t = help_text[metric_name]
            out.append(f"# HELP {metric_name} {h}")
            out.append(f"# TYPE {metric_name} {t}")
            emitted_help.add(metric_name)
        out.append(line)
    return "\n".join(out) + "\n"
