"""
Control-plane views. Every view below either READS live state from the
shared backend (common/storage.py) and the hash-chained audit log
(common/audit_log.py), or performs an admin ACTION by calling the exact
same functions the CLIs and admin/admin_server.py already call
(idp/device_registry.py, common/revocation.py via common/session_view.py,
pdp/policy_engine.reload_policies). Nothing here re-implements
authorization, revocation, or policy logic -- see controlplane/models.py's
docstring and docs/CONTROL_PLANE.md for the reasoning.
"""
import json
import time
import uuid

from django.contrib.auth import authenticate, login as django_login, logout as django_logout
from django.contrib.auth.decorators import login_required
from django.http import JsonResponse, HttpResponseNotAllowed
from django.shortcuts import render, redirect
from django.views.decorators.http import require_POST

from common import (network_context, risk_engine, session_view, revocation,
                    continuous_verifier, security_simulation, token_store)
from common.audit_log import read_events
from common.storage import get_backend
from idp import device_registry
from pdp.policy_engine import list_resources, describe_policy, reload_policies
from pdp.policy_engine import evaluate as pdp_evaluate  # noqa: F401 (kept for parity/imports in shell use)
from common.config import POLICIES_FILE

from .models import SecurityEventSimulation


# --------------------------------------------------------------------- auth

def login_view(request):
    error = None
    if request.method == "POST":
        username = request.POST.get("username", "")
        password = request.POST.get("password", "")
        user = authenticate(request, username=username, password=password)
        if user is not None:
            django_login(request, user)
            return redirect("dashboard")
        error = "Invalid control-plane credentials."
    return render(request, "controlplane/login.html", {"error": error})


@login_required
def logout_view(request):
    django_logout(request)
    return redirect("login")


# --------------------------------------------------------------------- dashboard

@login_required
def dashboard(request):
    return render(request, "controlplane/dashboard.html", {})


@login_required
def api_overview(request):
    sessions = session_view.list_active_sessions()
    devices = device_registry.list_devices()
    events = read_events()
    recent = events[-200:]

    denies_recent = sum(1 for e in recent if e.get("event") == "access" and e.get("decision") == "deny")
    allows_recent = sum(1 for e in recent if e.get("event") == "access" and e.get("decision") == "allow")

    risk_levels = {"low": 0, "medium": 0, "high": 0, "critical": 0}
    for s in sessions:
        # Best-effort: last known risk level from recent access events for this session.
        pass
    for e in recent:
        lvl = e.get("risk_level")
        if lvl in risk_levels:
            risk_levels[lvl] += 1

    device_counts = {"pending": 0, "approved": 0, "revoked": 0}
    for record in devices.values():
        status = record.get("status")
        if status in device_counts:
            device_counts[status] += 1

    return JsonResponse({
        "active_sessions": len(sessions),
        "revoked_sessions": sum(1 for s in sessions if s["revoked"]),
        "devices": device_counts,
        "recent_allows": allows_recent,
        "recent_denies": denies_recent,
        "risk_levels_recent": risk_levels,
        "audit_events_total": len(events),
        "generated_at": time.time(),
    })


# --------------------------------------------------------------------- devices

@login_required
def devices_view(request):
    devices = device_registry.list_devices()
    rows = []
    for device_id, record in devices.items():
        ctx = network_context.get_context(device_id)
        rows.append({
            "device_id": device_id,
            "status": record.get("status"),
            "trust_state": device_registry.trust_state_for(record),
            "hardware_backed": record.get("hardware_backed"),
            "enrolled_at": record.get("enrolled_at"),
            "last_seen": record.get("last_seen"),
            "current_user": record.get("current_user"),
            "current_ip": record.get("current_ip"),
            "network_type": (ctx or {}).get("network_type") or record.get("network_type"),
        })
    rows.sort(key=lambda r: r.get("last_seen") or 0, reverse=True)
    return render(request, "controlplane/devices.html", {"devices": rows})


@login_required
@require_POST
def device_action(request, device_id):
    action = request.POST.get("action")
    actor = request.user.get_username()
    if action == "approve":
        device_registry.approve_device(device_id, approved_by=actor)
    elif action == "revoke":
        device_registry.revoke_device(device_id, revoked_by=actor, reason="revoked via control plane")
        for jti in token_store.active_jtis_for_device(device_id):
            revocation.revoke(jti, reason="device_revoked_via_control_plane")
    return redirect("devices")


# --------------------------------------------------------------------- sessions

@login_required
def sessions_view(request):
    sessions = session_view.list_active_sessions()
    return render(request, "controlplane/sessions.html", {"sessions": sessions})


@login_required
@require_POST
def session_revoke(request, jti):
    session_view.revoke_session(jti, actor=request.user.get_username(),
                                reason=request.POST.get("reason") or "admin_revocation")
    return redirect("sessions")


@login_required
@require_POST
def session_revoke_user(request):
    username = request.POST.get("username")
    if username:
        session_view.revoke_all_for_user(username, actor=request.user.get_username(),
                                         reason="admin_revocation_all_sessions")
    return redirect("sessions")


@login_required
@require_POST
def run_verification_sweep(request):
    actions = continuous_verifier.sweep_once(actor=request.user.get_username())
    return JsonResponse({"actions": actions, "count": len(actions)})


# --------------------------------------------------------------------- network

@login_required
def network_view(request):
    contexts = network_context.list_all_contexts()
    rows = sorted(contexts.values(), key=lambda r: r.get("reported_at") or 0, reverse=True)
    return render(request, "controlplane/network.html", {"contexts": rows})


@login_required
def network_history_api(request, device_id):
    history = network_context.get_history(device_id)
    return JsonResponse({"device_id": device_id, "history": history})


# --------------------------------------------------------------------- risk

@login_required
def risk_view(request):
    all_history = risk_engine.list_all_history()
    latest = []
    for subject, history in all_history.items():
        if history:
            latest.append(history[-1])
    latest.sort(key=lambda a: a.get("assessed_at") or 0, reverse=True)
    return render(request, "controlplane/risk.html", {"assessments": latest})


@login_required
def risk_history_api(request, subject):
    return JsonResponse({"subject": subject, "history": risk_engine.get_history(subject)})


# --------------------------------------------------------------------- activity / audit

@login_required
def activity_view(request):
    events = read_events()
    event_filter = request.GET.get("event")
    if event_filter:
        events = [e for e in events if e.get("event") == event_filter]
    events = list(reversed(events))[:300]
    event_types = sorted({e.get("event") for e in read_events() if e.get("event")})
    return render(request, "controlplane/activity.html",
                 {"events": events, "event_types": event_types, "selected": event_filter or ""})


# --------------------------------------------------------------------- policies

@login_required
def policies_view(request):
    resources = []
    for name in list_resources():
        resources.append({"name": name, "policy": describe_policy(name)})
    return render(request, "controlplane/policies.html", {"resources": resources})


@login_required
@require_POST
def policy_update(request, resource_name):
    """Edit a small, explicit whitelist of fields directly in
    pdp/policies.json (the SAME file pdp/policy_engine.py already reads)
    and call the SAME reload_policies() the file's own docstring
    documents as the way to apply a change without a restart -- this is
    editing the existing system's config, not adding a second policy
    format for the PDP to somehow also understand.
    """
    editable_bool_fields = {"require_attestation", "business_hours_only"}
    editable_num_fields = {"min_device_trust", "min_role_level", "max_risk_score"}

    try:
        with open(POLICIES_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError):
        data = {"resources": {}}

    data.setdefault("resources", {})
    data["resources"].setdefault(resource_name, {})
    overrides = data["resources"][resource_name]

    for field in editable_bool_fields:
        if field in request.POST:
            overrides[field] = request.POST.get(field) == "on"
    for field in editable_num_fields:
        raw = request.POST.get(field)
        if raw:
            try:
                overrides[field] = float(raw) if "." in raw else int(raw)
            except ValueError:
                pass
        elif field in request.POST:  # submitted empty -> remove override
            overrides.pop(field, None)

    with open(POLICIES_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)

    reload_policies()
    from common.audit_log import log_event
    log_event(event="admin_action", action="policy_update", decision="allow",
              actor=request.user.get_username(), resource=resource_name)
    return redirect("policies")


# --------------------------------------------------------------------- security simulations

@login_required
def simulations_view(request):
    catalog = [
        {"key": key, "label": v["label"], "description": v["description"], "params": v["params"]}
        for key, v in security_simulation.SIMULATION_CATALOG.items()
    ]
    runs = SecurityEventSimulation.objects.all()[:100]
    return render(request, "controlplane/simulations.html",
                 {"catalog": catalog, "runs": runs, "demo_users": sorted(security_simulation.ALLOWED_SIMULATION_USERS)})


@login_required
@require_POST
def simulation_run(request, kind):
    entry = security_simulation.SIMULATION_CATALOG.get(kind)
    if entry is None:
        return JsonResponse({"error": "unknown_simulation"}, status=404)

    kwargs = {}
    for param in entry["params"]:
        value = request.POST.get(param)
        if value is None or value == "":
            continue
        if param in ("attempts", "request_count", "device_trust_score"):
            value = int(value)
        kwargs[param] = value

    record = SecurityEventSimulation.objects.create(
        simulation_id=uuid.uuid4().hex[:12], kind=kind, label=entry["label"],
        target_username=kwargs.get("username", ""), target_device_id=kwargs.get("device_id", ""),
        target_resource=kwargs.get("resource_name", ""), params_json=kwargs,
        started_by=request.user.get_username(), status="running",
    )
    try:
        result = entry["fn"](**kwargs)
        record.result_json = result
        record.response = result.get("response", "")
        record.status = "completed"
    except security_simulation.SimulationError as e:
        record.status = "failed"
        record.error = str(e)
    except Exception as e:  # noqa: BLE001 -- surface any failure to the operator, don't crash the view
        record.status = "failed"
        record.error = repr(e)
    from django.utils import timezone
    record.finished_at = timezone.now()
    record.save()

    return redirect("simulations")


# --------------------------------------------------------------------- config (read-only)

@login_required
def config_view(request):
    from common import config as cfg
    settings_summary = {
        "state_backend": cfg.STATE_BACKEND,
        "auth_backend": cfg.AUTH_BACKEND,
        "token_ttl_seconds": cfg.TOKEN_TTL_SECONDS,
        "step_up_enabled": cfg.STEP_UP_ENABLED,
        "boot_integrity_enabled": cfg.BOOT_INTEGRITY_ENABLED,
        "signed_posture_enabled": cfg.SIGNED_POSTURE_ENABLED,
        "auto_revoke_on_critical_risk": cfg.AUTO_REVOKE_ON_CRITICAL_RISK,
        "risk_level_medium": cfg.RISK_LEVEL_MEDIUM,
        "risk_level_high": cfg.RISK_LEVEL_HIGH,
        "risk_level_critical": cfg.RISK_LEVEL_CRITICAL,
        "network_type_risk": cfg.NETWORK_TYPE_RISK,
    }
    backend = get_backend()
    ok, detail = backend.health()
    return render(request, "controlplane/config.html",
                 {"settings": settings_summary, "backend_ok": ok, "backend_detail": detail})
