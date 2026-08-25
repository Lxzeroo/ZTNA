"""
Network context: where a device is connecting FROM, right now.

Context-awareness revision (control-plane pass -- see docs/CONTROL_PLANE.md).
This is the missing signal the original PDP never had: policy could ask
"how trustworthy is this device" (device_trust_score) but never "how
trustworthy is the network path it's using right now". A device with a
perfect posture score, connecting over open public Wi-Fi, is not the same
risk as the same device on the office LAN.

Honesty note, matching every other self-reported signal in this project
(see agent/device_posture.py's own docstring for the pattern this
follows): `network_type` is CLIENT self-reported, produced by
agent/network_detector.py's best-effort local heuristics (interface
names, gateway MAC OUI, DHCP lease hints). It is NOT independently
verified by the server the way device attestation is. It is a signal to
weight via common.config.NETWORK_TYPE_RISK, not a proven fact -- exactly
the same honest limitation GAP-01 documents for the original posture
score, and for the same reason: closing it requires either a trusted
network-location service or comparing against known-good egress IPs per
site, neither of which this classroom project implements.

Storage: through common/storage.py (shared backend), same pattern as
common/revocation.py and idp/device_registry.py -- so a context report
received by one Gateway instance is visible to another, and to the Django
control plane, which is a separate process reading the same backend.
"""
import time

from common.config import (NETWORK_TYPE_RISK, NETWORK_CONTEXT_NAMESPACE,
                            NETWORK_CONTEXT_HISTORY_NAMESPACE,
                            NETWORK_CONTEXT_HISTORY_MAX)
from common.storage import get_backend
from common.audit_log import log_event

KNOWN_TYPES = frozenset(NETWORK_TYPE_RISK.keys()) | {"unknown"}


def classify_risk(network_type: str) -> int:
    """Risk contribution (0-100) for a reported network type. Unknown or
    unrecognised types fall back to the "unknown" weight -- treating an
    unrecognised report as risky by default (fail toward caution) rather
    than as trusted (0)."""
    return NETWORK_TYPE_RISK.get((network_type or "unknown").lower(),
                                  NETWORK_TYPE_RISK["unknown"])


def record_context(device_id: str, network_type: str, interface: str = None,
                    ip_address: str = None, username: str = None) -> dict:
    """Store the latest reported network context for a device, and append
    it to a bounded history (used by the control-plane timeline / chart).

    Returns the stored record. Logs a `network_change` audit event only
    when the type actually changed from the previous sample -- a client
    reporting the same context every poll interval would otherwise flood
    the audit log with lines that carry no new information.
    """
    if not device_id:
        raise ValueError("device_id is required")

    network_type = (network_type or "unknown").lower()
    if network_type not in KNOWN_TYPES:
        network_type = "unknown"

    backend = get_backend()
    previous = backend.get(NETWORK_CONTEXT_NAMESPACE, device_id)
    now = time.time()

    record = {
        "device_id": device_id,
        "network_type": network_type,
        "interface": interface,
        "ip_address": ip_address,
        "risk_contribution": classify_risk(network_type),
        "reported_at": now,
        "username": username,
    }
    backend.set(NETWORK_CONTEXT_NAMESPACE, device_id, record)

    history = backend.get(NETWORK_CONTEXT_HISTORY_NAMESPACE, device_id, default=[])
    history = list(history) + [record]
    if len(history) > NETWORK_CONTEXT_HISTORY_MAX:
        history = history[-NETWORK_CONTEXT_HISTORY_MAX:]
    backend.set(NETWORK_CONTEXT_HISTORY_NAMESPACE, device_id, history)

    if previous is None or previous.get("network_type") != network_type:
        log_event(event="network_change", device_id=device_id, username=username,
                  decision="observed",
                  reason=f"network_type {previous.get('network_type') if previous else 'none'} -> {network_type}",
                  network_type=network_type, ip_address=ip_address,
                  risk_contribution=record["risk_contribution"])

    return record


def get_context(device_id: str):
    """Latest known network context for a device, or None if never reported."""
    return get_backend().get(NETWORK_CONTEXT_NAMESPACE, device_id)


def get_history(device_id: str) -> list:
    return get_backend().get(NETWORK_CONTEXT_HISTORY_NAMESPACE, device_id, default=[])


def list_all_contexts() -> dict:
    """device_id -> latest context record, for every device that has ever
    reported one. Used by the control plane's Network page."""
    return get_backend().all(NETWORK_CONTEXT_NAMESPACE)


def reset_for_tests() -> None:
    backend = get_backend()
    backend.replace_namespace(NETWORK_CONTEXT_NAMESPACE, {})
    backend.replace_namespace(NETWORK_CONTEXT_HISTORY_NAMESPACE, {})
