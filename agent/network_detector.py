"""
Best-effort local network-type detection for the client agent
(control-plane pass; see docs/CONTROL_PLANE.md).

Honesty note, same pattern as agent/device_posture.py's self-reported
score: this is a HEURISTIC run on the client, not a server-verified fact.
It looks at interface names and, if psutil is available, interface
statistics -- there is no attempt to authoritatively distinguish "home
Wi-Fi" from "public Wi-Fi" (both look identical to an interface listing;
that distinction would need something like a known-BSSID allowlist or a
captive-portal probe, neither implemented here). Where detection can't
tell, it honestly reports "unknown" rather than guessing at a specific,
possibly-wrong type -- common.config.NETWORK_TYPE_RISK scores "unknown"
as moderately risky for exactly this reason.
"""
import socket

try:
    import psutil
except ImportError:  # pragma: no cover - psutil is in requirements.txt but
    psutil = None    # keep this module importable even if it's missing.

# Interface name substrings -> network type. Order matters (first match
# wins); checked case-insensitively.
_NAME_HINTS = [
    ("wg", "vpn"), ("tun", "vpn"), ("tap", "vpn"), ("ppp", "vpn"),
    ("wlan", "wifi_home"), ("wi-fi", "wifi_home"), ("wifi", "wifi_home"),
    ("eth", "lan"), ("en0", "lan"), ("enp", "lan"), ("local area connection", "lan"),
    ("cellular", "cellular"), ("wwan", "cellular"), ("rmnet", "cellular"),
]


def _active_interface_name() -> str:
    """Name of the interface psutil reports as currently UP with traffic,
    or "" if psutil is unavailable or nothing looks active."""
    if psutil is None:
        return ""
    try:
        stats = psutil.net_if_stats()
        counters = psutil.net_io_counters(pernic=True)
    except Exception:  # noqa: BLE001 - best-effort only
        return ""

    best_name, best_bytes = "", -1
    for name, stat in stats.items():
        if not stat.isup:
            continue
        if name.lower().startswith(("lo", "loopback")):
            continue
        io = counters.get(name)
        total = (io.bytes_sent + io.bytes_recv) if io else 0
        if total > best_bytes:
            best_name, best_bytes = name, total
    return best_name


def detect_network_type() -> dict:
    """Returns {"network_type": str, "interface": str, "ip_address": str}.
    network_type is one of common.config.NETWORK_TYPE_RISK's keys, or
    "unknown"."""
    interface = _active_interface_name()
    network_type = "unknown"

    lowered = interface.lower()
    for hint, mapped in _NAME_HINTS:
        if hint in lowered:
            network_type = mapped
            break

    ip_address = ""
    try:
        # Doesn't actually send traffic (UDP, connect() only sets up
        # routing) -- the conventional stdlib trick for "what's my
        # outbound-facing local IP" without an external service call.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            ip_address = s.getsockname()[0]
    except OSError:
        ip_address = "127.0.0.1"

    return {"network_type": network_type, "interface": interface or "unknown",
            "ip_address": ip_address}
