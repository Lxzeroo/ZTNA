"""
Lightweight record of recently-issued token ids per user (this hardening
revision -- see docs/HARDENING.md).

Purely to support "revoke every session currently open for user X"
(`tools/revoke_token.py --user bob`) without needing a full session
database -- the IdP appends {jti, username, exp} on every successful
login; the revoke CLI reads this store, finds every jti for that username
that hasn't expired yet, and revokes each one via common/revocation.py.

Entries are pruned of anything already expired whenever a new one is
recorded, so this store stays small under normal operation.

HA pass (see docs/HARDENING.md item 13): this module used to keep its own
flat JSON file (logs/issued_tokens.json). It now stores through
common/storage.py's backend under the "issued_tokens" namespace, so
`ZTNA_STATE_BACKEND=sqlite` shares the index across IdP instances and the
admin CLI. The default `file` backend keeps the historical single-host
behavior. On first use after an upgrade, the old flat file is imported
into the backend once and removed -- same rationale as
common/revocation.py's migration, which see.
"""
import json
import os
import threading
import time

from common.config import ISSUED_TOKENS_PATH
from common import obs
from common.storage import get_backend

_lock = threading.Lock()

NAMESPACE = "issued_tokens"

_LEGACY_PATH = ISSUED_TOKENS_PATH

_migrated = False


def _ensure_migrated() -> None:
    """One-time import of the pre-HA-pass flat issued-token file (a JSON
    LIST, unlike the backend's per-jti records). Same race-tolerant logic
    as common/revocation.py's migration."""
    global _migrated
    if _migrated:
        return
    _migrated = True

    if not os.path.exists(_LEGACY_PATH):
        return

    backend = get_backend()
    if backend.all(NAMESPACE):
        return

    try:
        with open(_LEGACY_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (json.JSONDecodeError, OSError) as e:
        obs.warning("storage", "legacy_token_store_unreadable", path=_LEGACY_PATH,
                    detail=f"leaving in place: {e}")
        return
    if not isinstance(data, list):
        data = []

    for record in data:
        if isinstance(record, dict) and record.get("jti"):
            backend.set(NAMESPACE, record["jti"], record)
    try:
        os.remove(_LEGACY_PATH)
    except OSError:
        pass
    obs.warning("storage", "legacy_token_store_imported", count=len(data),
                detail="logs/issued_tokens.json contents moved into the "
                       "state backend; the legacy file was removed")


def record_issued(jti: str, username: str, exp: float, device_id: str = None) -> None:
    now = time.time()
    _ensure_migrated()
    with _lock:
        backend = get_backend()
        # Prune expired entries. Only keys that were expired in OUR snapshot
        # are deleted, so a concurrent writer's fresh record can never be
        # dropped by this pass.
        for key, record in backend.all(NAMESPACE).items():
            if record.get("exp", 0) <= now:
                backend.delete(NAMESPACE, key)
        backend.set(NAMESPACE, jti, {
            "jti": jti, "username": username, "exp": exp,
            "issued_at": now, "device_id": device_id,
        })


def active_jtis_for_user(username: str) -> list:
    now = time.time()
    _ensure_migrated()
    with _lock:
        records = get_backend().all(NAMESPACE)
    return [r["jti"] for r in records.values()
            if r.get("username") == username and r.get("exp", 0) > now]


def active_jtis_for_device(device_id: str) -> list:
    """Live token ids issued to a specific device.

    Needed so revoking a device (tools/manage_devices.py --revoke) can also
    kill its in-flight sessions. Blocking a stolen laptop from logging in
    again while its current token keeps working for another 45 seconds is
    not much of a revocation.
    """
    now = time.time()
    _ensure_migrated()
    with _lock:
        records = get_backend().all(NAMESPACE)
    return [r["jti"] for r in records.values()
            if r.get("device_id") == device_id and r.get("exp", 0) > now]


def load_all() -> list:
    """All non-expired issued-token records."""
    now = time.time()
    _ensure_migrated()
    with _lock:
        records = get_backend().all(NAMESPACE)
    return [r for r in records.values() if r.get("exp", 0) > now]


def reset_for_tests() -> None:
    """Test-only: clear the namespace. Mirrors device_registry.reset_for_tests."""
    global _migrated
    with _lock:
        get_backend().replace_namespace(NAMESPACE, {})
    _migrated = True
