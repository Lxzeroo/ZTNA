"""
Explicit token revocation (this hardening revision -- see docs/HARDENING.md).

The original design relied solely on the short (45s) token TTL to bound
the damage of a compromised session -- documented as a known limitation
("no explicit token revocation list"). This module adds an actual
revocation store so a specific token, or every currently-live token for a
specific user, can be killed immediately rather than waiting out the TTL.

Persistent rather than in-memory because the Gateway and the
`tools/revoke_token.py` CLI run as SEPARATE processes -- an in-memory set
in the Gateway process would never see a revocation issued from a CLI
invocation.

HA pass (see docs/HARDENING.md item 13): this module used to keep its own
flat JSON file (logs/revoked_tokens.json). It now stores through
common/storage.py's backend under the "revocations" namespace, so
`ZTNA_STATE_BACKEND=sqlite` shares the revocation list across every IdP /
Gateway / CLI process pointed at the same database. The default `file`
backend keeps the historical single-host behavior. On first use after an
upgrade, the old flat file is imported into the backend once and removed
-- without that step an upgrade would silently un-revoke every token,
which is exactly the silent security degradation this project refuses to
ship (see docs/CHANGELOG.md's TPM export bug for the lesson).
"""
import os
import threading
import time

from common.config import REVOCATION_LIST_PATH
from common import obs
from common.storage import get_backend

_lock = threading.Lock()

NAMESPACE = "revocations"

# Legacy flat file (pre-HA-pass storage). Imported into the backend once
# and removed; see _ensure_migrated below.
_LEGACY_PATH = REVOCATION_LIST_PATH

_migrated = False


def _ensure_migrated() -> None:
    """One-time import of the pre-HA-pass flat revocation file.

    The backend namespace wins if it already has data (a shared sqlite
    database may have been populated by another instance that already
    imported this host's legacy file). Two instances racing this import
    write identical data and one of the two os.remove calls fails
    harmlessly -- acceptable, and logged.
    """
    global _migrated
    if _migrated:
        return
    _migrated = True

    if not os.path.exists(_LEGACY_PATH):
        return

    backend = get_backend()
    if backend.all(NAMESPACE):
        # Someone else already imported (or real revocations exist).
        # Leave the legacy file alone -- deleting it here could race the
        # instance that is still mid-import.
        return

    import json
    try:
        with open(_LEGACY_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (json.JSONDecodeError, OSError) as e:
        obs.warning("storage", "legacy_revocation_unreadable", path=_LEGACY_PATH,
                    detail=f"leaving in place: {e}")
        return
    if not isinstance(data, dict):
        data = {}

    backend.replace_namespace(NAMESPACE, data)
    try:
        os.remove(_LEGACY_PATH)
    except OSError:
        pass  # another instance may have removed it first
    obs.warning("storage", "legacy_revocation_imported", count=len(data),
                detail="logs/revoked_tokens.json contents moved into the "
                       "state backend; the legacy file was removed")


def revoke(jti: str, exp: float = None, reason: str = "manual_revocation") -> None:
    """Mark a token id as revoked. `exp` (unix timestamp) lets cleanup()
    drop the entry once the token would have expired naturally anyway --
    if not supplied, keeps it for 24h as a safe default."""
    _ensure_migrated()
    with _lock:
        get_backend().set(NAMESPACE, jti, {
            "revoked_at": time.time(),
            "expires_at": exp if exp is not None else time.time() + 86400,
            "reason": reason,
        })


def is_revoked(jti: str) -> bool:
    if not jti:
        return False
    _ensure_migrated()
    with _lock:
        return get_backend().get(NAMESPACE, jti) is not None


def cleanup_expired() -> int:
    """Drop revocation entries whose underlying token would have expired
    anyway -- keeps the store from growing unbounded. Returns count removed."""
    _ensure_migrated()
    now = time.time()
    with _lock:
        backend = get_backend()
        data = backend.all(NAMESPACE)
        expired = [k for k, v in data.items() if v.get("expires_at", 0) <= now]
        for k in expired:
            backend.delete(NAMESPACE, k)
        return len(expired)


def reset_for_tests() -> None:
    """Test-only: clear the namespace. Mirrors device_registry.reset_for_tests."""
    global _migrated
    with _lock:
        get_backend().replace_namespace(NAMESPACE, {})
    _migrated = True  # legacy import already fed this process; don't re-run it
