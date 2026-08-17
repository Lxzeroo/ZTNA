"""
Login rate limiting / lockout for the Identity Provider (this hardening
revision -- see docs/HARDENING.md). The original design had no protection
against repeated password/OTP guessing on /login -- documented as a known
limitation.

In-memory (per IdP process) rather than file-based, unlike
common/revocation.py -- the IdP is a single process, so there's no
cross-process visibility problem to solve, and keeping this out of a file
avoids a disk write on every failed login attempt (which would itself be a
mild DoS amplification vector).

HA pass (see docs/HARDENING.md item 13): the in-memory assumption above is
true only for a single IdP. When the backend is shared (sqlite or redis),
this module stores the same per-username record in the backend's
"rate_limits" namespace instead, updated through the backend's
atomic_update so two instances cannot lose each other's failure counts --
an attacker rotating across N IdPs no longer gets N times the attempts.
The file/memory backends deliberately keep the in-memory path:
multi-instance deployments must use a shared backend, and the zero-write
default (and its DoS-amplification rationale) is preserved for the
classroom demo.

Keyed on username only (not username+IP) deliberately: locking a specific
account after repeated failures protects that account regardless of which
source IP the attempts come from (an attacker rotating IPs shouldn't reset
the counter), and it keeps the test suite's account isolation simple (see
tests/test_ztna.py::TestRateLimiting, which uses a disposable username so
it can't lock out alice/bob/carol/admin used by other tests).
"""
import threading
import time

from common.config import LOGIN_MAX_ATTEMPTS, LOGIN_WINDOW_SECONDS, LOGIN_LOCKOUT_SECONDS

_lock = threading.Lock()

NAMESPACE = "rate_limits"

# username -> {"failures": [timestamp, ...], "locked_until": float or None}
_state = {}


def _shared_backend():
    """A shared-state backend (sqlite or redis), else None -- the gate
    between the shared-store path and the historical in-memory path.

    Gated on the two atomicity primitives the shared path needs rather
    than on a backend type: SqliteBackend and RedisBackend both expose
    atomic_update and pop, MemoryBackend and FileBackend expose neither.
    Deliberately checked at runtime (tests swap backends in-process)."""
    from common.storage import get_backend
    backend = get_backend()
    if hasattr(backend, "atomic_update") and hasattr(backend, "pop"):
        return backend
    return None


def _get(username: str) -> dict:
    return _state.setdefault(username, {"failures": [], "locked_until": None})


def _empty_record() -> dict:
    return {"failures": [], "locked_until": None}


def is_locked_out(username: str) -> tuple:
    """Returns (locked: bool, retry_after_seconds: float)."""
    shared = _shared_backend()
    if shared is None:
        with _lock:
            entry = _get(username)
            locked_until = entry["locked_until"]
            if locked_until is None:
                return False, 0.0
            now = time.time()
            if now >= locked_until:
                entry["locked_until"] = None
                entry["failures"] = []
                return False, 0.0
            return True, locked_until - now

    # Shared path: one store read in the steady state (the timing-leak
    # ordering in idp/idp_server.py -- lockout check BEFORE credentials --
    # is preserved either way).
    entry = shared.get(NAMESPACE, username)
    if not entry:
        return False, 0.0
    locked_until = entry.get("locked_until")
    if locked_until is None:
        return False, 0.0
    now = time.time()
    if now >= locked_until:
        # Lock expired: clear it atomically so every instance agrees.
        shared.atomic_update(NAMESPACE, username, _empty_record,
                             lambda _: _empty_record())
        return False, 0.0
    return True, locked_until - now


def _mut_failure(entry: dict, now: float) -> dict:
    entry = dict(entry) if entry else {"failures": [], "locked_until": None}
    failures = [t for t in entry["failures"] if now - t < LOGIN_WINDOW_SECONDS]
    failures.append(now)
    locked_until = entry.get("locked_until")
    if locked_until is not None and now >= locked_until:
        locked_until = None  # an expired lock does not carry over
    if len(failures) >= LOGIN_MAX_ATTEMPTS:
        locked_until = now + LOGIN_LOCKOUT_SECONDS
    return {"failures": failures, "locked_until": locked_until}


def record_failure(username: str) -> None:
    shared = _shared_backend()
    if shared is None:
        with _lock:
            _state[username] = _mut_failure(_get(username), time.time())
        return
    shared.atomic_update(NAMESPACE, username, _empty_record,
                         lambda entry: _mut_failure(entry, time.time()))


def record_success(username: str) -> None:
    """Reset the counter on a successful login -- a legitimate user who
    fat-fingered their password twice shouldn't stay one step from
    lockout forever."""
    shared = _shared_backend()
    if shared is None:
        with _lock:
            entry = _get(username)
            entry["failures"] = []
            entry["locked_until"] = None
        return
    shared.atomic_update(NAMESPACE, username, _empty_record,
                         lambda _: _empty_record())


def reset_all() -> None:
    """Test-only helper to reset state between test runs."""
    with _lock:
        _state.clear()
    shared = _shared_backend()
    if shared is not None:
        shared.replace_namespace(NAMESPACE, {})
