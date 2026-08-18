"""
Pluggable state backend.

Why this exists
---------------
Three pieces of PyZTNA state are read or written on the request path:

  * revocation list      (common/revocation.py)
  * login failure counts (common/rate_limiter.py)
  * issued-token index   (common/token_store.py)
  * device registry      (idp/device_registry.py)

Each grew its own storage strategy for locally sound reasons -- the
revocation list went to a file so a separate CLI process could write to it,
the rate limiter stayed in memory to avoid a disk write per failed login.
Both choices are correct for a single instance and both break the moment a
second instance exists:

  * in-memory rate limiting means an attacker rotating across N IdP
    instances gets N times the allowed attempts;
  * file-backed revocation means a token revoked on host A is still
    accepted by the Gateway on host B.

This module puts one interface in front of that state so the storage
decision becomes a deployment choice rather than something welded into each
module. The default backend preserves today's exact behaviour, so nothing
changes for the single-host demo.

Backends
--------
  memory  -- process-local dict. Fastest, no durability, no sharing.
  file    -- JSON on local disk, atomic replace, cross-process on one host.
             The default, and what the demo has always effectively used.
  sqlite  -- one SQLite database file (WAL mode) shared by every process
             pointed at it. The multi-instance choice: concurrent writers
             are serialized by SQLite itself, so revocation, rate-limit
             lockouts, challenges and the device registry see one
             consistent view across IdP/Gateway instances. sqlite3 is
             stdlib -- no new dependency. WAL relies on filesystem locking,
             which network filesystems (NFS/SMB) do NOT provide reliably:
             keep the file on a local disk. Two extra primitives beyond
             the StorageBackend interface exist on this class for the
             callers that need atomicity -- atomic_update() and pop().
  redis   -- one shared redis server, reached by a minimal RESP2 client
             over stdlib sockets (no new dependency). The multi-INSTANCE,
             multi-HOST choice: the store is a real network service rather
             than a shared file. `atomic_update` uses WATCH/MULTI/EXEC,
             `pop` a single fixed Lua script -- the same concurrency
             contract as sqlite (GAP-07, see docs/HARDENING.md item 15).
             FAILS CLOSED by deliberate decision: an unreachable store
             raises RedisUnavailable, which surfaces as 500 (deny) on the
             request path and as an unhealthy state_store in /ready. No
             cluster/Sentinel/TLS support.

Select with ZTNA_STATE_BACKEND=memory|file|sqlite|redis (default file).
"""
import json
import os
import threading
import time

_lock = threading.RLock()


class RedisUnavailable(Exception):
    """The redis store could not be reached or answered. FAIL-CLOSED by
    deliberate decision (see the module docstring): the request path
    surfaces 500 (deny) and /ready reports unhealthy. health() is the only
    place that catches this deliberately."""


def atomic_write_json(path: str, data) -> None:
    """Write JSON to `path` atomically, retrying transient Windows locks.

    Shared by every JSON state file in the project (this backend,
    common/revocation.py, common/token_store.py) so the cloud-sync
    workaround exists in exactly one place. See FileBackend._save for why
    the retry is necessary.
    """
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)

    tmp = f"{path}.{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f)

    delay = 0.02
    last_error = None
    for _ in range(6):
        try:
            os.replace(tmp, path)
            return
        except PermissionError as e:  # WinError 5 / 32 -- sync client holds the file
            last_error = e
            time.sleep(delay)
            delay *= 2
        except OSError as e:
            last_error = e
            break

    try:
        os.remove(tmp)
    except OSError:
        pass

    raise OSError(
        f"Could not atomically update {path} after several attempts: {last_error}. "
        f"On Windows this is usually a cloud-sync client (OneDrive, Dropbox, "
        f"Google Drive) holding the file open. Move the project outside the synced "
        f"folder, exclude it from syncing, or point ZTNA_STATE_DIR at a local path "
        f"such as %LOCALAPPDATA%\\pyztna\\state."
    ) from last_error


class StorageBackend:
    """Minimal key/value contract. Values must be JSON-serialisable."""

    def get(self, namespace: str, key: str, default=None):
        raise NotImplementedError

    def set(self, namespace: str, key: str, value) -> None:
        raise NotImplementedError

    def delete(self, namespace: str, key: str) -> None:
        raise NotImplementedError

    def all(self, namespace: str) -> dict:
        raise NotImplementedError

    def replace_namespace(self, namespace: str, mapping: dict) -> None:
        raise NotImplementedError

    def health(self) -> tuple:
        """Returns (ok: bool, detail: str). Used by /ready so a service with
        an unusable state store reports unready instead of failing later on
        the request path."""
        raise NotImplementedError


class MemoryBackend(StorageBackend):
    def __init__(self):
        self._data = {}

    def get(self, namespace, key, default=None):
        with _lock:
            return self._data.get(namespace, {}).get(key, default)

    def set(self, namespace, key, value):
        with _lock:
            self._data.setdefault(namespace, {})[key] = value

    def delete(self, namespace, key):
        with _lock:
            self._data.get(namespace, {}).pop(key, None)

    def all(self, namespace):
        with _lock:
            return dict(self._data.get(namespace, {}))

    def replace_namespace(self, namespace, mapping):
        with _lock:
            self._data[namespace] = dict(mapping)

    def health(self):
        return True, "memory backend (process-local; not shared across instances)"


class FileBackend(StorageBackend):
    """One JSON file per namespace, written via atomic replace.

    Atomic replace (os.replace) matters more than it looks: without it a
    crash mid-write leaves a truncated revocation list, and a revocation
    list that fails to parse is indistinguishable from an empty one --
    i.e. a crash would silently un-revoke every token. _load() treating a
    corrupt file as empty is the same hazard, so it is logged loudly rather
    than swallowed.
    """

    def __init__(self, directory: str):
        self.directory = directory
        os.makedirs(self.directory, exist_ok=True)

    def _path(self, namespace: str) -> str:
        safe = "".join(c for c in namespace if c.isalnum() or c in "-_")
        return os.path.join(self.directory, f"{safe}.json")

    def _load(self, namespace: str) -> dict:
        path = self._path(namespace)
        if not os.path.exists(path):
            return {}
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, dict) else {}
        except (json.JSONDecodeError, OSError) as e:
            # Loud, because "treat as empty" is a security-relevant
            # degradation for the revocation namespace specifically.
            print(f"[storage] WARNING: {path} unreadable ({e}); treating as empty. "
                  f"If this is the revocation namespace, previously-revoked "
                  f"tokens are no longer being rejected.")
            return {}

    def _save(self, namespace: str, data: dict) -> None:
        """Write a namespace atomically, retrying transient Windows locks.

        os.replace() is atomic on both POSIX and Windows, which is what makes
        a crash mid-write safe. On Windows it can nonetheless fail with
        PermissionError (WinError 5 / WinError 32) when *another process*
        holds the destination open -- and cloud sync clients do exactly that,
        briefly, whenever they notice a file change. OneDrive, Dropbox and
        Google Drive all cause this, and a project checked out inside a synced
        folder hits it constantly.

        The failure is transient by nature: the sync client releases the
        handle within milliseconds. So retry with a short backoff rather than
        propagating, because the alternative is a request path that fails at
        random for reasons that have nothing to do with the request. Only
        after exhausting the retries do we raise, with an error that names the
        real cause instead of leaving the caller to guess at "Access is
        denied".
        """
        atomic_write_json(self._path(namespace), data)

    def get(self, namespace, key, default=None):
        with _lock:
            return self._load(namespace).get(key, default)

    def set(self, namespace, key, value):
        with _lock:
            data = self._load(namespace)
            data[key] = value
            self._save(namespace, data)

    def delete(self, namespace, key):
        with _lock:
            data = self._load(namespace)
            if key in data:
                del data[key]
                self._save(namespace, data)

    def all(self, namespace):
        with _lock:
            return self._load(namespace)

    def replace_namespace(self, namespace, mapping):
        with _lock:
            self._save(namespace, dict(mapping))

    def health(self):
        probe_key = "__health__"
        try:
            self.set("_healthcheck", probe_key, time.time())
            self.delete("_healthcheck", probe_key)
            return True, f"file backend at {self.directory} (single host only)"
        except OSError as e:
            return False, f"file backend unwritable at {self.directory}: {e}"


class SqliteBackend(StorageBackend):
    """Shared key/value state in one SQLite file (WAL mode).

    One connection PER THREAD (threading.local): a single sqlite3
    connection is not safe to share across threads, and
    http.server.ThreadingHTTPServer gives every request its own thread.
    WAL mode lets many readers run alongside the one writer without
    blocking; busy_timeout makes a competing writer from ANOTHER PROCESS
    wait up to 5s for the lock instead of failing immediately with
    "database is locked" -- which is what makes several IdP/Gateway
    instances safe to point at one database file.

    Schema: kv(namespace, key, value) with JSON-encoded text values --
    one table serves every namespace. Transactions are explicit
    (isolation_level=None / autocommit), so atomic_update and pop can
    hold BEGIN IMMEDIATE while reading and writing one key.

    Beyond the StorageBackend interface this class exposes two primitives
    the shared-state callers need and the KV interface alone cannot give:

      atomic_update(namespace, key, default_factory, mutator) -> value
          read-modify-write of one key inside a transaction, so two
          processes incrementing a counter cannot lose each other's
          update. Used by common/rate_limiter.py.

      pop(namespace, key) -> value or None
          atomic get-and-delete -- the single-use-challenge primitive.
          Used by idp/device_registry.py's verify_and_consume.
    """

    def __init__(self, path: str) -> None:
        self.path = path
        directory = os.path.dirname(path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        self._local = threading.local()

    def _conn(self):
        """Per-thread connection, created lazily with the pragmas applied."""
        conn = getattr(self._local, "conn", None)
        if conn is None:
            import sqlite3
            conn = sqlite3.connect(self.path, check_same_thread=False,
                                   isolation_level=None)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA busy_timeout=5000")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute(
                "CREATE TABLE IF NOT EXISTS kv ("
                "namespace TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL,"
                "PRIMARY KEY (namespace, key))"
            )
            self._local.conn = conn
        return conn

    def _tx(self, fn):
        """Run `fn(conn)` inside BEGIN IMMEDIATE, commit, rollback on error."""
        conn = self._conn()
        conn.execute("BEGIN IMMEDIATE")
        try:
            result = fn(conn)
            conn.execute("COMMIT")
            return result
        except Exception:
            conn.execute("ROLLBACK")
            raise

    def _decode(self, raw: str):
        import json as _json
        return _json.loads(raw) if raw is not None else None

    def get(self, namespace, key, default=None):
        row = self._conn().execute(
            "SELECT value FROM kv WHERE namespace = ? AND key = ?",
            (namespace, key),
        ).fetchone()
        if row is None:
            return default
        return self._decode(row[0])

    def set(self, namespace, key, value) -> None:
        import json as _json
        self._conn().execute(
            "INSERT INTO kv (namespace, key, value) VALUES (?, ?, ?) "
            "ON CONFLICT(namespace, key) DO UPDATE SET value = excluded.value",
            (namespace, key, _json.dumps(value)),
        )

    def delete(self, namespace, key) -> None:
        self._conn().execute(
            "DELETE FROM kv WHERE namespace = ? AND key = ?", (namespace, key))

    def all(self, namespace) -> dict:
        rows = self._conn().execute(
            "SELECT key, value FROM kv WHERE namespace = ?", (namespace,)
        ).fetchall()
        return {k: self._decode(v) for k, v in rows}

    def replace_namespace(self, namespace, mapping) -> None:
        import json as _json
        pairs = [(namespace, k, _json.dumps(v)) for k, v in mapping.items()]

        def run(conn):
            conn.execute("DELETE FROM kv WHERE namespace = ?", (namespace,))
            conn.executemany(
                "INSERT INTO kv (namespace, key, value) VALUES (?, ?, ?)", pairs)
        self._tx(run)

    def health(self):
        try:
            self._conn().execute("SELECT 1").fetchone()
            return True, f"sqlite backend at {self.path} (shared across instances)"
        except Exception as e:  # noqa: BLE001 - surfaced as a readiness check
            return False, f"sqlite backend unavailable at {self.path}: {e}"

    def atomic_update(self, namespace, key, default_factory, mutator):
        """Read-modify-write one key atomically. Returns the new value.

        The mutator is applied in BOTH cases -- when the key is absent the
        `default_factory()` result is its base value. This matters: a
        counter whose first increment silently vanished would under-count
        by one forever.
        """
        def run(conn):
            row = conn.execute(
                "SELECT value FROM kv WHERE namespace = ? AND key = ?",
                (namespace, key),
            ).fetchone()
            base = self._decode(row[0]) if row is not None else default_factory()
            value = mutator(base)
            conn.execute(
                "INSERT INTO kv (namespace, key, value) VALUES (?, ?, ?) "
                "ON CONFLICT(namespace, key) DO UPDATE SET value = excluded.value",
                (namespace, key, json.dumps(value)),
            )
            return value
        return self._tx(run)

    def pop(self, namespace, key):
        """Atomic get-and-delete. Returns the value or None if absent."""
        def run(conn):
            row = conn.execute(
                "SELECT value FROM kv WHERE namespace = ? AND key = ?",
                (namespace, key),
            ).fetchone()
            if row is None:
                return None
            conn.execute(
                "DELETE FROM kv WHERE namespace = ? AND key = ?", (namespace, key))
            return self._decode(row[0])
        return self._tx(run)


# ---------------------------------------------------------------------------
# Minimal RESP2 (Redis Serialization Protocol) client -- stdlib sockets only.
# Covers exactly the command surface RedisBackend needs; deliberately not a
# general-purpose redis client.
# ---------------------------------------------------------------------------

def _encode_command(args) -> bytes:
    parts = [f"*{len(args)}\r\n".encode("ascii")]
    for arg in args:
        if not isinstance(arg, bytes):
            arg = str(arg).encode("utf-8")
        parts.append(b"$" + str(len(arg)).encode("ascii") + b"\r\n" + arg + b"\r\n")
    return b"".join(parts)


def _read_reply(rfile):
    """Read one RESP2 reply from a buffered socket file object.

    Bulk strings are length-driven, so embedded CRLFs are safe. `*-1`
    (nil array -- the WATCH-aborted EXEC) returns None, which is exactly
    how atomic_update detects contention; `$-1` (nil bulk) also returns
    None, which is how absent GET keys surface.
    """
    prefix = rfile.read(1)
    if not prefix:
        raise RedisUnavailable("connection closed by redis")
    if prefix == b"+":
        return rfile.readline().rstrip(b"\r\n").decode("utf-8", errors="replace")
    if prefix == b"-":
        message = rfile.readline().rstrip(b"\r\n").decode("utf-8", errors="replace")
        raise RedisUnavailable(f"redis error: {message}")
    if prefix == b":":
        return int(rfile.readline().rstrip(b"\r\n"))
    if prefix == b"$":
        length = int(rfile.readline().rstrip(b"\r\n"))
        if length == -1:
            return None
        data = rfile.read(length)
        rfile.read(2)  # trailing CRLF
        return data
    if prefix == b"*":
        count = int(rfile.readline().rstrip(b"\r\n"))
        if count == -1:
            return None
        return [_read_reply(rfile) for _ in range(count)]
    raise RedisUnavailable(f"unexpected reply prefix: {prefix!r}")


class RedisBackend(StorageBackend):
    """Shared key/value state in one redis server.

    One connection PER THREAD (threading.local), exactly like
    SqliteBackend: http.server.ThreadingHTTPServer gives every request its
    own thread, and a single socket cannot be shared safely. Connections
    are lazy; a dropped connection is re-established once per operation so
    a transient blip self-heals.

    Beyond the StorageBackend interface, exposes the same two concurrency
    primitives as SqliteBackend (callers gate on hasattr, not on type):

      atomic_update -- WATCH/GET/mutate/MULTI/SET/EXEC with a retry loop;
                       the mutator applies on first insert too.
      pop           -- one fixed Lua script: atomic GET+DEL, the
                       single-use-challenge primitive.

    FAIL-CLOSED, decided deliberately (the module docstring demands the
    decision be explicit): any socket or protocol failure raises
    RedisUnavailable. The request path surfaces 500 (deny) -- an
    unavailable revocation store must never mean "nothing is revoked" --
    and health() reports unhealthy, which /ready folds into a 503.

    Honest scope: RESP2 only, no TLS (rediss:// unsupported -- tunnel or
    trusted network), no cluster/Sentinel, verified against redis 7.
    SCAN-based all() and the replace_namespace batch are not
    snapshot-atomic against concurrent writers (sqlite's BEGIN IMMEDIATE
    is stronger); all current callers of those paths are reset/admin/CLI
    operations, not hot request paths.
    """

    # The single-use-challenge script: return the value and delete the key
    # in one atomic step -- the only way GET+DEL stays race-free in redis.
    _POP_LUA = ("local v = redis.call('GET', KEYS[1]) "
                "if v then redis.call('DEL', KEYS[1]) return v end "
                "return nil")

    def __init__(self, url: str, connect_timeout: float = 2.0, read_timeout: float = 5.0):
        import urllib.parse
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme != "redis":
            raise ValueError(
                f"unsupported redis URL scheme {parsed.scheme!r} -- the RESP2 "
                f"client speaks no TLS; use redis:// (see common/config.REDIS_URL)")
        self._host = parsed.hostname or "127.0.0.1"
        self._port = parsed.port or 6379
        self._db = int((parsed.path or "/0").strip("/") or "0")
        self._password = urllib.parse.unquote(parsed.password) if parsed.password else None
        self._connect_timeout = connect_timeout
        self._read_timeout = read_timeout
        self._local = threading.local()

    # -- connection management -------------------------------------------

    def _close_conn(self) -> None:
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            _sock, rfile = conn
            try:
                rfile.close()
            except Exception:  # noqa: BLE001
                pass
            try:
                _sock.close()
            except Exception:  # noqa: BLE001
                pass
        self._local.conn = None

    def close(self) -> None:
        """Close this thread's connection. Process exit closes them anyway,
        but explicit close keeps long-running tools (and tests) from
        leaking sockets."""
        self._close_conn()

    def _connect(self):
        import socket as _socket
        try:
            sock = _socket.create_connection((self._host, self._port),
                                             timeout=self._connect_timeout)
        except OSError as e:
            raise RedisUnavailable(
                f"cannot reach redis at {self._host}:{self._port}: {e}") from e
        try:
            sock.settimeout(self._read_timeout)
            rfile = sock.makefile("rb")
            conn = (sock, rfile)
            if self._password:
                self._send_and_read(conn, "AUTH", self._password)
            if self._db:
                self._send_and_read(conn, "SELECT", self._db)
            self._local.conn = conn
            return conn
        except Exception:
            try:
                sock.close()
            except Exception:  # noqa: BLE001
                pass
            raise

    def _send_and_read(self, conn, *args):
        sock, rfile = conn
        sock.sendall(_encode_command(args))
        return _read_reply(rfile)

    def _command(self, *args):
        """Send one command, reconnecting once on a dropped connection.

        Protocol errors (`-ERR` replies) raise RedisUnavailable directly
        WITHOUT reconnecting -- the server is alive and answered; a
        reconnect would just repeat the mistake.
        """
        import socket as _socket
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = self._connect()
        try:
            return self._send_and_read(conn, *args)
        except RedisUnavailable:
            raise
        except (OSError, _socket.timeout) as e:
            self._close_conn()
            conn = self._connect()  # raises RedisUnavailable if unreachable
            try:
                return self._send_and_read(conn, *args)
            except (OSError, _socket.timeout) as e2:
                self._close_conn()
                raise RedisUnavailable(
                    f"redis unreachable at {self._host}:{self._port}: {e2}") from e2

    # -- key layout -------------------------------------------------------

    def _redis_key(self, namespace: str, key: str) -> str:
        # Namespace/key characters are already constrained (alnum, -_.),
        # so no glob metacharacters can leak into SCAN MATCH patterns.
        return f"pyztna:{namespace}:{key}"

    def _redis_keys(self, namespace: str) -> list:
        prefix = f"pyztna:{namespace}:"
        keys = []
        cursor = "0"
        while True:
            reply = self._command("SCAN", cursor, "MATCH", prefix + "*", "COUNT", 1000)
            cursor = reply[0].decode("ascii") if isinstance(reply[0], bytes) else str(reply[0])
            for k in reply[1]:
                keys.append(k.decode("ascii") if isinstance(k, bytes) else k)
            if cursor == "0":
                break
        return keys

    # -- StorageBackend interface -----------------------------------------

    def get(self, namespace, key, default=None):
        raw = self._command("GET", self._redis_key(namespace, key))
        if raw is None:
            return default
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8")
        return json.loads(raw)

    def set(self, namespace, key, value) -> None:
        self._command("SET", self._redis_key(namespace, key), json.dumps(value))

    def delete(self, namespace, key) -> None:
        self._command("DEL", self._redis_key(namespace, key))

    def all(self, namespace) -> dict:
        prefix = f"pyztna:{namespace}:"
        result = {}
        for raw_key in self._redis_keys(namespace):
            key = raw_key[len(prefix):]
            raw = self._command("GET", raw_key)
            if raw is not None:
                if isinstance(raw, bytes):
                    raw = raw.decode("utf-8")
                result[key] = json.loads(raw)
        return result

    def replace_namespace(self, namespace, mapping) -> None:
        existing = self._redis_keys(namespace)
        self._command("MULTI")
        if existing:
            self._command("DEL", *existing)
        for key, value in mapping.items():
            self._command("SET", self._redis_key(namespace, key), json.dumps(value))
        results = self._command("EXEC")
        if results is None:
            raise RedisUnavailable(
                "replace_namespace transaction aborted (concurrent writer)")

    def health(self):
        try:
            self._command("PING")
            return True, (f"redis backend at {self._host}:{self._port}/{self._db} "
                          f"(shared across instances)")
        except RedisUnavailable as e:
            return False, f"redis backend unavailable at {self._host}:{self._port}: {e}"

    # -- concurrency primitives (shared-backend contract) -----------------

    def atomic_update(self, namespace, key, default_factory, mutator):
        """Read-modify-write one key via WATCH/MULTI/EXEC.

        The mutator is applied in BOTH cases -- absent keys start from
        default_factory(), so a counter's first increment counts (same
        contract as SqliteBackend.atomic_update). Retries up to 10 times
        when the WATCH fires (a concurrent writer won); beyond that the
        store is contended to the point of unusability and we fail closed.
        """
        redis_key = self._redis_key(namespace, key)
        for attempt in range(10):
            try:
                self._command("WATCH", redis_key)
                raw = self._command("GET", redis_key)
                base = json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw) \
                    if raw is not None else default_factory()
                value = mutator(base)
                self._command("MULTI")
                self._command("SET", redis_key, json.dumps(value))
                results = self._command("EXEC")
                if results is None:
                    time.sleep(0.02 * (attempt + 1))  # tiny backoff, then re-WATCH
                    continue
                return value
            finally:
                try:
                    self._command("UNWATCH")
                except RedisUnavailable:
                    pass  # connection already gone; the next command reconnects
        raise RedisUnavailable(
            f"atomic_update on {redis_key} contended {10} times -- "
            f"giving up rather than guessing")

    def pop(self, namespace, key):
        """Atomic get-and-delete via one Lua script (EVAL)."""
        reply = self._command("EVAL", self._POP_LUA, "1", self._redis_key(namespace, key))
        if isinstance(reply, list):  # some proxies wrap; harmless either way
            reply = reply[0] if reply else None
        if reply is None:
            return None
        if isinstance(reply, bytes):
            reply = reply.decode("utf-8")
        return json.loads(reply)


_backend = None


def get_backend() -> StorageBackend:
    global _backend
    if _backend is None:
        from common.config import STATE_BACKEND, STATE_DIR, SQLITE_PATH, REDIS_URL
        kind = (STATE_BACKEND or "file").lower()
        if kind == "memory":
            _backend = MemoryBackend()
        elif kind == "file":
            _backend = FileBackend(STATE_DIR)
        elif kind == "sqlite":
            _backend = SqliteBackend(SQLITE_PATH)
        elif kind == "redis":
            _backend = RedisBackend(REDIS_URL)
        else:
            raise ValueError(
                f"Unknown ZTNA_STATE_BACKEND={kind!r}. Supported: 'file', 'memory', "
                f"'sqlite', 'redis'."
            )
    return _backend


def set_backend(backend: StorageBackend) -> None:
    """Test hook -- lets a test swap in a MemoryBackend without touching disk."""
    global _backend
    _backend = backend


def reset_backend() -> None:
    global _backend
    _backend = None
