# Deployment configs (this hardening revision)

These files address two gaps named in `docs/ARCHITECTURE.md` Section 4 /
`docs/HARDENING.md`: the stdlib HTTP servers have no WAF-level request
protection, and there's no built-in high-availability story.

## Reverse proxy (nginx.conf / Caddyfile)

Put either in front of the IdP and Gateway in any real (non-loopback-only)
deployment. What this buys you that the Python services don't do
themselves:

- Request size limits and header/connection timeouts.
- Edge-level rate limiting BY SOURCE IP on `/login`, in addition to (not
  instead of) the IdP's own per-username lockout
  (`common/rate_limiter.py`) -- the two catch different attack shapes: a
  distributed credential-stuffing attempt across many usernames from one
  source, versus repeated guesses against one account from anywhere.
- A place to terminate PUBLIC-facing TLS with a real CA-issued cert
  (Let's Encrypt / your org's enterprise CA) if the IdP/Gateway need to be
  reachable from outside a trusted internal network -- keep the PyZTNA
  internal CA (`common/ca_utils.py`) for service-to-service trust only,
  don't try to get end-user devices to trust it.

Pick nginx if you want mature, widely-documented rate-limiting directives
out of the box; pick Caddy if you want automatic Let's Encrypt certificate
issuance/renewal with less config.

Neither of these replaces the Gateway's own JWT verification, revocation
check, or PDP call -- they sit in front of it. If you skip the reverse
proxy, the system still works (as in `docs/WINDOWS_SETUP.md`'s single-host
walkthrough); you just lose the edge-level protections above.

The **admin portal** (`https://127.0.0.1:9103`, Phase 2) is loopback-bound
by default. If it must be reachable remotely, put it behind this same
reverse proxy with its own rate limits (`ZTNA_ADMIN_BIND_HOST=0.0.0.0`
then proxy `/` to 9103) -- and leave `/metrics` unexposed: it is
deliberately unauthenticated for Prometheus scrapers, so keep it on the
loopback or proxy-restrict it.

## High availability (implemented -- wiring)

The Gateway is horizontally scalable as-is: JWT verification is stateless
(RS256 public key) and the PDP is a pure function over
`pdp/policies.json`. The HA pass (see `docs/HARDENING.md` items 13-14)
made the remaining state shareable too. Verified by
`tests/test_ztna.py::TestMultiInstance` -- two IdP instances and two
Gateway instances over one shared database.

### What changed

| State | Where | How it shares |
|---|---|---|
| Revocation list | `common/revocation.py` | backend namespace `revocations` |
| Issued-token index | `common/token_store.py` | backend namespace `issued_tokens` |
| Login lockouts | `common/rate_limiter.py` | backend namespace `rate_limits` (shared backends only) |
| Device registry + enrollment challenges | `idp/device_registry.py` | namespaces `devices` / `challenges` (challenges shared backends only) |
| Audit trail | `common/audit_log.py` | per-instance segments + `common/audit_merge.py` |

### Required environment on every instance

```
ZTNA_STATE_BACKEND=sqlite          # or redis (GAP-07) -- see below
ZTNA_STATE_DIR=<same path on all hosts>     # one local disk, NOT NFS/SMB --
                                            # WAL relies on filesystem locking
ZTNA_AUDIT_SEGMENTED=1
ZTNA_AUDIT_SEGMENT_DIR=<per-host path>      # each instance writes its OWN segment
ZTNA_INSTANCE_ID=<optional, stable name>    # defaults to hostname-pid-random
```

With `ZTNA_STATE_BACKEND=redis` the store becomes a real network service
instead of a shared file:

```
ZTNA_STATE_BACKEND=redis
ZTNA_REDIS_URL=redis://10.0.0.10:6379/0    # one shared server for all hosts
```

The redis backend (GAP-07) speaks RESP2 over stdlib sockets -- no new
dependency -- and provides the same `atomic_update`/`pop` concurrency
primitives as sqlite, so rate-limit lockouts and challenges share across
instances identically. It FAILS CLOSED: an unreachable store surfaces as
500 (deny) on the request path and an unhealthy `state_store` in
`/ready`. Honest limits: no TLS (`rediss://` unsupported -- keep redis on
a trusted network or tunnel it), no cluster/Sentinel, verified against
redis 7 only.

The `sqlite` backend is stdlib (no new dependency), WAL-mode, with a
busy_timeout so concurrent writers from other processes wait instead of
failing. `file` remains the default -- single-host behavior is unchanged,
and the pre-hardening rate limiter/challenge in-memory paths are kept for
it deliberately (a disk write per failed login would be DoS amplification
on the classroom demo). One-time upgrade note: on first use after this
pass, the old `logs/revoked_tokens.json` and `logs/issued_tokens.json`
are imported into the backend and removed, so revocations survive the
upgrade (see `docs/CHANGELOG.md`).

### The audit merge step

With segmentation on, the canonical chain at `logs/access_log.jsonl` is
rebuilt from the segments -- run this on a schedule (cron / systemd
timer):

```
python -m tools.verify_audit_log --segments   # each segment's chain intact
python -m tools.verify_audit_log --merge      # rebuild + verify canonical chain
python -m tools.backup_audit_log --backup     # back up the CANONICAL chain
```

The consistency model is **eventual, not linearizable**: events land in
segments immediately, but the canonical file lags them until a merge
runs. The merge sort key `(timestamp, instance_id, line index)` is
deterministic, so re-running the merge is byte-identical and safe to do
on a schedule.

### Load balancing and health checks

Every service already exposes the two endpoints a load balancer needs:

- `/health` -- liveness. Restart the instance if this fails.
- `/ready` -- readiness. Returns 503 while the instance is draining
  (graceful shutdown drops readiness BEFORE the listener closes), and
  includes a `state_store` check that reports the sqlite backend's health.
  An LB must treat 503 as "route to another upstream", never as "restart".

nginx (passive checks; traffic shifts off an instance after 3 failures
in 10s -- see `nginx.conf`'s upstream blocks). For Kubernetes, a typical
pair of probes:

```yaml
readinessProbe:
  httpGet: { path: /ready, port: 9200 }
  periodSeconds: 5
  failureThreshold: 3
livenessProbe:
  httpGet: { path: /health, port: 9200 }
  periodSeconds: 10
```

### Honest scope (not hidden)

- The audit chain is eventually consistent until a merge runs.
- The token-binding proof replay cache (`common/token_binding.py`) is
  still per-process: a proof could be replayed once per Gateway instance.
  The interface exists to move it; it is the last in-memory request-path
  state.
- SQLite is a single write point, not a distributed store -- fine at
  classroom scale; `ZTNA_STATE_BACKEND=redis` is the real-shared-store
  swap (GAP-07, implemented -- see `docs/HARDENING.md` item 15), with
  the same `atomic_update`/`pop` concurrency contract as sqlite.
- SQLite WAL over NFS/SMB is NOT supported (filesystem locking is
  unreliable); keep `ZTNA_STATE_DIR` on a local disk.
- The redis backend speaks plain RESP2: no TLS, no cluster/Sentinel --
  a production redis on an untrusted network must be tunneled.
