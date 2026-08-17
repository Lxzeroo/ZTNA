# Bug/Gap Report -- Roadmap for Remaining Items

Source: `ZTNA_Bug_and_Gap_Report.docx` (teammate, 2026-08-09). This tracks
what's done vs. what's realistically a separate phase of work, ordered by
the report's own section 6 (Fix Priority).

## Done (this pass)

| # | Item | What changed |
|---|---|---|
| BUG-01 | Expired JWT accepted | Not reproducible on current `main` -- all 52 (now 73) tests pass, including the expiry test. Likely a stale/uncommitted snapshot at report time. Left as-is; flagged rather than "fixed" to avoid a fake diff. |
| BUG-02 | No cert verification in tests | Fixed in `tests/test_ztna.py` **and** `agent/client_agent.py` (the report only caught the test-suite instance; the real client agent had the identical issue) -- both now verify against `CA_CERT_PATH` instead of `verify=False`. |
| BUG-03 | Missing bcrypt on fresh setup | `requirements.txt` already had it pinned. Added a `common/preflight.py` dependency check so a genuinely broken env fails with a clear remedy instead of a raw `ModuleNotFoundError`. |
| BUG-04 | Stale test-count docs | `docs/TEST_RESULTS_CURRENT.md` added with the real current run (57/0) and a note on why the old docs drifted. |
| BUG-05 | Dashboard "doesn't load" | Not a rendering bug (static HTML, no JS). Most likely opened before any traffic exists. Added `--open` flag and an explicit `file://` URL + explanation when the log is empty. |
| GAP-02 | TPM fallback not policy-addressable | `hardware_backed` now flows: agent → `/enroll` → device registry → JWT claim → `pdp.policy_engine`'s new `require_hardware_attestation` resource flag. Off by default in `policies.json` (this sandbox has no real TPM) -- see the note in that file before enabling. |
| GAP-13 | Demo credentials not deployment-safe | `idp/users_db.py` passwords/TOTP secrets now overridable per-user via `ZTNA_DEMO_PASSWORD_<USER>` / `ZTNA_DEMO_TOTP_SECRET_<USER>`. `preflight.py` WARNs at IdP startup listing which accounts are still on shipped defaults. |

All of the above have tests (`tests/test_ztna.py`, 73 passing total after
the device-trust pass).

## Not done -- genuinely separate phases

These aren't small diffs; each is a multi-day-to-multi-week effort on its
own, and a rushed version would be worse than an honest gap. Grouped by
the report's Fix Priority order:

### Phase 1 -- storage & scale (Fix Priority #3, #7 in report: GAP-03, GAP-07) -- DONE

Both items closed across the HA pass and the redis-backend pass
(2026-08-17). The shared store is now a deployment choice: `file`
(default), `sqlite` (WAL, single host), or `redis` (a real network
service) -- all behind `common/storage.py`'s `StorageBackend` interface,
with `atomic_update`/`pop` documenting the concurrency contract.

- **GAP-03** -- CLOSED BY RE-SCOPE, not by Postgres. The premise no
  longer matches the code: devices/sessions/revocation already share the
  state backend, and users/roles were never in `common/storage.py` at
  all (an import-time dict in `idp/users_db.py`; the real directory path
  is LDAP = GAP-14). A Postgres-specific backend would add a dependency
  and a running server without adding a capability sqlite/redis don't
  provide at this scale. If a real deployment outgrows redis, the
  interface contract is the migration path -- recorded here rather than
  shipped as a fake diff.
- **GAP-07** -- DONE. `RedisBackend` (see `docs/HARDENING.md` item 15):
  zero-dependency RESP2 client, `atomic_update` via WATCH/MULTI/EXEC,
  `pop` via a fixed Lua script, deliberate fail-closed behavior
  (`RedisUnavailable` -> 500 deny / `/ready` 503). Verified by
  `TestRedisBackend` against a real redis 7 (CI `redis-tests` job,
  `docker-compose.redis-test.yml`).

### Phase 2 -- visibility (Fix Priority #4 area: GAP-04, GAP-05, GAP-06)
- **GAP-04**: Web admin portal (users, devices, policies, resources,
  sessions, revocation, audit). Currently CLI-only (`tools/manage_devices.py`,
  `tools/revoke_token.py`, etc.) -- those tools' logic is the right
  starting point for the portal's backend actions.
- **GAP-05**: Live monitoring dashboard beyond the current static
  `dashboard/generate_dashboard.py` snapshot -- needs a running metrics
  endpoint, not just a regenerate-on-demand HTML file.
- **GAP-06**: Alerting on top of GAP-05's live metrics (repeated failures,
  trust-score drops, policy violations).

### Phase 3 -- protection surface (Fix Priority #6: GAP-09, GAP-10)
- **GAP-09**: TCP brokering for non-HTTP services (SSH, RDP, DB
  connections) -- today the Gateway only proxies HTTP to docs-app/finance-app.
- **GAP-10**: Wire `tools/network_probe.py`'s discovery output into the
  resource inventory / policy assignment flow instead of it being a
  standalone report.

### Phase 4 -- risk & identity depth (Fix Priority #10, plus GAP-01, GAP-14, GAP-15)
- **GAP-01 (partially closed by the device-trust pass)**: the runtime
  posture report is now SIGNED with the enrolled device key and bound to
  the IdP's single-use challenge nonce (forged reports fail signature
  verification; replayed old reports fail the nonce check), and boot-chain
  integrity is now independently verifiable via TPM PCR quotes checked
  against an enrollment-captured reference (`boot_integrity` claim,
  `require_boot_integrity` policy flag). What remains open: the *content*
  of the posture checks (AV, disk encryption, firewall) is still
  self-measured by the agent, and the PCR quote is a device-key-signed
  stand-in rather than a full TPM2_Quote with an AK certificate chain --
  external attestation (MDM/EDR federation) is the remaining true fix.
  Related to but larger than the GAP-02 fix above, which only addressed
  the *attestation key's* hardware backing, not the posture fields the
  agent also self-reports.
- **GAP-11 / GAP-12**: Contextual risk engine (ALLOW/DENY/STEP-UP from
  combined signals) and behavioral anomaly baselines. These depend on
  GAP-05's live metrics existing first.
- **GAP-14**: Validate `idp/auth_backends.py`'s `LDAPAuthBackend` against
  a real OpenLDAP/AD instance (TLS, bind, group-to-role mapping) -- code
  exists but is untested against a real directory.
- **GAP-15**: Session-management interface (active-session list,
  logout-all, per-device revocation, history) on top of `token_store.py`
  and `device_registry.py`, which already hold the underlying data --
  this one is mostly a thin API + admin-portal (GAP-04) UI layer, so it's
  a good early item once GAP-04 exists rather than before it.

## Suggested order

1. ~~Phase 1 (storage) first~~ -- DONE (HA pass + redis-backend pass);
   the shared store exists, so everything below can build on it.
2. Phase 2 (visibility), since GAP-04's admin portal is also where GAP-15
   (session management) naturally lands.
3. Phase 3 and Phase 4 in parallel -- they don't depend on each other,
   just on Phase 1.
