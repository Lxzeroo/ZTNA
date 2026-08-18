<<<<<<< HEAD
# Captured Test Run -- Current (post redis-backend pass)
=======
# Captured Test Run -- Current (post device-trust pass)
>>>>>>> origin/main

Command: `python -m unittest tests.test_ztna -v`
Environment: Python 3.14.3 (venv), all 4 services started as real subprocesses on loopback.
Date: 2026-08-17

This supersedes `docs/TEST_RESULTS.md` (19 tests, pre-hardening) and
`docs/TEST_RESULTS_HARDENED.md` (39 tests, 2026-08-01) -- both are kept for
history but no longer describe the current suite. This is the file to check
against before writing down a test count anywhere else (BUG-04: the
bug/gap report was comparing a stale written-down count against a live run
and, understandably, calling the mismatch a bug).

```
<<<<<<< HEAD
Ran 86 tests in 150.675s
=======
Ran 73 tests in 150.721s
>>>>>>> origin/main

OK
```

<<<<<<< HEAD
86/86 passing, 0 failed, with `ZTNA_REDIS_URL=redis://127.0.0.1:6379/0`
against a live redis 7 container -- `TestRedisBackend` (8 tests)
included. The same run WITHOUT the env var reports
`OK (skipped=8)` (151.989s): the 78 pre-existing tests are unchanged,
and the redis tests skip cleanly with a `docker run` reminder in the
skip reason. CI runs both shapes: the regular matrix job (skipped=8)
and the `redis-tests` job with a redis service container (all 86).

This run has certificate verification turned on for every test HTTP
call (`verify=CA_CERT_PATH` instead of `verify=False` -- see BUG-02 in
the bug/gap report), so the `InsecureRequestWarning` that used to
appear in test output is gone too.

=======
73/73 passing, 0 failed. This run has certificate verification turned on
for every test HTTP call (`verify=CA_CERT_PATH` instead of
`verify=False` -- see BUG-02 in the bug/gap report), so the
`InsecureRequestWarning` that used to appear in test output is gone too.

>>>>>>> origin/main
Count history: 52 -> 57 was the bug/gap-report pass
(`docs/BUG_GAP_ROADMAP.md`); 57 -> 73 is the device-trust pass
(`docs/HARDENING.md` "Measured-boot attestation and signed posture
pass"): `TestBootIntegrity` and `TestSignedPosture`, 16 tests. Their PCR
values are fabricated -- tests exercise the protocol and the policy over
real HTTPS with all four services running, never the real TPM, so CI
stays hardware-independent. The real PCR read path (Windows TBS / Linux
sysfs) is verified separately on real hardware: `read_pcrs()` returns 8
real SHA-256 digests on this machine's TPM 2.0, and the full `--demo`
agent flow reports `boot_integrity=verified, posture_verified=True` and
reaches finance-app (see the changelog entry).

<<<<<<< HEAD
73 -> 78 is the multi-instance/HA pass (`docs/HARDENING.md`
"Multi-instance / HA pass"): `TestMultiInstance`, 5 tests, which spins
up a SECOND IdP pair and Gateway pair (ports 9010/9011/9210/9211) over
one shared SQLite database with per-instance segmented audit logs, and
proves cross-instance lockout enforcement, CLI revocation visibility
across gateways, challenge sharing between IdPs, and a valid,
byte-idempotent segment merge.

78 -> 86 is the redis-backend pass (`docs/HARDENING.md` item 15):
`TestRedisBackend`, 8 unit tests against a real redis -- the
StorageBackend contract, WATCH/MULTI/EXEC atomic_update with no lost
updates across two "processes", the atomic pop script, and the
deliberate fail-closed behavior against a dead port. Gated on
`ZTNA_REDIS_URL` (skip reason names `docker compose -f
docker-compose.redis-test.yml up -d`).

=======
>>>>>>> origin/main
One assertion is deliberately host-agnostic:
`test_login_token_carries_hardware_backed_claim` checks that
`hardware_backed` is present and boolean, not which value it has -- this
machine has a real TPM (True), CI sandboxes do not (False). Asserting
either value would make the suite host-specific; it also reverses an
earlier accidental indentation that had nested the test inside a
neighbouring method and silently dropped it from discovery (a run then
reported 56, not 57).

Regenerate this evidence yourself at any time with:
```
python -m unittest tests.test_ztna -v
```

## Process for keeping this from going stale again

`docs/TEST_RESULTS.md` and `docs/TEST_RESULTS_HARDENED.md` both drifted
because they were hand-written after a specific run and never touched
again as tests were added. Going forward: regenerate this file (not a new
dated one) as part of the same commit that changes the test count, and
just update the date/count/log at the top rather than leaving the old
numbers to rot next to new code.
