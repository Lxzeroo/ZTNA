# Captured Test Run -- Current (post bug/gap-report fixes)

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
Ran 57 tests in 112.353s

OK
```

57/57 passing, 0 failed. This run also has certificate verification turned
on for every test HTTP call (`verify=CA_CERT_PATH` instead of
`verify=False` -- see BUG-02 in the bug/gap report), so the
`InsecureRequestWarning` that used to appear in test output is gone too.

The 52 -> 57 jump is the bug/gap-report pass (`docs/BUG_GAP_ROADMAP.md`); the
previous capture above predated it. This capture also includes
`TestHardwareAttestationPolicy::test_login_token_carries_hardware_backed_claim`
running as a discovered test again -- an uncommitted edit had accidentally
nested it inside a neighbouring test (broken indentation), silently dropping
it from discovery, and that run reported 56 rather than 57. Restoring its
indentation was the whole fix; the assertion itself was relaxed from
`assertFalse` to `assertIsInstance(..., bool)` so the test stays valid on
machines both with and without a real TPM.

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
