"""
Audit-log segment merge/sequencer for the HA pass (docs/HARDENING.md item 14).

When ZTNA_AUDIT_SEGMENTED=1, every service process appends its audit events
to its own segment file -- each segment a valid hash chain on its own, with
exactly one writer. This module turns those segments into THE canonical
chain:

  merge_segments()   reads every segment, sorts the events by
                     (timestamp, instance_id, line_index) -- a
                     deterministic, idempotent total order -- recomputes
                     prev_hash/hash links in that order, and atomically
                     replaces the canonical ACCESS_LOG_PATH file.

  verify_segments()  verifies each segment's own chain independently,
                     BEFORE any merge -- a segment whose chain is broken
                     is evidence of tampering, and the merge must not
                     silently launder it.

The consistency model is EVENTUAL, stated rather than pretended away:
instances append to their segments immediately, but the canonical file
only reflects those events once a merge runs (a cron job, a systemd
timer, or `python -m tools.verify_audit_log --merge`). The sort key makes
the merge deterministic -- two merges of the same segment contents produce
byte-identical output -- which is what makes re-running the merge on a
schedule safe.
"""
import json
import os

from common.audit_log import (GENESIS_HASH, _compute_hash,
                              read_events_from_path, verify_events_chain)
from common.config import ACCESS_LOG_PATH, AUDIT_SEGMENT_DIR


def list_segments(segment_dir: str = None) -> list:
    """Sorted list of segment file paths under the segment directory."""
    directory = segment_dir or AUDIT_SEGMENT_DIR
    if not os.path.isdir(directory):
        return []
    return sorted(
        os.path.join(directory, name)
        for name in os.listdir(directory)
        if name.endswith(".jsonl")
    )


def merge_segments(segment_dir: str = None, output: str = None) -> dict:
    """Merge every segment into one canonical chain at `output`.

    Returns {"count", "head_hash", "output"}. Deterministic and
    idempotent: the sort key is (timestamp, instance_id, line_index) --
    `timestamp` is trustworthy as a coarse sort because each instance
    stamps it before committing the line, and ties (near-simultaneous
    events from different instances) fall back to instance id then
    intra-segment order, both stable across merges. No marker events are
    injected (one would break byte-identical re-merges).
    """
    output = output or ACCESS_LOG_PATH
    entries = []

    for path in list_segments(segment_dir):
        instance = os.path.basename(path)[: -len(".jsonl")]
        for index, event in enumerate(read_events_from_path(path)):
            entries.append((event, instance, index))

    entries.sort(key=lambda item: (item[0].get("timestamp", 0.0), item[1], item[2]))

    directory = os.path.dirname(output)
    if directory:
        os.makedirs(directory, exist_ok=True)

    tmp = f"{output}.{os.getpid()}.tmp"
    prev = GENESIS_HASH
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            for event, _instance, _index in entries:
                # Drop the segment-local hash BEFORE recomputing: the digest
                # must cover the event fields and the new prev link only
                # (same construction as audit_log.log_event), otherwise the
                # verifier -- which strips `hash` before recomputing -- sees
                # a mismatch on every line.
                event.pop("hash", None)
                event["prev_hash"] = prev
                event["hash"] = _compute_hash(prev, event)
                f.write(json.dumps(event) + "\n")
                prev = event["hash"]
        os.replace(tmp, output)
    except Exception:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise

    return {"count": len(entries), "head_hash": prev, "output": output}


def verify_segments(segment_dir: str = None) -> dict:
    """Verify each segment's own hash chain independently.

    Returns {"ok", "segments": [{"file", "ok", "details"}], "count"}.
    A broken segment must fail loudly BEFORE any merge -- merging events
    from a tampered segment into the canonical chain would re-link them
    with fresh hashes and silently wash away the evidence.
    """
    results = []
    total = 0
    for path in list_segments(segment_dir):
        events = read_events_from_path(path)
        ok, details = verify_events_chain(events)
        total += details.get("count", 0)
        results.append({"file": os.path.basename(path), "ok": ok, "details": details})
    return {
        "ok": all(r["ok"] for r in results),
        "segments": results,
        "count": total,
    }
