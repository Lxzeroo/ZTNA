#!/usr/bin/env python3
"""
Verify the hash chain on logs/access_log.jsonl (this hardening revision --
see common/audit_log.py and docs/HARDENING.md).

Each log line carries a `hash` field computed over its own content plus
the PREVIOUS line's hash, so any edit, deletion, or reordering of
historical entries breaks the chain from that point forward -- this is
what makes the audit trail tamper-evident rather than just append-only.

HA mode (see docs/HARDENING.md item 14 and common/audit_merge.py):
instances write per-instance segments, and this tool gains two modes:

Usage:
    python -m tools.verify_audit_log                 # canonical chain (as before)
    python -m tools.verify_audit_log --segments      # verify each segment's own chain
    python -m tools.verify_audit_log --merge         # merge segments, then verify the canonical chain
Exit code 0 if the checked chain(s) are intact, 1 if a break was found.
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common.audit_log import verify_chain, verify_events_chain, read_events_from_path
from common import audit_merge


def main():
    parser = argparse.ArgumentParser(description="Verify the PyZTNA audit-log hash chain.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--segments", action="store_true",
                       help="verify each per-instance segment's own chain")
    group.add_argument("--merge", action="store_true",
                       help="merge segments into the canonical chain, then verify it")
    parser.add_argument("--segment-dir", metavar="DIR", default=None,
                        help="segment directory (default: ZTNA_AUDIT_SEGMENT_DIR)")
    parser.add_argument("--output", metavar="PATH", default=None,
                        help="canonical chain path for --merge (default: logs/access_log.jsonl)")
    args = parser.parse_args()

    if args.segments:
        report = audit_merge.verify_segments(segment_dir=args.segment_dir)
        for seg in report["segments"]:
            state = "OK" if seg["ok"] else "BROKEN"
            print(f"{state} -- {seg['file']} ({seg['details'].get('count', 0)} entries)")
        if report["ok"]:
            print(f"OK -- {len(report['segments'])} segment(s), {report['count']} entries, "
                  f"all chains intact.")
            sys.exit(0)
        for seg in report["segments"]:
            if not seg["ok"]:
                d = seg["details"]
                print(f"TAMPER DETECTED -- {seg['file']} broke at line {d['break_line']}: "
                      f"{d['reason']}")
        sys.exit(1)

    if args.merge:
        merged = audit_merge.merge_segments(segment_dir=args.segment_dir,
                                            output=args.output)
        ok, details = verify_events_chain(read_events_from_path(merged["output"]))
        print(f"Merged {merged['count']} entries from segments into {merged['output']}")
        if ok:
            print(f"OK -- {details['count']} log entries, merged hash chain intact.")
            sys.exit(0)
        print(f"TAMPER DETECTED -- merged chain broke at line {details['break_line']}: "
              f"{details['reason']}")
        sys.exit(1)

    ok, details = verify_chain()
    if ok:
        print(f"OK -- {details['count']} log entries, hash chain intact.")
        sys.exit(0)
    else:
        print(f"TAMPER DETECTED -- chain broke at line {details['break_line']}: {details['reason']}")
        sys.exit(1)


if __name__ == "__main__":
    main()
