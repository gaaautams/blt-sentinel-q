"""Command-line interface.

    python -m blt_sentinel_q demo
    python -m blt_sentinel_q check run_shell '{"command": "sudo ls"}'
    python -m blt_sentinel_q queue list
    python -m blt_sentinel_q queue approve <call_id> --reviewer gautham
    python -m blt_sentinel_q queue reject  <call_id> --note "too risky"
    python -m blt_sentinel_q report
    python -m blt_sentinel_q export report.json

State persists in a SQLite database (default: sentinel.db) so the queue
survives across CLI invocations. Note: queued items approved/rejected via
the CLI update the stored review record; the in-memory queue is rebuilt
from the database for listing.
"""

from __future__ import annotations

import argparse
import json
import sys
import time

from .engine import Sentinel
from .models import Decision, ToolCall
from .policy import Policy
from .scenarios import SCENARIOS
from .storage import Store

ICONS = {Decision.ALLOW: "✅ ALLOW ", Decision.REVIEW: "🟡 REVIEW", Decision.BLOCK: "⛔ BLOCK "}


def _sentinel(db: str) -> Sentinel:
    return Sentinel(policy=Policy(allowlist_tools={"search"}),
                    audit_path="audit.log", db_path=db)


def _print_assessment(result) -> None:
    call = result.call
    print(f"{ICONS[result.decision]}  {call.tool}({call.arguments})")
    print(f"         call_id={call.call_id}  risk={result.risk_score}/100")
    for reason in result.reasons:
        print(f"         - {reason}")


def cmd_demo(args) -> int:
    sentinel = _sentinel(args.db)
    print("=" * 68)
    print("BLT Sentinel-Q — gating agent tool calls")
    print("=" * 68)
    for name, calls in SCENARIOS.items():
        print(f"\n--- scenario: {name} ---")
        for call in calls:
            print()
            _print_assessment(sentinel.check(call))

    print("\n" + "=" * 68)
    print(f"Human review queue: {len(sentinel.queue)} item(s), highest risk first")
    print("=" * 68)
    for item in sentinel.queue.pending():
        call = item.assessment.call
        sla_min = max(0, int((item.sla_deadline - time.time()) // 60))
        print(f"[{item.priority.upper():8}] {call.tool} score={item.assessment.risk_score} "
              f"call_id={call.call_id} SLA in {sla_min}m")
        if item.assessment.risk_score < 50:
            sentinel.approve(call.call_id, reviewer="gautham", note="Looks safe")
            print("           👍 APPROVED by gautham")
        else:
            sentinel.reject(call.call_id, reviewer="gautham", note="Too risky")
            print("           👎 REJECTED by gautham")

    print("\nReport:", json.dumps(sentinel.report(), indent=2))
    print("Audit trail: audit.log · Database:", args.db)
    return 0


def cmd_check(args) -> int:
    try:
        arguments = json.loads(args.arguments)
    except json.JSONDecodeError as exc:
        print(f"Invalid JSON arguments: {exc}", file=sys.stderr)
        return 2
    sentinel = _sentinel(args.db)
    result = sentinel.check(ToolCall(args.tool, arguments, agent_id=args.agent))
    _print_assessment(result)
    if result.decision is Decision.REVIEW:
        print(f"Queued for review. Approve with: queue approve {result.call.call_id}")
    return 0


def cmd_queue_list(args) -> int:
    store = Store(args.db)
    rows = store.pending_reviews()
    if not rows:
        print("Review queue is empty.")
        return 0
    now = time.time()
    for row in rows:
        sla = int((row["sla_deadline"] - now) // 60)
        flag = " ⚠️ SLA BREACHED" if sla < 0 else f" SLA in {sla}m"
        print(f"[{row['priority'].upper():8}] {row['tool']} score={row['risk_score']} "
              f"call_id={row['call_id']} rules={row['rules']}{flag}")
    return 0


def cmd_queue_decide(args, status: str) -> int:
    store = Store(args.db)
    row = store.conn.execute(
        "SELECT status FROM reviews WHERE call_id = ?", (args.call_id,)).fetchone()
    if row is None:
        print(f"No queued call with call_id={args.call_id}", file=sys.stderr)
        return 1
    if row["status"] != "pending":
        print(f"Call {args.call_id} already {row['status']}", file=sys.stderr)
        return 1
    store.conn.execute(
        "UPDATE reviews SET status=?, reviewer=?, note=?, decided_at=? WHERE call_id=?",
        (status, args.reviewer, args.note, time.time(), args.call_id))
    store._audit("review", args.call_id,
                 {"status": status, "reviewer": args.reviewer, "note": args.note})
    store.conn.commit()
    print(f"{status.upper()} {args.call_id} by {args.reviewer}")
    return 0


def cmd_report(args) -> int:
    print(json.dumps(Store(args.db).report(), indent=2))
    return 0


def cmd_export(args) -> int:
    out = Store(args.db).export_json(args.path)
    print(f"Exported to {out}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="blt-sentinel-q",
                                     description="Secure AI tool calls with human review")
    parser.add_argument("--db", default="sentinel.db", help="SQLite database path")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("demo", help="Run sample scenarios end to end")

    p_check = sub.add_parser("check", help="Assess one tool call")
    p_check.add_argument("tool")
    p_check.add_argument("arguments", help="JSON object of arguments")
    p_check.add_argument("--agent", default="agent-1")

    p_queue = sub.add_parser("queue", help="Work the human review queue")
    qsub = p_queue.add_subparsers(dest="queue_command", required=True)
    qsub.add_parser("list", help="List pending reviews")
    for verb in ("approve", "reject"):
        p = qsub.add_parser(verb, help=f"{verb.capitalize()} a queued call")
        p.add_argument("call_id")
        p.add_argument("--reviewer", default="human")
        p.add_argument("--note", default="")

    sub.add_parser("report", help="Summary report from the database")
    p_export = sub.add_parser("export", help="Export database to JSON")
    p_export.add_argument("path")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "demo":
        return cmd_demo(args)
    if args.command == "check":
        return cmd_check(args)
    if args.command == "queue":
        if args.queue_command == "list":
            return cmd_queue_list(args)
        return cmd_queue_decide(args, "approved" if args.queue_command == "approve" else "rejected")
    if args.command == "report":
        return cmd_report(args)
    if args.command == "export":
        return cmd_export(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
