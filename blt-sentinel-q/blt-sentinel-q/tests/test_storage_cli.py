"""Persistence, SLA/priority, detector, and CLI tests.

    python tests/test_storage_cli.py
    python -m pytest tests/ -q
"""

import json
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from blt_sentinel_q import Decision, Sentinel, ToolCall
from blt_sentinel_q.cli import main as cli_main
from blt_sentinel_q.detectors import scan
from blt_sentinel_q.models import priority_for_score
from blt_sentinel_q.storage import Store


def test_detectors_categories():
    rules = {r.name: r.category for r in scan("rm -rf / and mail me at a@b.com")}
    assert rules["destructive-rm"] == "command"
    assert rules["pii-email"] == "pii"


def test_priority_bands():
    assert priority_for_score(65) == "critical"
    assert priority_for_score(50) == "high"
    assert priority_for_score(35) == "normal"


def test_sla_breach_detection():
    s = Sentinel()
    result = s.check(ToolCall("delete_file", {"path": "a.txt"}))
    item = s.queue.get(result.call.call_id)
    assert not item.sla_breached
    item.enqueued_at = time.time() - 10 * 60 * 60  # 10 hours ago
    assert item.sla_breached
    assert s.queue.overdue() == [item]


def test_sqlite_persistence_and_report():
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "sentinel.db"
        s = Sentinel(db_path=db)
        s.check(ToolCall("read_file", {"path": "notes.txt"}))
        queued = s.check(ToolCall("delete_file", {"path": "data.db"}))
        s.check(ToolCall("run_shell", {"command": "rm -rf /"}))
        s.approve(queued.call.call_id, reviewer="gautham")

        store = Store(db)
        report = store.report()
        assert report["assessments_by_decision"] == {"allow": 1, "review": 1, "block": 1}
        assert report["reviews_by_status"] == {"approved": 1}
        assert report["top_triggered_rules"]["destructive-rm"] == 1
        assert store.pending_reviews() == []

        out = store.export_json(Path(tmp) / "export.json")
        data = json.loads(out.read_text())
        assert len(data["assessments"]) == 3
        # Secret/PII argument values must never be persisted.
        assert "data.db" not in out.read_text()


def test_cli_check_queue_approve_report(capsys=None):
    with tempfile.TemporaryDirectory() as tmp:
        db = str(Path(tmp) / "cli.db")
        assert cli_main(["--db", db, "check", "run_shell",
                         '{"command": "sudo systemctl restart nginx"}']) == 0
        store = Store(db)
        pending = store.pending_reviews()
        assert len(pending) == 1
        call_id = pending[0]["call_id"]

        assert cli_main(["--db", db, "queue", "list"]) == 0
        assert cli_main(["--db", db, "queue", "approve", call_id,
                         "--reviewer", "gautham"]) == 0
        assert Store(db).pending_reviews() == []
        # Double decision via CLI fails cleanly.
        assert cli_main(["--db", db, "queue", "reject", call_id]) == 1
        assert cli_main(["--db", db, "report"]) == 0
        assert cli_main(["--db", db, "export", str(Path(tmp) / "out.json")]) == 0


def test_cli_demo_runs():
    with tempfile.TemporaryDirectory() as tmp:
        assert cli_main(["--db", str(Path(tmp) / "demo.db"), "demo"]) == 0


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for test in tests:
        test()
        print(f"PASS {test.__name__}")
    print(f"\n{len(tests)} tests passed.")
