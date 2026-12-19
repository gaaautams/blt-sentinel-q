"""Persistence: SQLite store for assessments, review queue, and audit.

Argument values are never persisted — only tool name, decision, score,
rule names, and review metadata — so detected secrets/PII cannot leak
into the database.
"""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

from .models import Assessment, ReviewItem

SCHEMA = """
CREATE TABLE IF NOT EXISTS assessments (
    call_id    TEXT PRIMARY KEY,
    agent_id   TEXT NOT NULL,
    tool       TEXT NOT NULL,
    decision   TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    rules      TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS reviews (
    call_id    TEXT PRIMARY KEY REFERENCES assessments(call_id),
    status     TEXT NOT NULL,
    priority   TEXT NOT NULL,
    enqueued_at REAL NOT NULL,
    sla_deadline REAL NOT NULL,
    reviewer   TEXT,
    note       TEXT DEFAULT '',
    decided_at REAL
);
CREATE TABLE IF NOT EXISTS audit (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    ts       REAL NOT NULL,
    event    TEXT NOT NULL,
    call_id  TEXT,
    payload  TEXT NOT NULL
);
"""


class Store:
    def __init__(self, path: str | Path = "sentinel.db") -> None:
        self.path = str(path)
        self.conn = sqlite3.connect(self.path)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    # -- writes ---------------------------------------------------------
    def save_assessment(self, a: Assessment) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO assessments VALUES (?,?,?,?,?,?,?)",
            (a.call.call_id, a.call.agent_id, a.call.tool, a.decision.value,
             a.risk_score, json.dumps([f.rule for f in a.findings]), a.call.created_at),
        )
        self._audit("assessment", a.call.call_id, {
            "tool": a.call.tool, "decision": a.decision.value,
            "risk_score": a.risk_score, "rules": [f.rule for f in a.findings],
        })
        self.conn.commit()

    def save_review_item(self, item: ReviewItem) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO reviews VALUES (?,?,?,?,?,?,?,?)",
            (item.assessment.call.call_id, item.status.value, item.priority,
             item.enqueued_at, item.sla_deadline, item.reviewer, item.note,
             item.decided_at),
        )
        self.conn.commit()

    def save_review_decision(self, item: ReviewItem) -> None:
        self.save_review_item(item)
        self._audit("review", item.assessment.call.call_id, {
            "status": item.status.value, "reviewer": item.reviewer, "note": item.note,
        })
        self.conn.commit()

    def _audit(self, event: str, call_id: str, payload: dict) -> None:
        self.conn.execute(
            "INSERT INTO audit (ts, event, call_id, payload) VALUES (?,?,?,?)",
            (time.time(), event, call_id, json.dumps(payload)),
        )

    # -- reads ----------------------------------------------------------
    def pending_reviews(self) -> list[sqlite3.Row]:
        return self.conn.execute(
            """SELECT r.*, a.tool, a.risk_score, a.rules, a.agent_id
               FROM reviews r JOIN assessments a USING (call_id)
               WHERE r.status = 'pending'
               ORDER BY a.risk_score DESC, r.enqueued_at ASC"""
        ).fetchall()

    def report(self) -> dict:
        by_decision = {
            row["decision"]: row["n"] for row in self.conn.execute(
                "SELECT decision, COUNT(*) n FROM assessments GROUP BY decision")
        }
        by_status = {
            row["status"]: row["n"] for row in self.conn.execute(
                "SELECT status, COUNT(*) n FROM reviews GROUP BY status")
        }
        top_rules: dict[str, int] = {}
        for row in self.conn.execute("SELECT rules FROM assessments"):
            for rule in json.loads(row["rules"]):
                top_rules[rule] = top_rules.get(rule, 0) + 1
        overdue = self.conn.execute(
            "SELECT COUNT(*) n FROM reviews WHERE status='pending' AND sla_deadline < ?",
            (time.time(),),
        ).fetchone()["n"]
        return {
            "assessments_by_decision": by_decision,
            "reviews_by_status": by_status,
            "top_triggered_rules": dict(sorted(top_rules.items(), key=lambda kv: -kv[1])[:10]),
            "overdue_pending_reviews": overdue,
        }

    def export_json(self, path: str | Path) -> Path:
        data = {
            "assessments": [dict(r) for r in self.conn.execute("SELECT * FROM assessments")],
            "reviews": [dict(r) for r in self.conn.execute("SELECT * FROM reviews")],
            "report": self.report(),
        }
        out = Path(path)
        out.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return out

    def close(self) -> None:
        self.conn.close()
