"""Append-only audit log (JSON Lines).

Every assessment and every review decision is recorded. Argument values
are NOT written to the log — only the tool name, decision, score and rule
names — so secrets/PII detected in a call never leak into the audit trail.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

from .models import Assessment, ReviewItem


class AuditLog:
    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else None
        self.entries: list[dict] = []

    def _record(self, entry: dict) -> None:
        entry = {"ts": time.time(), **entry}
        self.entries.append(entry)
        if self.path:
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry) + "\n")

    def log_assessment(self, assessment: Assessment) -> None:
        self._record({
            "event": "assessment",
            "call_id": assessment.call.call_id,
            "agent_id": assessment.call.agent_id,
            "tool": assessment.call.tool,
            "decision": assessment.decision.value,
            "risk_score": assessment.risk_score,
            "rules": [f.rule for f in assessment.findings],
        })

    def log_review(self, item: ReviewItem) -> None:
        self._record({
            "event": "review",
            "call_id": item.assessment.call.call_id,
            "status": item.status.value,
            "reviewer": item.reviewer,
            "note": item.note,
        })
