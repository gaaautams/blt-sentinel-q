"""Sentinel engine: policy + review queue + audit + persistence."""

from __future__ import annotations

from pathlib import Path

from .audit import AuditLog
from .models import Assessment, Decision, ReviewItem, ToolCall
from .policy import Policy
from .queue import ReviewQueue
from .storage import Store


class Sentinel:
    """Gate every agent tool call through here before execution.

    >>> sentinel = Sentinel()
    >>> result = sentinel.check(ToolCall("read_file", {"path": "notes.txt"}))
    >>> result.decision
    <Decision.ALLOW: 'allow'>
    """

    def __init__(self, policy: Policy | None = None,
                 audit_path: str | Path | None = None,
                 db_path: str | Path | None = None) -> None:
        self.policy = policy or Policy()
        self.queue = ReviewQueue()
        self.audit = AuditLog(audit_path)
        self.store = Store(db_path) if db_path else None

    def check(self, call: ToolCall) -> Assessment:
        """Assess a tool call. REVIEW calls are queued for a human."""
        assessment = self.policy.assess(call)
        self.audit.log_assessment(assessment)
        if self.store:
            self.store.save_assessment(assessment)
        if assessment.decision is Decision.REVIEW:
            item = self.queue.enqueue(assessment)
            if self.store:
                self.store.save_review_item(item)
        return assessment

    def approve(self, call_id: str, reviewer: str = "human", note: str = "") -> ReviewItem:
        item = self.queue.approve(call_id, reviewer, note)
        self.audit.log_review(item)
        if self.store:
            self.store.save_review_decision(item)
        return item

    def reject(self, call_id: str, reviewer: str = "human", note: str = "") -> ReviewItem:
        item = self.queue.reject(call_id, reviewer, note)
        self.audit.log_review(item)
        if self.store:
            self.store.save_review_decision(item)
        return item

    def may_execute(self, call_id: str) -> bool:
        """True only if the call was allowed outright or approved in review."""
        item = self.queue.get(call_id)
        if item is not None:
            return item.status.value == "approved"
        for entry in reversed(self.audit.entries):
            if entry.get("call_id") == call_id and entry.get("event") == "assessment":
                return entry.get("decision") == Decision.ALLOW.value
        return False

    def report(self) -> dict:
        if self.store:
            return self.store.report()
        by_decision: dict[str, int] = {}
        for e in self.audit.entries:
            if e.get("event") == "assessment":
                by_decision[e["decision"]] = by_decision.get(e["decision"], 0) + 1
        return {
            "assessments_by_decision": by_decision,
            "pending_reviews": len(self.queue),
            "overdue_pending_reviews": len(self.queue.overdue()),
        }
