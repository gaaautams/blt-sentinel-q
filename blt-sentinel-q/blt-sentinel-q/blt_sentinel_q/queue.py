"""Queue-aware human review.

Tool calls that score in the REVIEW band are parked here instead of being
executed. A human reviewer approves or rejects each item; only approved
calls may proceed to execution.
"""

from __future__ import annotations

import time

from .models import Assessment, ReviewItem, ReviewStatus


class ReviewQueue:
    def __init__(self) -> None:
        self._items: dict[str, ReviewItem] = {}

    def enqueue(self, assessment: Assessment) -> ReviewItem:
        item = ReviewItem(assessment=assessment)
        self._items[assessment.call.call_id] = item
        return item

    def pending(self) -> list[ReviewItem]:
        """Pending items, highest risk first (queue-aware prioritisation).

        Ties break toward the earliest SLA deadline, so items closest to
        breaching surface first.
        """
        items = [i for i in self._items.values() if i.status is ReviewStatus.PENDING]
        return sorted(items, key=lambda i: (-i.assessment.risk_score, i.sla_deadline))

    def overdue(self) -> list[ReviewItem]:
        return [i for i in self.pending() if i.sla_breached]

    def by_priority(self, priority: str) -> list[ReviewItem]:
        return [i for i in self.pending() if i.priority == priority]

    def get(self, call_id: str) -> ReviewItem | None:
        return self._items.get(call_id)

    def _decide(self, call_id: str, status: ReviewStatus,
                reviewer: str, note: str) -> ReviewItem:
        item = self._items.get(call_id)
        if item is None:
            raise KeyError(f"No review item with call_id={call_id}")
        if item.status is not ReviewStatus.PENDING:
            raise ValueError(f"Call {call_id} already {item.status.value}")
        item.status = status
        item.reviewer = reviewer
        item.note = note
        item.decided_at = time.time()
        return item

    def approve(self, call_id: str, reviewer: str = "human", note: str = "") -> ReviewItem:
        return self._decide(call_id, ReviewStatus.APPROVED, reviewer, note)

    def reject(self, call_id: str, reviewer: str = "human", note: str = "") -> ReviewItem:
        return self._decide(call_id, ReviewStatus.REJECTED, reviewer, note)

    def __len__(self) -> int:
        return len(self.pending())
