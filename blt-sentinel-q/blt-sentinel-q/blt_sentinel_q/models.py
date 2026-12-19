"""Core data models for BLT Sentinel-Q."""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Decision(str, Enum):
    ALLOW = "allow"
    REVIEW = "review"
    BLOCK = "block"


class ReviewStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"


@dataclass
class ToolCall:
    """A single tool invocation proposed by an AI agent."""

    tool: str
    arguments: dict[str, Any] = field(default_factory=dict)
    agent_id: str = "agent-1"
    call_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    created_at: float = field(default_factory=time.time)

    def flattened_text(self) -> str:
        """All argument values as one string, for pattern scanning."""
        parts: list[str] = []

        def walk(value: Any) -> None:
            if isinstance(value, dict):
                for v in value.values():
                    walk(v)
            elif isinstance(value, (list, tuple)):
                for v in value:
                    walk(v)
            else:
                parts.append(str(value))

        walk(self.arguments)
        return " ".join(parts)


@dataclass
class RiskFinding:
    rule: str
    description: str
    score: int  # points this finding contributes to the risk score


@dataclass
class Assessment:
    call: ToolCall
    decision: Decision
    risk_score: int
    findings: list[RiskFinding] = field(default_factory=list)

    @property
    def reasons(self) -> list[str]:
        return [f"{f.rule}: {f.description} (+{f.score})" for f in self.findings]


def priority_for_score(score: int) -> str:
    if score >= 60:
        return "critical"
    if score >= 45:
        return "high"
    return "normal"


# Seconds a reviewer has before the item breaches its SLA, by priority.
SLA_SECONDS = {"critical": 15 * 60, "high": 60 * 60, "normal": 4 * 60 * 60}


@dataclass
class ReviewItem:
    assessment: Assessment
    status: ReviewStatus = ReviewStatus.PENDING
    reviewer: str | None = None
    note: str = ""
    decided_at: float | None = None
    enqueued_at: float = field(default_factory=time.time)

    @property
    def priority(self) -> str:
        return priority_for_score(self.assessment.risk_score)

    @property
    def sla_deadline(self) -> float:
        return self.enqueued_at + SLA_SECONDS[self.priority]

    @property
    def sla_breached(self) -> bool:
        return self.status is ReviewStatus.PENDING and time.time() > self.sla_deadline
