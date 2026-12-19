"""Policy and risk-scoring engine.

Every proposed tool call is scored against the pattern detectors in
``detectors.py`` plus a per-tool baseline. The total maps to a decision:

    score <  review_threshold              -> ALLOW
    review_threshold <= score < block      -> REVIEW (human queue)
    score >= block_threshold               -> BLOCK

Allowlists short-circuit to ALLOW and blocklists to BLOCK.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .detectors import ALL_RULES, Rule, scan
from .models import Assessment, Decision, RiskFinding, ToolCall

REVIEW_THRESHOLD = 30
BLOCK_THRESHOLD = 70

# Tools that are inherently state-changing get a baseline score.
TOOL_BASE_SCORE: dict[str, int] = {
    "read_file": 0,
    "search": 0,
    "list_files": 0,
    "write_file": 15,
    "delete_file": 35,
    "run_shell": 25,
    "send_email": 20,
    "http_request": 15,
    "db_query": 20,
}


@dataclass
class Policy:
    allowlist_tools: set[str] = field(default_factory=set)
    blocklist_tools: set[str] = field(default_factory=set)
    review_threshold: int = REVIEW_THRESHOLD
    block_threshold: int = BLOCK_THRESHOLD
    rules: list[Rule] = field(default_factory=lambda: list(ALL_RULES))
    tool_base_score: dict[str, int] = field(default_factory=lambda: dict(TOOL_BASE_SCORE))

    def assess(self, call: ToolCall) -> Assessment:
        if call.tool in self.blocklist_tools:
            finding = RiskFinding("blocklist", f"Tool '{call.tool}' is blocklisted", 100)
            return Assessment(call, Decision.BLOCK, 100, [finding])
        if call.tool in self.allowlist_tools:
            return Assessment(call, Decision.ALLOW, 0, [])

        findings: list[RiskFinding] = []
        base = self.tool_base_score.get(call.tool, 10)
        if base:
            findings.append(RiskFinding("tool-base", f"Baseline risk for '{call.tool}'", base))

        for rule in scan(call.flattened_text(), self.rules):
            findings.append(RiskFinding(rule.name, rule.description, rule.score))

        score = min(sum(f.score for f in findings), 100)
        if score >= self.block_threshold:
            decision = Decision.BLOCK
        elif score >= self.review_threshold:
            decision = Decision.REVIEW
        else:
            decision = Decision.ALLOW
        return Assessment(call, decision, score, findings)
