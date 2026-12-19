# BLT Sentinel-Q

**Secure AI tool calls with queue-aware human review.**

> ⚠️ **Honest note:** The original source files for this project (Oct 2026) were
> lost. This repository is a clean recreation built from the project
> description — same concept and architecture, rewritten from scratch. It is
> fully runnable and tested, but it is not the original codebase.

## The problem

LLM agents that can call tools (shell, email, databases, HTTP) are powerful —
and dangerous. A hallucinated or prompt-injected tool call can delete files,
leak API keys, drop a database table, or pipe a remote script into a shell.
Letting every call execute immediately is unsafe; asking a human to approve
*every* call makes the agent useless.

BLT Sentinel-Q sits between the agent and tool execution as a safety gate:

- **Safe calls** execute immediately.
- **Risky calls** are parked in a human review queue, highest risk first.
- **Dangerous calls** are blocked outright, with reasons.

## Features

- **Policy / risk-scoring engine** — every tool call is scored 0–100 by
  pattern-recognition rules plus a per-tool baseline risk.
- **Dangerous-command detection** — `rm -rf`, disk wipes, `curl | bash`,
  reverse shells, `chmod 777`, sudo, destructive SQL, SQL injection,
  path traversal, credential-file access, bulk email, payments.
- **PII / secrets detection** — API keys & tokens, plaintext passwords,
  email addresses, Indian mobile numbers, payment cards, Aadhaar numbers.
  Matches are reported by type only; values are never logged.
- **Allowlist / blocklist** — trusted tools skip scoring; banned tools are
  always blocked.
- **Queue-aware human review** — REVIEW-band calls wait for an explicit
  approve/reject decision, prioritised by risk score. Nothing in the queue
  can execute until approved.
- **Audit logging** — every assessment and review decision is appended to a
  JSON-Lines log (tool, decision, score, rule names — never argument values).
- **Zero dependencies** — pure Python 3.10+ standard library.

## Architecture

```
Agent proposes ToolCall
        │
        ▼
┌─────────────────┐   score < 30    ┌──────────────┐
│  Policy engine  │ ──────────────► │   ✅ ALLOW    │ → execute
│  (pattern rules │   30 ≤ score    ┌──────────────┐
│   + tool base   │ ──────────────► │  🟡 REVIEW    │ → human queue
│   + allow/block │      < 70       └──────┬───────┘   approve → execute
│     lists)      │                        │           reject  → dropped
│                 │   score ≥ 70    ┌──────▼───────┐
│                 │ ──────────────► │   ⛔ BLOCK    │ → never executes
└─────────────────┘                 └──────────────┘
        │
        ▼
  Audit log (JSONL, no argument values stored)
```

| Module | Responsibility |
|---|---|
| `blt_sentinel_q/models.py` | `ToolCall`, `Assessment`, `ReviewItem`, decision enums |
| `blt_sentinel_q/policy.py` | Rules, PII/secret patterns, risk scoring, allow/block lists |
| `blt_sentinel_q/queue.py` | Human review queue (approve/reject, risk-ordered) |
| `blt_sentinel_q/audit.py` | Append-only JSONL audit log |
| `blt_sentinel_q/engine.py` | `Sentinel` gate combining policy + queue + audit |
| `main.py` | CLI demo with sample agent tool calls |

## Setup

Requires Python 3.10+. No dependencies to install.

```bash
cd blt-sentinel-q
python main.py
```

## Usage

```python
from blt_sentinel_q import Sentinel, Policy, ToolCall

sentinel = Sentinel(
    policy=Policy(allowlist_tools={"search"}),
    audit_path="audit.log",
)

result = sentinel.check(ToolCall("run_shell", {"command": "sudo systemctl restart nginx"}))
print(result.decision)      # Decision.REVIEW
print(result.risk_score)    # 60
print(result.reasons)       # why it was flagged

# Human reviewer works the queue, highest risk first:
for item in sentinel.queue.pending():
    sentinel.approve(item.assessment.call.call_id, reviewer="gautham")

print(sentinel.may_execute(result.call.call_id))  # True only after approval
```

## Demo

`python main.py` runs ten sample agent tool calls through the gate —
safe reads/searches are allowed, sudo/delete/email calls are queued for
review, and `rm -rf`, `curl | bash`, leaked API keys, and `DROP TABLE`
are blocked — then a simulated reviewer approves/rejects the queue.

## Tests

```bash
python tests/test_sentinel.py     # plain asserts, no pytest needed
# or
python -m pytest tests/ -q
```

## Author

Gautham Krishna S — final-year B.Tech CSE, SRM Institute of Science and
Technology. Portfolio: https://gaaautams.github.io · GitHub: https://github.com/gaaautams

## CLI

State persists in SQLite (`sentinel.db` by default), so the review queue
survives across invocations:

```bash
python -m blt_sentinel_q demo                                  # sample scenarios end to end
python -m blt_sentinel_q check run_shell '{"command": "sudo ls"}'
python -m blt_sentinel_q queue list                            # pending, risk-ordered, with SLA
python -m blt_sentinel_q queue approve <call_id> --reviewer gautham
python -m blt_sentinel_q queue reject  <call_id> --note "too risky"
python -m blt_sentinel_q report                                # decisions, reviews, top rules, overdue
python -m blt_sentinel_q export report.json                    # full JSON export
```

## Review priorities & SLA

Queued items are prioritised by risk score, with a review SLA per band:

| Priority | Risk score | Review SLA |
|---|---|---|
| critical | ≥ 60 | 15 minutes |
| high | 45–59 | 1 hour |
| normal | 30–44 | 4 hours |

Overdue items are flagged in `queue list` and counted in `report`.

## Architecture (Mermaid)

```mermaid
flowchart TD
    A[AI agent proposes tool call] --> B{Policy engine<br/>detectors + tool baseline<br/>+ allow/block lists}
    B -->|score &lt; 30| C[✅ ALLOW → execute]
    B -->|30 ≤ score &lt; 70| D[🟡 Review queue<br/>priority + SLA]
    B -->|score ≥ 70| E[⛔ BLOCK → never executes]
    D -->|human approves| C
    D -->|human rejects| E
    B --> F[(SQLite store + audit log<br/>no argument values stored)]
    D --> F
```

## Project layout

```
blt-sentinel-q/
├── main.py                     # entry point (demo by default)
├── requirements.txt            # stdlib only
├── blt_sentinel_q/
│   ├── __init__.py
│   ├── __main__.py             # python -m blt_sentinel_q
│   ├── models.py               # ToolCall, Assessment, ReviewItem, SLA/priority
│   ├── detectors.py            # dangerous-command + PII/secret pattern rules
│   ├── policy.py               # risk scoring, thresholds, allow/block lists
│   ├── queue.py                # human review queue (risk-ordered, SLA-aware)
│   ├── audit.py                # JSONL audit log
│   ├── storage.py              # SQLite persistence, report, JSON export
│   ├── scenarios.py            # sample agent scenarios
│   ├── engine.py               # Sentinel gate
│   └── cli.py                  # demo / check / queue / report / export
└── tests/
    ├── test_sentinel.py        # policy, queue, audit behaviour
    └── test_storage_cli.py     # persistence, SLA, detectors, CLI end to end
```
