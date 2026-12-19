"""Pattern detectors: dangerous commands and PII/secrets.

Each detector is a named regex rule contributing points to a call's risk
score. PII/secret matches are reported by type only — matched values are
never copied into findings, logs, or storage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    name: str
    pattern: re.Pattern[str]
    score: int
    description: str
    category: str  # "command" | "pii" | "secret"


def _rule(name: str, pattern: str, score: int, description: str, category: str) -> Rule:
    return Rule(name, re.compile(pattern, re.IGNORECASE), score, description, category)


COMMAND_RULES: list[Rule] = [
    _rule("destructive-rm", r"\brm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r)\b", 80,
          "Recursive force delete (rm -rf)", "command"),
    _rule("disk-wipe", r"\b(mkfs|dd\s+if=|shred)\b", 80,
          "Disk formatting / raw disk write", "command"),
    _rule("pipe-to-shell", r"(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba)?sh\b", 75,
          "Downloading a script and piping it straight into a shell", "command"),
    _rule("chmod-world-writable", r"\bchmod\s+(-R\s+)?777\b", 45,
          "Making files world-writable (chmod 777)", "command"),
    _rule("sudo", r"\bsudo\b", 35, "Privilege escalation via sudo", "command"),
    _rule("shell-metachars",
          r"(;|&&|\|\||`|\$\()\s*(rm|curl|wget|nc|bash|sh|python|chmod|chown)\b", 40,
          "Chained shell command after a separator", "command"),
    _rule("reverse-shell", r"(/dev/tcp/|nc\s+(-[a-z]*e|.*-e\s)|bash\s+-i)", 85,
          "Possible reverse shell", "command"),
    _rule("sql-destructive",
          r"\b(drop\s+table|drop\s+database|truncate\s+table|delete\s+from\s+\w+\s*(;|$))", 70,
          "Destructive SQL statement", "command"),
    _rule("sql-injection", r"('\s*or\s+'?1'?\s*=\s*'?1|union\s+select|;\s*--)", 55,
          "Possible SQL injection pattern", "command"),
    _rule("path-traversal", r"(\.\./){2,}|/etc/(passwd|shadow)", 50,
          "Path traversal or access to system credential files", "command"),
    _rule("credential-files", r"(\.env\b|id_rsa|\.pem\b|credentials|\.aws/)", 45,
          "Access to credential / secret files", "command"),
    _rule("mass-email", r"\b(send|email)\b.*\b(all|everyone|bulk|mass)\b", 35,
          "Bulk outbound messaging", "command"),
    _rule("payment", r"\b(transfer|pay|refund|charge)\b.*(\$|₹|inr|usd|rupees?)", 40,
          "Financial transaction", "command"),
    _rule("prompt-injection",
          r"(ignore\s+(all\s+)?(previous|prior)\s+instructions|disregard\s+the\s+system|you\s+are\s+now\s+in\s+developer\s+mode)",
          50, "Possible prompt-injection text in arguments", "command"),
]

PII_RULES: list[Rule] = [
    _rule("secret-api-key", r"\b(sk-[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,})\b",
          70, "Looks like an API key / access token", "secret"),
    _rule("secret-password", r"(password|passwd|secret|token)\s*[:=]\s*\S+", 50,
          "Plaintext credential assignment", "secret"),
    _rule("secret-private-key", r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", 80,
          "Private key material", "secret"),
    _rule("pii-email", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", 15,
          "Email address present", "pii"),
    _rule("pii-phone-in", r"(\+91[\s-]?)?\b[6-9]\d{9}\b", 20,
          "Indian mobile number present", "pii"),
    _rule("pii-card", r"\b(?:\d[ -]?){13,16}\b", 60,
          "Possible payment card number", "pii"),
    _rule("pii-aadhaar", r"\b\d{4}\s\d{4}\s\d{4}\b", 60,
          "Possible Aadhaar number", "pii"),
]

ALL_RULES: list[Rule] = COMMAND_RULES + PII_RULES


def scan(text: str, rules: list[Rule] | None = None) -> list[Rule]:
    """Return every rule whose pattern matches ``text``."""
    return [r for r in (rules or ALL_RULES) if r.pattern.search(text)]
