"""
solsentry.rules
================
Regex/heuristic-based vulnerability pattern rules for Solidity source files.

Each rule is intentionally simple and line-oriented. This is a *triage* tool,
not a replacement for symbolic execution or invariant fuzzing — it's meant to
flag suspicious patterns fast so a human (or Slither/Halmos/Medusa) can look
closer.
"""

import re
from dataclasses import dataclass


@dataclass
class Finding:
    rule_id: str
    severity: str
    line_no: int
    line: str
    message: str


class Rule:
    def __init__(self, rule_id, severity, pattern, message, flags=0):
        self.rule_id = rule_id
        self.severity = severity
        self.pattern = re.compile(pattern, flags)
        self.message = message

    def scan_line(self, line_no, line):
        if self.pattern.search(line):
            return Finding(self.rule_id, self.severity, line_no, line.strip(), self.message)
        return None


# ---------------------------------------------------------------------------
# Rule set
# ---------------------------------------------------------------------------

RULES = [
    Rule(
        "SOL001", "HIGH",
        r"tx\.origin",
        "Use of tx.origin for authorization is unsafe — an attacker can proxy "
        "a call through a malicious contract. Use msg.sender instead.",
    ),
    Rule(
        "SOL002", "HIGH",
        r"\.call\{value:",
        "Low-level .call{value: ...} sends ETH via an external call. Verify "
        "Checks-Effects-Interactions ordering — state should be updated "
        "BEFORE this call, and a reentrancy guard should be present.",
    ),
    Rule(
        "SOL003", "MEDIUM",
        r"\bselfdestruct\s*\(",
        "selfdestruct() found. Confirm this is access-controlled and that "
        "no funds/logic depend on this contract's code persisting.",
    ),
    Rule(
        "SOL004", "MEDIUM",
        r"\bblock\.timestamp\b",
        "block.timestamp used — miners/validators have some influence over "
        "this value (seconds-level). Don't rely on it for strict randomness "
        "or fine-grained timing guarantees.",
    ),
    Rule(
        "SOL005", "HIGH",
        r"\bblockhash\s*\(|\bblock\.difficulty\b|\bblock\.prevrandao\b",
        "On-chain values (blockhash/difficulty/prevrandao) used, possibly as "
        "a randomness source. These are manipulable/predictable — do not use "
        "for anything of value without a commit-reveal scheme or VRF.",
    ),
    Rule(
        "SOL006", "LOW",
        r"pragma\s+solidity\s*\^?0\.[4-7]\.",
        "Solidity version < 0.8.0 detected — arithmetic is NOT checked by "
        "default. Confirm SafeMath (or equivalent) is used on every "
        "balance/supply calculation.",
    ),
    Rule(
        "SOL007", "MEDIUM",
        r"\bdelegatecall\s*\(",
        "delegatecall found. The called contract executes in this "
        "contract's storage context — confirm the target is trusted and "
        "storage layouts are compatible (proxy pattern risk).",
    ),
    Rule(
        "SOL008", "LOW",
        r"\.transfer\s*\(|\.send\s*\(",
        ".transfer()/.send() forward a fixed 2300 gas stipend, which breaks "
        "with contracts that have non-trivial receive/fallback logic "
        "(e.g. smart contract wallets). Prefer .call{value: ...} with "
        "explicit checks.",
    ),
    Rule(
        "SOL009", "MEDIUM",
        r"for\s*\(.*;\s*\w+\s*<\s*\w+\.length",
        "Loop bound by an array's .length — if that array can grow via "
        "user input, this is a potential unbounded-loop DoS vector. "
        "Confirm the array has a bounded size.",
    ),
    Rule(
        "SOL010", "LOW",
        r"function\s+\w+\s*\([^)]*\)\s*(external|public)(?!.*\bonlyOwner\b)(?!.*\bonlyRole\b)(?!.*\brequire\s*\().*\{?\s*$",
        "Public/external function with no visible access-control modifier "
        "or require() on this line — verify manually whether this function "
        "should be privileged. High false-positive rate by design (many "
        "public/external functions are correctly unrestricted) — informational only.",
    ),
    Rule(
        "SOL011", "LOW",
        r"//\s*(TODO|FIXME|XXX)",
        "TODO/FIXME/XXX comment found — often marks unfinished or "
        "known-fragile logic worth a closer look before shipping.",
    ),
]


def scan_source(text):
    """Scan a full Solidity source string, return a list of Finding objects."""
    findings = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("//") and not any(
            k in stripped for k in ("TODO", "FIXME", "XXX")
        ):
            continue
        for rule in RULES:
            finding = rule.scan_line(line_no, line)
            if finding:
                findings.append(finding)
    return findings
