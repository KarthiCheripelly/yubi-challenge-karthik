"""Runs every rule on a call and turns the findings into one verdict."""
from __future__ import annotations

import json

from .models import Call, Severity, Verdict, Violation
from .rules import RULES

WEIGHT = {Severity.INFO: 0, Severity.LOW: 5, Severity.MEDIUM: 15, Severity.HIGH: 40, Severity.CRITICAL: 100}


def status_for(violations: tuple[Violation, ...]) -> str:
    worst = max((v.severity for v in violations), default=Severity.INFO)
    if worst >= Severity.HIGH:
        return "FAIL"
    if worst >= Severity.LOW:
        return "REVIEW"
    return "PASS"


def audit(call: Call) -> Verdict:
    found: set[Violation] = set()
    for _sev, fn in RULES.values():
        found.update(fn(call))
    vs = tuple(sorted(found))  # deterministic order: (turn_index, rule)
    score = min(100, sum(WEIGHT[v.severity] for v in vs))
    return Verdict(call.call_id, status_for(vs), score, vs)


def audit_line(line: str, line_no: int) -> Verdict:
    """Never raises: malformed input becomes an INVALID verdict (one verdict per input line)."""
    try:
        raw = json.loads(line)
    except json.JSONDecodeError as e:
        return Verdict(f"__line_{line_no}", "INVALID", 0, (), f"json: {e.msg}")
    cid = raw.get("call_id") if isinstance(raw, dict) and isinstance(raw.get("call_id"), str) else f"__line_{line_no}"
    try:
        call = Call.from_dict(raw)
    except ValueError as e:
        return Verdict(cid, "INVALID", 0, (), str(e))
    return audit(call)
