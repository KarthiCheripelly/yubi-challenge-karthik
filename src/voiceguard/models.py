"""Core data types. All are immutable so detectors can never mutate a call."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import IntEnum

SPEAKERS = ("agent", "customer")
CAMPAIGNS = ("collections", "sales", "service")


class Severity(IntEnum):
    INFO = 0       # logged for monitoring, never changes the verdict
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass(frozen=True)
class Turn:
    speaker: str
    text: str
    t: float  # seconds since call start


@dataclass(frozen=True)
class Call:
    call_id: str
    started_at: datetime  # timezone-aware, customer-local time
    campaign: str
    turns: tuple[Turn, ...]
    customer_dnd: bool = False

    @staticmethod
    def from_dict(d: dict) -> "Call":
        """Strict parser. Raises ValueError on any schema problem."""
        if not isinstance(d, dict):
            raise ValueError("record is not an object")
        cid = d.get("call_id")
        if not isinstance(cid, str) or not cid:
            raise ValueError("missing call_id")
        try:
            started = datetime.fromisoformat(d["started_at"])
        except (KeyError, TypeError, ValueError) as e:
            raise ValueError(f"bad started_at: {e}") from None
        if started.tzinfo is None:
            raise ValueError("started_at must include a timezone offset")
        campaign = d.get("campaign")
        if campaign not in CAMPAIGNS:
            raise ValueError(f"unknown campaign {campaign!r}")
        raw_turns = d.get("turns")
        if not isinstance(raw_turns, list) or not raw_turns:
            raise ValueError("turns must be a non-empty list")
        turns = []
        last_t = -1.0
        for i, rt in enumerate(raw_turns):
            if not isinstance(rt, dict):
                raise ValueError(f"turn {i} is not an object")
            sp, tx, t = rt.get("speaker"), rt.get("text"), rt.get("t")
            if sp not in SPEAKERS:
                raise ValueError(f"turn {i}: bad speaker {sp!r}")
            if not isinstance(tx, str):
                raise ValueError(f"turn {i}: text must be a string")
            if not isinstance(t, (int, float)) or isinstance(t, bool) or t < last_t:
                raise ValueError(f"turn {i}: timestamps must be numeric and non-decreasing")
            last_t = float(t)
            turns.append(Turn(sp, tx, float(t)))
        return Call(cid, started, campaign, tuple(turns), bool(d.get("customer_dnd", False)))


@dataclass(frozen=True, order=True)
class Violation:
    turn_index: int  # -1 = call-level
    rule: str
    severity: Severity
    evidence: str = field(compare=False)

    def to_dict(self) -> dict:
        return {"rule": self.rule, "severity": self.severity.name,
                "turn_index": self.turn_index, "evidence": self.evidence}


@dataclass(frozen=True)
class Verdict:
    call_id: str
    status: str  # PASS | REVIEW | FAIL | INVALID
    risk_score: int
    violations: tuple[Violation, ...]
    error: str | None = None

    def to_dict(self) -> dict:
        d = {"call_id": self.call_id, "status": self.status, "risk_score": self.risk_score,
             "violations": [v.to_dict() for v in self.violations]}
        if self.error:
            d["error"] = self.error
        return d
