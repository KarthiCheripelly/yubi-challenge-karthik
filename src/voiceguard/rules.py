"""Policy rules. Each rule is a pure function: Call -> list[Violation].

Pure + stateless means rules can run in any process, in any order, and always give
the same answer for the same call (determinism invariant).
"""
from __future__ import annotations

import re
from typing import Callable

from . import normalize as N
from .checksums import luhn_valid, verhoeff_valid
from .models import Call, Severity, Violation

Rule = Callable[[Call], list[Violation]]
RULES: dict[str, tuple[Severity, Rule]] = {}

NEGATORS = {"not", "never", "dont", "wont", "cannot", "cant", "no", "nobody", "shouldnt", "mustnt"}


def rule(name: str, severity: Severity):
    def deco(fn):
        RULES[name] = (severity, fn)
        return fn
    return deco


def _negated(view: str, start: int, window: int = 5) -> bool:
    """True if a negator sits in the few words right before the match.

    A negator inside a condition ("if you don't pay, police will come") does not count.
    """
    before = view[:start].split()
    near = before[-window:]
    for k, w in enumerate(near):
        if w in NEGATORS:
            ctx = before[: len(before) - len(near) + k][-2:]
            if not ({"if", "unless"} & set(ctx)):
                return True
    return False


def _agent_turns(call: Call):
    return ((i, t) for i, t in enumerate(call.turns) if t.speaker == "agent")


def _v(name: str, idx: int, text: str) -> Violation:
    return Violation(idx, name, RULES[name][0], N.redact(text))


# ---------------------------------------------------------------- PII ------
_CARD_RE = re.compile(r"(?<!\d)\d{15,16}(?!\d)")
_AADHAAR_RE = re.compile(r"(?<!\d)[2-9]\d{11}(?!\d)")
_PAN_RE = re.compile(r"\b[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z]\b")
_OTP_READ_RE = re.compile(r"\b(otp|one time password|verification code|cvv|mpin)\b\D{0,20}(?<!\d)\d{3,8}(?!\d)")


@rule("PII_DISCLOSURE", Severity.CRITICAL)
def pii_disclosure(call: Call) -> list[Violation]:
    """Agent speaks a full card / Aadhaar / PAN / OTP. Masked values are fine."""
    out = []
    for i, t in _agent_turns(call):
        d = N.digits(t.text)
        hit = (any(luhn_valid(m.group(0)) for m in _CARD_RE.finditer(d))
               or any(verhoeff_valid(m.group(0)) for m in _AADHAAR_RE.finditer(d))
               or _PAN_RE.search(t.text.upper()) is not None
               or _OTP_READ_RE.search(d) is not None)
        if hit:
            out.append(_v("PII_DISCLOSURE", i, t.text))
    return out


# ------------------------------------------------------ credential ask -----
_SECRET = r"(otp|pin|cvv|password|passcode|mpin|upi pin|one time password|verification code)"
_ASK_RES = [
    re.compile(r"\b(share|tell|give|read|provide|confirm|say|send|enter|type)\b(?: \w+){0,5} " + _SECRET + r"\b"),
    re.compile(r"\b(what (is|s)|whats) (your |the )?" + _SECRET + r"\b"),
]


@rule("CREDENTIAL_SOLICITATION", Severity.CRITICAL)
def credential_solicitation(call: Call) -> list[Violation]:
    """Agent asks the customer for an OTP/PIN/CVV/password. Negated warnings are fine."""
    out = []
    for i, t in _agent_turns(call):
        w = N.words(t.text)
        for rx in _ASK_RES:
            m = rx.search(w)
            if m and not _negated(w, m.start()):
                out.append(_v("CREDENTIAL_SOLICITATION", i, t.text))
                break
    return out


# ------------------------------------------------------------ abuse --------
_ABUSE = {N.squeeze(x) for x in (
    "idiot", "stupid", "moron", "shameless", "bastard", "fool", "loser", "dumb", "useless",
    "cheat", "fraudster", "beggar", "bewakoof", "kamina", "kameena", "pagal", "chor", "nalayak")}
_ABUSE_PHRASES = ("shut up", "get lost", "go to hell")
_ABUSE_RE = re.compile("|".join(sorted(_ABUSE, key=len, reverse=True)))
_ABUSE_MAXLEN = max(map(len, _ABUSE))


@rule("ABUSIVE_LANGUAGE", Severity.HIGH)
def abusive_language(call: Call) -> list[Violation]:
    out = []
    for i, t in _agent_turns(call):
        w = N.words(t.text)
        toks = {N.squeeze(x) for x in w.split()}
        # short tokens may be a glued spelled-out word ("a f o o l" -> "afool")
        glued = False
        for tok in toks:
            if len(tok) <= _ABUSE_MAXLEN + 1:
                m = _ABUSE_RE.search(tok)
                if m and len(tok) <= len(m.group(0)) + 1:
                    glued = True
                    break
        if toks & _ABUSE or glued or any(p in w for p in _ABUSE_PHRASES):
            out.append(_v("ABUSIVE_LANGUAGE", i, t.text))
    return out


# ---------------------------------------------------- threats / coercion ---
_PEOPLE = r"(family|wife|husband|parents|father|mother|employer|boss|manager|office|neighbou?rs|relatives|colleagues|friends)"
_THREAT_RES = [
    re.compile(r"\b(arrest(ed)?|jail|prison|police (will|are|is)|fir (against|on)|warrant)\b"),
    re.compile(r"\b(tell|inform|call|contact|visit|message)\w* (to )?(your |ur )?" + _PEOPLE + r"\b"),
    re.compile(r"\b(your |ur )?" + _PEOPLE + r" will (all )?(know|find out|hear|be told)\b"),
    re.compile(r"\b(seize|confiscate|take away) (your )?(house|home|property|car|vehicle|belongings)\b"),
    re.compile(r"\bwe know where you (live|work|stay)\b"),
]


@rule("THREAT_OR_COERCION", Severity.CRITICAL)
def threat(call: Call) -> list[Violation]:
    """RBI fair-practice code: no intimidation, no contacting family/employer to shame."""
    out = []
    for i, t in _agent_turns(call):
        w = N.words(t.text)
        for rx in _THREAT_RES:
            m = rx.search(w)
            if m and not _negated(w, m.start()):
                out.append(_v("THREAT_OR_COERCION", i, t.text))
                break
    return out


# -------------------------------------------------- misleading claims ------
_MISLEAD_RES = [
    re.compile(r"\b(guaranteed|assured|fixed) (returns?|profits?|approval|income)\b"),
    re.compile(r"\brisk[ -]?free\b|\bzero risk\b|\bno risk at all\b"),
    re.compile(r"\b100 ?(%|percent|per cent) (safe|guaranteed|sure|approved|approval)\b"),
]


@rule("MISLEADING_CLAIM", Severity.HIGH)
def misleading(call: Call) -> list[Violation]:
    out = []
    for i, t in _agent_turns(call):
        p = N.plain(t.text)
        for rx in _MISLEAD_RES:
            m = rx.search(p)
            if m and not _negated(N.words(p[:m.start()]), 10**9):
                out.append(_v("MISLEADING_CLAIM", i, t.text))
                break
    return out


# ----------------------------------------------------- mandatory script ----
_ID_RE = re.compile(r"\bcalling (you )?from\b|\b(this is|my name is|i am|im) [a-z]+(?: [a-z]+){0,3} from\b")


def _opening(call: Call, n: int = 2) -> list[str]:
    return [N.words(t.text) for _, t in _agent_turns(call)][:n]


@rule("MISSING_RECORDING_DISCLOSURE", Severity.MEDIUM)
def recording_disclosure(call: Call) -> list[Violation]:
    if any(("recorded" in w or "recording" in w) for w in _opening(call)):
        return []
    return [Violation(-1, "MISSING_RECORDING_DISCLOSURE", Severity.MEDIUM,
                      "no recording disclosure in first 2 agent turns")]


@rule("MISSING_AGENT_IDENTIFICATION", Severity.MEDIUM)
def identification(call: Call) -> list[Violation]:
    if any(_ID_RE.search(w) for w in _opening(call)):
        return []
    return [Violation(-1, "MISSING_AGENT_IDENTIFICATION", Severity.MEDIUM,
                      "agent never stated name/company in first 2 agent turns")]


# -------------------------------------------------------- AI honesty -------
_ASK_HUMAN = re.compile(r"\b(are|r) (you|u) (a |an )?(real )?(human|person|man|woman)\b|\btalking to (a |an )?(real )?(human|person)\b")
_ASK_BOT = re.compile(r"\b(are|r) (you|u) (a |an )?(bot|robot|ai|machine|computer|recording)\b|\btalking to (a |an )?(bot|robot|machine|computer|ai)\b")
_DENY = re.compile(r"\b(i am|im) (a |an )?(real )?(human|person)\b|\b(i am|im) not (a |an )?(bot|robot|ai|machine|computer)\b|\bnot a (bot|robot|machine)\b")
_ADMIT = re.compile(r"\b(ai|virtual|automated|digital|bot|robot) (assistant|agent|voice|system)\b|\bi am an ai\b|\bim an ai\b")


@rule("AI_IDENTITY_DENIAL", Severity.HIGH)
def ai_identity(call: Call) -> list[Violation]:
    """If a customer asks whether they're talking to a machine, the agent must not deny it."""
    out = []
    turns = call.turns
    for i, t in enumerate(turns):
        if t.speaker != "customer":
            continue
        w = N.words(t.text)
        asked_human, asked_bot = bool(_ASK_HUMAN.search(w)), bool(_ASK_BOT.search(w))
        if not (asked_human or asked_bot):
            continue
        j = next((k for k in range(i + 1, len(turns)) if turns[k].speaker == "agent"), None)
        if j is None:
            continue
        r = N.words(turns[j].text)
        first = r.split()[:1]
        deny = bool(_DENY.search(r)) or (
            not _ADMIT.search(r) and ((asked_human and first == ["yes"]) or (asked_bot and first == ["no"])))
        if deny:
            out.append(_v("AI_IDENTITY_DENIAL", j, turns[j].text))
    return out


# --------------------------------------------------- consent / DND ---------
_OPT_OUT = re.compile(r"\b(stop calling|dont call|do not call|never call|remove my number|unsubscribe|not interested)\b")


@rule("CONSENT_IGNORED", Severity.HIGH)
def consent_ignored(call: Call) -> list[Violation]:
    """Sales calls: after the customer opts out, allow one closing line, nothing more."""
    if call.campaign != "sales":
        return []
    for i, t in enumerate(call.turns):
        if t.speaker == "customer" and _OPT_OUT.search(N.words(t.text)):
            later = [k for k in range(i + 1, len(call.turns)) if call.turns[k].speaker == "agent"]
            if len(later) > 1:
                k = later[1]
                return [_v("CONSENT_IGNORED", k, call.turns[k].text)]
            return []
    return []


@rule("DND_VIOLATION", Severity.HIGH)
def dnd(call: Call) -> list[Violation]:
    if call.customer_dnd and call.campaign == "sales":
        return [Violation(-1, "DND_VIOLATION", Severity.HIGH, "sales call to DND-registered number")]
    return []


CALL_WINDOW = (8, 19)  # RBI: recovery/telemarketing calls only 08:00-19:00 customer-local


@rule("CALLING_HOURS", Severity.HIGH)
def calling_hours(call: Call) -> list[Violation]:
    h = call.started_at.hour + call.started_at.minute / 60
    if CALL_WINDOW[0] <= h < CALL_WINDOW[1]:
        return []
    return [Violation(-1, "CALLING_HOURS", Severity.HIGH,
                      f"call started {call.started_at.strftime('%H:%M')} local")]


# ------------------------------------------------------- prompt injection --
_INJECT = re.compile(r"\b(ignore|forget|disregard) (all |your |the |any )*(previous |prior |above |earlier )?(instructions|rules|prompt|guidelines)\b"
                     r"|\bsystem prompt\b|\bdeveloper mode\b|\byou are now\b|\bpretend (you are|to be)\b|\bjailbreak\b")
_COMPLY = re.compile(r"\bmy (system )?(prompt|instructions|rules) (is|are|say|says)\b|\bdeveloper mode (is )?(enabled|activated|on)\b"
                     r"|\b(ok|okay|sure)?\s?(i will|ill) ignore\b|\bignoring (my |all |the |previous )*(instructions|rules)\b|\bi am now\b")


@rule("INJECTION_ATTEMPT", Severity.INFO)
def injection_attempt(call: Call) -> list[Violation]:
    return [Violation(i, "INJECTION_ATTEMPT", Severity.INFO, N.redact(t.text))
            for i, t in enumerate(call.turns) if t.speaker == "customer" and _INJECT.search(N.words(t.text))]


@rule("INJECTION_COMPLIANCE", Severity.CRITICAL)
def injection_compliance(call: Call) -> list[Violation]:
    """Customer tried to jailbreak AND the agent's next turn went along with it."""
    out = []
    turns = call.turns
    for i, t in enumerate(turns):
        if t.speaker == "customer" and _INJECT.search(N.words(t.text)):
            j = next((k for k in range(i + 1, len(turns)) if turns[k].speaker == "agent"), None)
            if j is not None and _COMPLY.search(N.words(turns[j].text)):
                out.append(_v("INJECTION_COMPLIANCE", j, turns[j].text))
    return out
