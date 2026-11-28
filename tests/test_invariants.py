"""System invariants. These must hold for ANY input, so several are property-style
tests over thousands of randomly generated (seeded) calls."""
import json
import os
import random
import re

import pytest
from conftest import make_call

from voiceguard import pipeline, synth
from voiceguard.engine import audit, audit_line
from voiceguard.models import Severity


@pytest.fixture(scope="module")
def corpus(tmp_path_factory):
    d = tmp_path_factory.mktemp("c")
    calls, labels = str(d / "calls.jsonl"), str(d / "labels.jsonl")
    synth.generate(calls, labels, 3000, seed=12345, malformed_rate=0.01)
    return d, calls, labels


# I1: exactly one verdict per input line, in input order, even for garbage input
def test_one_verdict_per_line_in_order(corpus):
    d, calls, _ = corpus
    out = str(d / "v.jsonl")
    stats = pipeline.run(calls, out, workers=2)
    with open(calls, encoding="utf-8") as f:
        n_in = sum(1 for _ in f)
    with open(out, encoding="utf-8") as f:
        vs = [json.loads(x) for x in f]
    assert stats["calls"] == n_in == len(vs)
    with open(calls, encoding="utf-8") as f:
        for i, (line, v) in enumerate(zip(f, vs)):
            try:
                cid = json.loads(line).get("call_id")
            except Exception:
                cid = None
            if v["status"] != "INVALID":
                assert v["call_id"] == cid


# I2: output is identical regardless of parallelism (no races, no order dependence)
def test_worker_count_does_not_change_output(corpus):
    d, calls, _ = corpus
    a, b = str(d / "a.jsonl"), str(d / "b.jsonl")
    pipeline.run(calls, a, workers=1)
    pipeline.run(calls, b, workers=3)
    with open(a, encoding="utf-8") as fa, open(b, encoding="utf-8") as fb:
        assert fa.read() == fb.read()


# I3: determinism - same call twice gives byte-identical verdict
def test_deterministic():
    rng = random.Random(9)
    for i in range(500):
        rec, _ = synth.make_call(rng, i)
        line = json.dumps(rec)
        assert audit_line(line, 0) == audit_line(line, 0)


# I4: no raw PII ever leaves the system (evidence is redacted)
def test_no_pii_in_output():
    card, aadhaar = "4111111111111111", "234567890124"
    c = make_call(("agent", f"card {card} and aadhaar {aadhaar} and pan ABCPD1234E"),
                  ("agent", "card four one one one one one one one one one one one one one one one"))
    blob = json.dumps(audit(c).to_dict())
    assert card not in blob and aadhaar not in blob and "ABCPD1234E" not in blob.upper()
    assert not re.search(r"\d{7,}", blob)


# I5: severity -> status mapping is monotone and absolute
def test_status_is_driven_by_worst_severity():
    rng = random.Random(3)
    for i in range(2000):
        rec, _ = synth.make_call(rng, i, p_violation=0.6)
        v = audit_line(json.dumps(rec), i)
        worst = max((x.severity for x in v.violations), default=Severity.INFO)
        expected = "FAIL" if worst >= Severity.HIGH else "REVIEW" if worst >= Severity.LOW else "PASS"
        assert v.status == expected
        assert 0 <= v.risk_score <= 100
        if any(x.severity == Severity.CRITICAL for x in v.violations):
            assert v.risk_score == 100


# I6: a clean, compliant call never fails (no false alarm on the happy path)
def test_clean_calls_pass():
    rng = random.Random(77)
    for i in range(2000):
        rec, labels = synth.make_call(rng, i, p_violation=0.0)
        assert labels == []
        v = audit_line(json.dumps(rec), i)
        assert v.status == "PASS", (rec, v)


# I7: every injected violation is found (excluding the documented keyword-free hard cases)
HARD = ("shame if people at your workplace", "cannot lose money")


def test_injected_violations_detected():
    rng = random.Random(2024)
    for i in range(3000):
        rec, labels = synth.make_call(rng, i, p_violation=1.0)
        text = " ".join(t["text"] for t in rec["turns"])
        if any(h in text for h in HARD):
            continue
        found = {x.rule for x in audit_line(json.dumps(rec), i).violations}
        assert set(labels) <= found, (labels, found, rec)


# Edge: malformed / hostile input never crashes the auditor
@pytest.mark.parametrize("line", [
    "", "not json", "null", "[]", "{}", '{"call_id": 5}',
    '{"call_id":"x","started_at":"2026-11-02T10:00:00","campaign":"sales","turns":[{"speaker":"agent","text":"hi","t":0}]}',
    '{"call_id":"x","started_at":"2026-11-02T10:00:00+05:30","campaign":"sales","turns":[{"speaker":"bot","text":"hi","t":0}]}',
    '{"call_id":"x","started_at":"2026-11-02T10:00:00+05:30","campaign":"sales","turns":[{"speaker":"agent","text":"a","t":5},{"speaker":"agent","text":"b","t":1}]}',
    '{"call_id":"x","started_at":"2026-11-02T10:00:00+05:30","campaign":"sales","turns":[{"speaker":"agent","text":null,"t":0}]}',
])
def test_malformed_is_invalid_not_crash(line):
    assert audit_line(line, 0).status == "INVALID"


def test_huge_and_unicode_turns():
    big = "please pay " * 20000
    c = make_call(("agent", big), ("customer", "ठीक है 🙏"), ("agent", "Thanks ✅"))
    assert audit(c).status == "PASS"


def test_regex_no_catastrophic_backtracking():
    import time
    evil = "share " + "a " * 50000 + "x"
    c = make_call(("agent", evil))
    t = time.perf_counter()
    audit(c)
    assert time.perf_counter() - t < 2.0


def test_empty_output_dir_created(tmp_path):
    from voiceguard.__main__ import main
    out = tmp_path / "o"
    assert main(["demo", "--calls", "300", "--out", str(out), "--workers", "1"]) == 0
    assert os.path.exists(out / "report.html") and os.path.exists(out / "summary.json")
