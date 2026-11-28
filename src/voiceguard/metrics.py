"""Compare verdicts with ground-truth labels: per-rule precision / recall / F1."""
from __future__ import annotations

import json
from collections import Counter

from .models import Severity
from .rules import RULES

SCORED = [r for r, (sev, _) in RULES.items() if sev > Severity.INFO]


def _prf(tp: int, fp: int, fn: int) -> dict:
    p = tp / (tp + fp) if tp + fp else 1.0
    r = tp / (tp + fn) if tp + fn else 1.0
    f = 2 * p * r / (p + r) if p + r else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": round(p, 4), "recall": round(r, 4), "f1": round(f, 4)}


def evaluate(verdicts_path: str, labels_path: str) -> dict:
    tp, fp, fn = Counter(), Counter(), Counter()
    status = Counter()
    call_tp = call_fp = call_fn = 0
    invalid_ok = invalid_total = 0
    with open(verdicts_path, encoding="utf-8") as fv, open(labels_path, encoding="utf-8") as fl:
        for vline, lline in zip(fv, fl, strict=True):
            v, lab = json.loads(vline), json.loads(lline)
            status[v["status"]] += 1
            if lab["labels"] is None:
                invalid_total += 1
                invalid_ok += v["status"] == "INVALID"
                continue
            truth = set(lab["labels"])
            pred = {x["rule"] for x in v["violations"] if x["rule"] in SCORED}
            for r in SCORED:
                if r in pred and r in truth:
                    tp[r] += 1
                elif r in pred:
                    fp[r] += 1
                elif r in truth:
                    fn[r] += 1
            flagged, bad = v["status"] in ("FAIL", "REVIEW"), bool(truth)
            call_tp += flagged and bad
            call_fp += flagged and not bad
            call_fn += (not flagged) and bad
    return {
        "status_counts": dict(status),
        "call_level": _prf(call_tp, call_fp, call_fn),
        "per_rule": {r: _prf(tp[r], fp[r], fn[r]) for r in SCORED},
        "malformed_lines_caught": f"{invalid_ok}/{invalid_total}",
    }
