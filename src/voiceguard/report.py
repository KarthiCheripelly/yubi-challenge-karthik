"""Single-file HTML dashboard for the compliance / QA team (no JS, no external assets)."""
from __future__ import annotations

import html
import json


def write_html(path: str, perf: dict, metrics: dict, verdicts_path: str, top: int = 25) -> None:
    worst = []
    with open(verdicts_path, encoding="utf-8") as f:
        for line in f:
            v = json.loads(line)
            if v["status"] == "FAIL":
                worst.append(v)
    worst.sort(key=lambda v: (-v["risk_score"], v["call_id"]))
    sc = metrics["status_counts"]
    total = sum(sc.values()) or 1

    def card(label, value, sub=""):
        return f'<div class="card"><div class="k">{label}</div><div class="v">{value}</div><div class="s">{sub}</div></div>'

    rows = "".join(
        f"<tr><td>{html.escape(r)}</td><td>{m['precision']:.3f}</td><td>{m['recall']:.3f}</td>"
        f"<td>{m['f1']:.3f}</td><td>{m['tp']}</td><td>{m['fp']}</td><td>{m['fn']}</td></tr>"
        for r, m in metrics["per_rule"].items())
    queue = "".join(
        f"<tr><td>{html.escape(v['call_id'])}</td><td>{v['risk_score']}</td><td>"
        + "<br>".join(f"<b>{html.escape(x['rule'])}</b> (turn {x['turn_index']}): {html.escape(x['evidence'])}"
                      for x in v["violations"] if x["severity"] != "INFO")
        + "</td></tr>" for v in worst[:top])
    doc = f"""<!doctype html><html><head><meta charset="utf-8"><title>VoiceGuard audit report</title>
<style>
body{{font:14px system-ui,sans-serif;margin:24px;color:#1a1a1a;background:#fafafa}}
h1{{font-size:20px}} h2{{font-size:16px;margin-top:28px}}
.cards{{display:flex;gap:12px;flex-wrap:wrap}}
.card{{background:#fff;border:1px solid #e3e3e3;border-radius:8px;padding:12px 16px;min-width:140px}}
.k{{color:#666;font-size:12px}} .v{{font-size:22px;font-weight:600}} .s{{color:#888;font-size:12px}}
table{{border-collapse:collapse;background:#fff;width:100%}} td,th{{border:1px solid #e3e3e3;padding:6px 8px;text-align:left;vertical-align:top}}
th{{background:#f0f0f0}}
</style></head><body>
<h1>VoiceGuard audit report</h1>
<div class="cards">
{card("Calls audited", f"{perf['calls']:,}")}
{card("FAIL", f"{sc.get('FAIL', 0):,}", f"{100 * sc.get('FAIL', 0) / total:.1f}%")}
{card("REVIEW", f"{sc.get('REVIEW', 0):,}", f"{100 * sc.get('REVIEW', 0) / total:.1f}%")}
{card("PASS", f"{sc.get('PASS', 0):,}", f"{100 * sc.get('PASS', 0) / total:.1f}%")}
{card("INVALID input", f"{sc.get('INVALID', 0):,}", "quarantined, not dropped")}
{card("Throughput", f"{perf['throughput_calls_per_sec']:,.0f}/s", f"{perf['workers']} workers")}
{card("Latency p99", f"{perf['latency_ms']['p99']} ms", f"p50 {perf['latency_ms']['p50']} ms")}
{card("Call-level recall", f"{metrics['call_level']['recall']:.3f}", f"precision {metrics['call_level']['precision']:.3f}")}
</div>
<h2>Detection quality per rule (vs. ground truth)</h2>
<table><tr><th>Rule</th><th>Precision</th><th>Recall</th><th>F1</th><th>TP</th><th>FP</th><th>FN</th></tr>{rows}</table>
<h2>Review queue: top {top} highest-risk calls</h2>
<table><tr><th>Call</th><th>Risk</th><th>Findings (PII redacted)</th></tr>{queue}</table>
</body></html>"""
    with open(path, "w", encoding="utf-8") as f:
        f.write(doc)
