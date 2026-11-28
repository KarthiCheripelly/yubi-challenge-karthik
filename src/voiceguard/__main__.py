"""CLI.  python -m voiceguard {demo,generate,audit} ..."""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import metrics, pipeline, report, synth


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="voiceguard")
    sub = ap.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("demo", help="generate sample calls, audit them, score against ground truth")
    d.add_argument("--calls", type=int, default=100_000)
    d.add_argument("--seed", type=int, default=7)
    d.add_argument("--workers", type=int, default=None)
    d.add_argument("--out", default="out")

    g = sub.add_parser("generate", help="write synthetic calls + labels")
    g.add_argument("--calls", type=int, default=1000)
    g.add_argument("--seed", type=int, default=7)
    g.add_argument("--out", default="out")

    a = sub.add_parser("audit", help="audit a JSONL file of calls")
    a.add_argument("input")
    a.add_argument("--output", default="out/verdicts.jsonl")
    a.add_argument("--workers", type=int, default=None)

    args = ap.parse_args(argv)
    if args.cmd == "audit":
        os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)
        print(json.dumps(pipeline.run(args.input, args.output, args.workers), indent=2))
        return 0

    os.makedirs(args.out, exist_ok=True)
    calls, labels = os.path.join(args.out, "calls.jsonl"), os.path.join(args.out, "labels.jsonl")
    print(f"[1/3] generating {args.calls:,} calls (seed={args.seed}) ...", flush=True)
    synth.generate(calls, labels, args.calls, args.seed)
    if args.cmd == "generate":
        return 0

    verdicts = os.path.join(args.out, "verdicts.jsonl")
    print("[2/3] auditing ...", flush=True)
    perf = pipeline.run(calls, verdicts, args.workers)
    print("[3/3] scoring against ground truth ...", flush=True)
    m = metrics.evaluate(verdicts, labels)
    summary = {"performance": perf, "quality": m}
    with open(os.path.join(args.out, "summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    report.write_html(os.path.join(args.out, "report.html"), perf, m, verdicts)

    print(f"\ncalls={perf['calls']:,}  wall={perf['wall_seconds']}s  "
          f"throughput={perf['throughput_calls_per_sec']:,}/s  latency p50/p99="
          f"{perf['latency_ms']['p50']}/{perf['latency_ms']['p99']} ms")
    print(f"status: {m['status_counts']}   malformed caught: {m['malformed_lines_caught']}")
    cl = m["call_level"]
    print(f"call-level  precision={cl['precision']}  recall={cl['recall']}  f1={cl['f1']}\n")
    print(f"{'rule':32} {'prec':>7} {'recall':>7} {'f1':>7}")
    for r, x in m["per_rule"].items():
        print(f"{r:32} {x['precision']:7.3f} {x['recall']:7.3f} {x['f1']:7.3f}")
    print(f"\nwrote {args.out}/verdicts.jsonl, summary.json, report.html")
    return 0


if __name__ == "__main__":
    sys.exit(main())
