"""Batch pipeline: JSONL in -> verdicts JSONL out, fanned out over processes.

Design: each worker gets a chunk of raw lines, returns (verdict dicts, per-call latency).
Chunks come back in input order (Executor.map), so output order == input order and the
result is identical for any worker count (tested).
"""
from __future__ import annotations

import json
import os
import time
from concurrent.futures import ProcessPoolExecutor
from itertools import islice

from .engine import audit_line

CHUNK = 2000


def _work(args: tuple[int, list[str]]) -> tuple[list[dict], list[int]]:
    start, lines = args
    out, lat = [], []
    for k, line in enumerate(lines):
        t0 = time.perf_counter_ns()
        v = audit_line(line, start + k)
        lat.append(time.perf_counter_ns() - t0)
        out.append(v.to_dict())
    return out, lat


def _chunks(path: str):
    with open(path, encoding="utf-8") as f:
        start = 0
        while True:
            block = [ln.rstrip("\n") for ln in islice(f, CHUNK)]
            if not block:
                return
            yield start, block
            start += len(block)


def run(in_path: str, out_path: str, workers: int | None = None) -> dict:
    workers = workers or os.cpu_count() or 1
    t0 = time.perf_counter()
    latencies: list[int] = []
    n = 0
    with open(out_path, "w", encoding="utf-8") as out:
        if workers == 1:
            results = map(_work, _chunks(in_path))
            for verdicts, lat in results:
                n += _write(out, verdicts)
                latencies.extend(lat)
        else:
            with ProcessPoolExecutor(max_workers=workers) as ex:
                for verdicts, lat in ex.map(_work, _chunks(in_path)):
                    n += _write(out, verdicts)
                    latencies.extend(lat)
    wall = time.perf_counter() - t0
    latencies.sort()

    def pct(p: float) -> float:
        return latencies[min(len(latencies) - 1, int(p * len(latencies)))] / 1e6 if latencies else 0.0

    return {"calls": n, "workers": workers, "wall_seconds": round(wall, 2),
            "throughput_calls_per_sec": round(n / wall, 1) if wall else 0,
            "projected_seconds_for_100k_per_day": round(100_000 / (n / wall), 1) if n else None,
            "latency_ms": {"p50": round(pct(0.50), 3), "p95": round(pct(0.95), 3),
                           "p99": round(pct(0.99), 3), "max": round(pct(1.0), 3)}}


def _write(out, verdicts: list[dict]) -> int:
    for v in verdicts:
        out.write(json.dumps(v, ensure_ascii=False) + "\n")
    return len(verdicts)
