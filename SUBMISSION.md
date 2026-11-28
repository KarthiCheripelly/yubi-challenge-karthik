**Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification
**Candidate Name:** Cheripelly Karthik
**Institution & Roll Identifier:** IIT Madras | CS23B081
**GitHub Repository Link:** https://github.com/KarthiCheripelly/yubi-challenge-karthik
**Target Commit Hash:** 102f027a475ccd709a48b99c4eb88ff323643a90 (code; this line was added in the next commit)

## 1. Problem Definition
AI voice agents make about 100k calls a day for collections, sales and service. Nobody can listen to all of them, yet one bad
call is a regulatory incident: reading out a card number, threatening a borrower, asking for an OTP, or denying it is a bot.
Goal: audit every call automatically, with evidence.

## 2. Solution Approach
1. Transcripts arrive as JSONL.
2. Each call gets `PASS / REVIEW / FAIL / INVALID`, a 0–100 risk score and redacted evidence pointing at the exact turn.
3. Compliance opens `report.html` and works through a risk-sorted review queue.
4. Malformed records are quarantined as `INVALID`, never dropped.

**Trade-off: rules first, not an LLM judge.** Rules are deterministic, explainable to a regulator, nearly free, and fast
(>12k calls/s). The cost is weaker recall on paraphrased intent (§7).

## 3. User Interface
A static HTML dashboard: KPI cards, a per-rule quality table and a top-risk review queue.

## 4. Architecture & Technical Approach
- **Formulation:** each rule *rᵢ : Call → {violations}* is a pure function. Status = max severity over ∪rᵢ(C), so it is monotone.
- **12 rules, 3 kinds:** per-turn content (PII, credential ask, threat, abuse, misleading claim); conversational state (AI-denial pairs a question with its answer, consent tracks an opt-out and what follows, injection needs an attempt *and* the agent complying); metadata (calling hours in the customer's timezone, DND, mandatory opening script).
- **Anti-evasion:** three cached views per turn. *digits* turns "four one one…" and "4111-1111" into digits. *words* undoes leetspeak, `i.d.i.o.t`, `f o o l` and repeated letters. *plain* is lowercased text.
- **Checksums for precision:** cards must pass Luhn and Aadhaar must pass Verhoeff, so amounts and reference IDs don't raise false alerts.
- **Scoped negation:** "we will **never** ask for your OTP" passes. "**If** you don't pay, police will come" fails.
- **Runtime:** stdlib-only Python with precompiled regexes. A process pool handles 2,000-call chunks; `Executor.map` keeps input order.

## 5. Invariants & Edge Conditions
Enforced in `tests/test_invariants.py`. The Docker build fails if any break.
1. Exactly one verdict per input line, in order, including garbage lines.
2. Output is byte-identical with 1 or 3 workers.
3. Deterministic: same call → same verdict.
4. **No PII egress:** evidence is redacted, so no card, Aadhaar, PAN or 7+ digit run appears in output.
5. Any HIGH/CRITICAL → FAIL; CRITICAL → risk 100.
6. 2,000 clean calls → all PASS.
7. Every injected violation is detected (except the documented keyword-free cases).

**Edge cases tested:** masked cards, bad checksums, PIN codes, customer-side PII and abuse, honest AI disclosure, refused
jailbreaks, 07:59/19:00 boundaries, non-IST offsets, out-of-order turns, 200 KB turns, Hindi/emoji, and a ReDoS probe.
`test_rules.py` uses phrasings the generator never emits (out-of-sample).

## 6. Benchmarks
Env: Windows 11, Intel 12-thread CPU, Python 3.12.10, 12 workers, seed 7. Synthetic data: 30% violations, ~5% hard negatives, 0.1% malformed.

| Metric | Value |
|---|---|
| 100k calls end-to-end (generate+audit+score+report) | **15.5 s** |
| Audit throughput | **12,584 calls/s** (1 worker ≈ 2,080/s) |
| Latency p50 / p99 | 0.68 / 1.76 ms |
| Call-level precision / recall | **1.000 / 0.968** |
| Malformed lines quarantined | 106/106 |
| Recall: threats / misleading claims | 0.836 / 0.751 |

The recall gaps come from deliberately planted keyword-free lines ("shame if your workplace heard…",
"you literally cannot lose money"). **Caveat:** precision 1.0 is on my own generator. Real ASR transcripts will score lower.

## 7. Trade-offs & Scalability
- **Rules vs ML:** explainable and cheap, at the cost of recall on paraphrase. Next step: send REVIEW calls plus a random 2% of PASS calls to an LLM judge. Its disagreements become new rules and give a live recall estimate.
- **At 10× (1M calls/day):** CPU is not the limit, since one box does about 12k/s. The limits are single-file I/O, a single host, and human review capacity. Fix: a Kafka topic partitioned by `call_id`, autoscaled stateless workers, verdicts stored in ClickHouse, SLA-tiered review queues, and rules shipped as versioned config.

## 8. AI Assistance Audit Log
**Tool:** Claude Code (Claude Opus 5.5) for scaffolding, rules, tests and docs.

**AI-introduced bugs caught by my tests and metrics:**
1. **PAN detector dead:** it matched on `text.upper().replace(" ", "")`, which glued the PAN to its neighbouring words so `\b` never matched (PII recall 0.77). Fixed by keeping the spacing → recall 1.0.
2. **Over-broad negation:** "If you don't pay, the police will come" passed as negated. Fixed so negators inside `if`/`unless` clauses are ignored.
3. **Letter joining:** "R u a robot?" became "rua robot", so AI-denial was missed. Now only runs of 4+ single letters are joined.
4. **Generator label noise:** an honest "AI assistant from X" line counted as identification but was labelled a violation. Fixed the data, not the rule.
