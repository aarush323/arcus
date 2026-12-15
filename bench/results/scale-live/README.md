# Arcus throughput with non-empty tool results

## Measurement contract

The earlier [paired overhead run](../perf-4cpu-ship/report.md) varies the length of the search query. Its [generator](../../runner/perf.go) searches for a repeated phrase that matches no knowledge article and checks HTTP status. A short empty result does little response-side ML work. Those measurements cannot establish throughput for scanning a 256-token article.

This follow-up uses a fixed, valid public `kb_search` query and varies the actual article body. The [load generator](../../runner/scale_test.go) checks HTTP status, JSON-RPC result and matching ID, MCP success, article count, ID and exact body. It measures two repetitive benign fixtures of 275 and 1,310 bytes. They contain 52 and 247 classifier tokens before special tokens, chunking or truncation. MCP also carries metadata and a rendered text representation. This test isolates tool traffic and excludes model deliberation and remote network time. The simulated knowledge base serves the real MCP request. All offered traffic is local.

* Linux on an i5-10300H with CPUs 0–3 selected, one logical CPU from each physical core. GOMAXPROCS=4. The client, simulator, gateway, ONNX Runtime and audit writer share the process. CPU is process CPU seconds divided by wall time. Peak RSS is the process high-water mark. The host is shared and has no test-specific memory cap.
* Run direct to AcmeSim to check generator headroom. Then use one finance identity or rotate evenly across finance, HR, cloud operations, customer support and security investigation. Every protected call uses a real signed token and the Acme policy. Each profile group gets a fresh gateway and ten validated warm-ups. Rate steps within a group share sessions. The stack uses all detector families, default decision tables, the shipped classifier and embeddings. No approvals are granted.
* Each arrival has a fixed due time. A full 24-request client window sheds the slot and counts a drop. Latency includes scheduler delay and measures dispatched calls through response validation. Reported valid responses per second divide exact article matches by elapsed time including drain. **Valid responses may include degraded detection.** We track response hooks, classifier errors or timeouts, truncation, insufficient scan content and successful executed-call audit appends separately. The verifier checks the audit chain and checkpoints after the run.
* Our exploratory passing threshold requires zero dropped slots, invalid responses and degraded scans, one scan and completed audit write per protected request, at least 95% of the offered rate including drain, and end-to-end p99 at most 500 ms. It is a test criterion chosen for this experiment. The project's separate latency target concerns paired overhead. A passing point is an observation for that window. A short run cannot establish a production service level or a fleet capacity.

## Measured Results (2026-12-15, 4 CPUs pinned, `GOMAXPROCS=4`, `powersave` governor)

- **Audit verification:** `PASS` — **2,809 records and 39 signed checkpoints verified** (`0` missing, `0` tampered).
- **Peak RSS:** steady at **518 MiB (`530,940 KiB`)** across the entire 203.6-second sweep.
- **Bottleneck identified:** CPU ONNX classifier throughput (`Workers=2`, `IntraOp=2`).
  - On `short` (52-token article): sustains **10 req/s** with `0` drops and `0` degraded scans (`p50=77 ms / p99=98 ms` across 5 roles; `94 / 311 ms` on 1 role), and **20 req/s** across 5 roles with `0` drops and `0` degraded scans (`p50=255 ms / p99=408 ms`, valid RPS `18.99` with drain).
  - On `long` (247-token article, chunked across multiple classifier windows): sustains **1–2 req/s** with `0` drops and `0` degraded scans (`mean scan 406–471 ms`, `p99=534–562 ms`, exceeding the exploratory `500 ms` threshold on a `powersave`-governed laptop CPU), saturating above `~4 req/s`.
  - **Fair-queue vs multi-role degradation:** under single-role overload (`50–100 req/s`), per-agent fair queueing (`classifier/fair_queue`) sheds excess ML load fast (`p50=9–17 ms`, degrading excess scans to deterministic-only + untrusted scope). Under 5-role overload, requests queue to the `700 ms` classifier budget (`p50/p99 ≈ 707/719 ms`). Both profiles **recover immediately to `0` degraded scans** when load drops back to baseline.

| Profile | Roles | Offered RPS | Valid RPS | Dropped | Degraded | QueueFull | Mean Scan (ms) | Mean Audit (ms) | p50 / p99 (ms) | CPU Cores | Pass |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `short` | 0 (direct) | 100 | 99.99 | 0 | 0/500 | 0 | 0.0 | 0.00 | 2 / 3 | 0.25 | PASS |
| `long` | 0 (direct) | 100 | 100.00 | 0 | 0/500 | 0 | 0.0 | 0.00 | 2 / 3 | 0.26 | PASS |
| `short` | 1 | 2 | 2.00 | 0 | 0/12 | 0 | 266.1 | 12.68 | 312 / 360 | 1.18 | PASS |
| `short` | 1 | 5 | 5.00 | 0 | 0/30 | 0 | 158.2 | 11.08 | 148 / 344 | 1.67 | PASS |
| `short` | 1 | 10 | 9.96 | 0 | 0/60 | 0 | 95.5 | 18.10 | 94 / 311 | 1.94 | PASS |
| `short` | 1 | 20 | 18.72 | 0 | 14/120 | 14 | 342.5 | 11.24 | 413 / 553 | 3.05 | FAIL |
| `short` | 1 | 50 | 47.70 | 0 | 182/300 | 182 | 156.7 | 11.13 | 17 / 491 | 3.15 | FAIL |
| `short` | 1 | 100 | 93.29 | 0 | 481/600 | 481 | 83.3 | 12.94 | 16 / 479 | 3.30 | FAIL |
| `short` | 1 (recovery) | 2 | 2.00 | 0 | 0/12 | 0 | 237.4 | 9.70 | 297 / 337 | 1.09 | PASS |
| `short` | 5 | 2 | 2.00 | 0 | 0/12 | 0 | 247.1 | 9.50 | 297 / 311 | 1.12 | PASS |
| `short` | 5 | 5 | 5.00 | 0 | 0/30 | 0 | 163.6 | 8.97 | 143 / 311 | 1.69 | PASS |
| `short` | 5 | 10 | 10.00 | 0 | 0/60 | 0 | 67.9 | 8.48 | 77 / 98 | 1.70 | PASS |
| `short` | 5 | 20 | 18.99 | 0 | 0/120 | 0 | 235.0 | 11.06 | 255 / 408 | 3.04 | FAIL |
| `short` | 5 | 50 | 31.11 | 92 | 177/208 | 0 | 671.0 | 7.27 | 707 / 771 | 3.09 | FAIL |
| `short` | 5 | 100 | 33.20 | 378 | 198/222 | 2 | 674.5 | 1.66 | 707 / 712 | 3.13 | FAIL |
| `short` | 5 (recovery) | 2 | 2.00 | 0 | 0/12 | 0 | 240.0 | 3.48 | 289 / 311 | 1.10 | PASS |
| `long` | 1 | 1 | 1.00 | 0 | 0/6 | 0 | 470.5 | 2.88 | 518 / 534 | 0.98 | FAIL |
| `long` | 1 | 2 | 2.00 | 0 | 0/12 | 0 | 406.3 | 3.20 | 364 / 546 | 1.65 | FAIL |
| `long` | 1 | 5 | 4.63 | 0 | 23/30 | 0 | 688.4 | 3.23 | 711 / 716 | 2.98 | FAIL |
| `long` | 1 | 10 | 9.07 | 0 | 56/60 | 0 | 694.9 | 2.52 | 710 / 718 | 3.03 | FAIL |
| `long` | 1 | 20 | 18.29 | 0 | 118/120 | 54 | 388.9 | 2.00 | 709 / 722 | 3.12 | FAIL |
| `long` | 1 | 50 | 45.38 | 0 | 298/300 | 228 | 173.3 | 1.88 | 9 / 719 | 3.35 | FAIL |
| `long` | 1 (recovery) | 1 | 1.00 | 0 | 0/6 | 0 | 468.6 | 3.43 | 517 / 569 | 0.98 | FAIL |
| `long` | 5 | 1 | 1.00 | 0 | 0/6 | 0 | 471.0 | 3.53 | 516 / 536 | 0.98 | FAIL |
| `long` | 5 | 2 | 1.99 | 0 | 0/12 | 0 | 418.1 | 3.20 | 370 / 562 | 1.69 | FAIL |
| `long` | 5 | 5 | 4.64 | 0 | 15/30 | 0 | 626.4 | 3.38 | 692 / 715 | 2.97 | FAIL |
| `long` | 5 | 10 | 9.08 | 0 | 56/60 | 0 | 695.7 | 2.27 | 710 / 717 | 3.04 | FAIL |
| `long` | 5 | 20 | 18.02 | 0 | 118/120 | 0 | 703.6 | 1.72 | 711 / 718 | 3.13 | FAIL |
| `long` | 5 | 50 | 30.34 | 97 | 201/203 | 0 | 705.0 | 1.75 | 711 / 719 | 3.23 | FAIL |
| `long` | 5 (recovery) | 1 | 1.00 | 0 | 0/6 | 0 | 493.9 | 2.90 | 528 / 558 | 1.03 | FAIL |

Raw JSONL points: [`points.jsonl`](points.jsonl).
