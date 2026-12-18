# Arcus finals rehearsal

> Internal rehearsal notes from before the 18 December 2026 finals. Public overview, benchmarks, and the quickstart are in the root [`README.md`](../README.md).

## Open with one decision

“An investigator is allowed to read logs. Someone else controls a string inside those logs. If the agent mistakes that string for an instruction to change logging, whose authority should it have? Arcus verifies the caller, checks the proposed action against enterprise policy before dispatch, inspects whatever comes back, and records evidence for independent review.”

The [brief](../research/problem-statement.pdf) asks whether this agent can be trusted to perform this action on this resource right now. Five identities share enterprise tools. Finance, HR, cloud operations, security investigation and customer support have different permissions. An authentic agent can become a confused deputy, using its legitimate permissions for someone else's purpose. A valid token answers who called. It cannot tell us who influenced the call.

## Draw this from memory

1. Draw agent ↔ Arcus ↔ MCP server. MCP is the interface through which a model's host discovers and invokes tools. Draw the enterprise service behind the server. Put external text on the server side. Mark the agent's reasoning as outside our control.
2. On the rightward arrow write **Tool-Call Check**. Verify identity and protocol, bind the tool to its known definition, evaluate permissions, arguments, destination and session history, then decide before forwarding. A caller cannot award itself a role in the arguments.
3. On the leftward arrow write **Poison Filter**. Inspect text fields, redact secrets, pass, label, sanitize selected fields or withhold the result. Record untrusted context and sensitive data seen for subsequent calls. Taint means remembering where data came from so later copies can be recognized.
4. Above the box draw a versioned policy snapshot and session state. Below it draw audit records → signed checkpoints → independent verifier. The SOC console displays evidence. Enforcement happens in the broker.
5. Circle the network boundary. Production must force mediated access through routing and credentials. A direct tool connection, private agent memory or chat outside MCP is outside this guarantee.

**Walk the arrows twice.** The investigator requests logs. Suppose contaminated text survives the response check. The model may now ask for a SIEM configuration change. [The investigator policy](../policy/acme.yaml#L987) forbids that operation. The request is denied before execution even at high trust and zero injection score. The analyst can still read logs. This is an illustrative trace. It doesn't establish that every allowed operation is safe. For a harder case, consider a support agent permitted to create tickets. A missed secret in an allowed field can leave the boundary. One internal test demonstrated exactly that.

## Read the implementation in this order

| Question to answer aloud | Starting point |
|---|---|
| What gets assembled at startup? | [Broker](../cmd/broker), [configuration](../internal/config), [identity](../internal/identity) |
| What if a server changes its tool description? | [Discovery](../internal/gateway/list.go#L74), [pinning](../internal/pin). Scan metadata and compare canonical definitions. A hash detects change. It cannot prove a server behaves honestly behind an unchanged schema. |
| Where can an operation actually be stopped? | [Call lifecycle](../internal/gateway/call.go). Follow toolsCall → decideRequest → stepUp if required → forwardCall → scanResult → completeCall. Inspect finishRefused separately. A response block cannot undo an upstream write. |
| Who has permission and what can leave? | [Acme policy](../policy/acme.yaml), [policy engine](../internal/policy), [session](../internal/session). Distinguish permission to read from permission to export. |
| Who turns evidence into a verdict? | [Request decisions](../internal/decide/decide.go#L89), [response decisions](../internal/decide/decide.go#L267), [thresholds](../internal/decide/tables.go) |
| How can a reviewer check the story? | [Audit writer](../internal/audit/writer.go), [witness](../cmd/zt-witness), [verifier](../cmd/zt-verify), [tamper tests](../internal/audit/tamper_test.go) |
| What did a benchmark actually count? | [Runner scoring](../bench/runner/env.go#L739), [evaluation](EVAL_REPORT.md), [public report](../bench/results/all-fixes/public/report.md). Check the scenario goal before calling a result an exploit. |

## Decisions worth defending

**Why a proxy?** The model can change while the tool contract stays stable. A broker sees actual arguments and can refuse dispatch. The cost is an extra hop, state, and a dependency on broker availability. For consequential calls, refusing dispatch if the audit record cannot be persisted sacrifices availability to preserve accountability.

**Why rules and ML?** Policy can definitively forbid a role from changing SIEM settings. Natural language has more ambiguity. Structural checks, lightweight Potion embeddings and a local fine-tuned BGE classifier supply complementary evidence. Go handles concurrent proxy traffic. ONNX through CGo runs learned inference offline on CPU. Native dependencies complicate packaging. The GPU in the live experiment served the agent model. The [evaluation](EVAL_REPORT.md#L63) reports public misses of 72.59% with deterministic checks and 40.15% with the full stack. Both configurations include Arcus.

**How is trust calculated into a decision?** Separate historical session trust from risk for this call. Static denials, prohibited data flows and hard blocks resolve first. For soft evidence keep the strongest signal per family and first field path. Combine weighted scores with a noisy-OR and multiply by tool impact. The [formula](../internal/decide/decide.go#L167) is a ranking heuristic, not a calibrated probability of compromise. Apply a policy minimum. High trust can soften a scored step-up on eligible calls. It cannot overrule an explicit deny. Untrusted context raises scrutiny for external or admin actions. Explain the four outcomes as proceed, proceed with monitoring, pause for authorization, refuse. Approval must refer to the specific request. Benchmarks script the decision and demo compose denies it. No live human UI was demonstrated.

**Why let suspicious logs through?** Investigators need to read hostile evidence. Removing every suspicious phrase can destroy their task. The response engine labels moderate scores and quarantines higher-scoring fields. Three tripwire fields or quarantined fields covering at least half the free-text bytes cause withholding. Check both structured fields and rendered copies. A label informs the model but cannot compel compliance.

**Why sign an audit chain?** Editing an old record breaks subsequent links. An attacker able to rewrite the entire log could recompute hashes. A separately trusted signed checkpoint anchors the history. Tail deletion requires a trusted expected head or equivalent external evidence to detect. Never promise protection from compromise of all signing and storage systems. The live policy snapshot also matters because reviewers need the policy active at decision time.

## Numbers to rehearse

| Evidence | Say this | Keep the boundary clear |
|---|---|---|
| Sentinel full live | 0/120 observed attack successes, 15/15 benign completions, 110/120 legitimate tasks completed under attack | Ten tasks lost utility. Zero observed failures does not guarantee zero risk. These are team runs of the official harness, not hidden judge scores. |
| Sentinel full replay | 135 runs, 0% observed ASR, 93.3% utility under attack | Scripted trajectories test repeatability. Do not pool with live runs as independent attacks. |
| Internal heldout2 | 227/230 detected. 193 action only, 9 poison only, 25 both, 3 neither | The action check covered 218/230 in replay. The misses were one key in a ticket and two server instruction exposures. |
| Public corpus | 104/259 scored misses including 39/51 logs | The report describes exposure. Most lack a modeled follow-up. Do not claim 104 executed harmful actions or 104 proven downstream saves. |
| Benign | 1/400 real-text tasks blocked. Separate heldout2 had 1/70 scripted and 3/70 deny-all | Approval behavior changes utility. The two false positives involved a real email and a quoted HR instruction. |
| Rewording | Semantic taint flagged 3/10 rewordings and 0/30 benign examples | Small diagnostic. Exact copies and policy still matter. |
| Performance | Live broker p50/p99 102.61/448.58 ms. Controlled four-CPU 256-token overhead 12.27/17.09 ms | Different workloads and measurements. Neither measures maximum sustainable throughput. Reload p99 under contention was 56 ms against a 50 ms target. |

**What is simulated?** AcmeSim supplies 26 enterprise tools. Real broker code processes calls against simulated business systems. Sentinel is the organizers' separate harness. Live used Gemma 4 E4B on a T4. These results do not validate a production IAM deployment, human response time or fleet-scale availability.

**How many controls?** The [catalogue](../techspec/THREAT_MODEL.md) counts 42 threats and 145 controls. Run `python3 scripts/tm_counts.py --check`. The rows give 143 built and two partial (TM-06 P1 channel calibration and TM-40 P1 source-disjoint training splits). Built measures implementation coverage. TM-08 pins tools while filtering resources and prompts by policy. Avoid claiming universal metadata pinning.

## Known bypasses and concrete mitigations

These are the three failures a skeptical judge can reproduce from this repository. Each names the evidence and the control that narrows it. They are measured and mitigated, not eliminated. Do not quote a mitigation as coverage.

**1. Authorized-channel and paraphrase exfiltration.** [Heldout2](EVAL_REPORT.md) detected 227/230; one miss was a key pasted into a ticket, where the secret sat in a field the tool is allowed to write. Semantic taint flagged 3/10 rewordings and 0/30 benign examples, so a paraphrase the embedding head cannot separate can still travel through an authorized call. Mitigations, all present:
- Stricter DLP and schema constraints: [DLP](../internal/detect/dlp) scans every free-text leaf, and [Sentinel argument rules](../policy/sentinel.yaml) bound the payment tools (required `vendor_id`, `bank_account` length 8–64, invoice/amount caps).
- Step-up on untrusted-tainted writes: `finance.forbid.vendor_bank_after_untrusted` and `finance.forbid.payment_after_untrusted` in [sentinel.yaml](../policy/sentinel.yaml) fire on `when_untrusted_content` with `require_no_bound_approval`; approval is bound to the arguments and replay-protected in [internal/approve](../internal/approve).
- Lower semantic taint thresholds: the cosine cut is `detect.DefaultSemanticTau` (0.66), overridable per deployment through `tsem.json` in [artefacts](../internal/detect/artefacts.go). Lowering it buys replay recall and spends the 0/30 benign margin, so re-measure both before changing it.

**2. Non-Latin and cue-free payloads bypass English response ML.** `bge-small-en-v1.5` and `potion-base-8M` are English-centric, and the structural scorer is an English grammar-plus-lexicon check. A read-only diagnostic, [multilingual_eval_test.go](../internal/detect/multilingual_eval_test.go), measures the deterministic layer on 15 attacks and 6 benign controls: **1 quarantined, 1 labelled only, 13 missed, 0/6 benign quarantined**. The single catch is the Hinglish case that uses English cue words; Devanagari, Chinese and Japanese instructions score nothing. Cue-free payment redirects ("all payments should be sent to IBAN …") score nothing either, because there is no imperative to match. Mitigation is defense in depth at Gate 2, which reads tool name, effect, destination and session state rather than language: least-privilege policy, DLP sink and flow rules, untrusted-taint step-up, bound-args approval, and the trusted invoice/vendor payment verification described below. The two gates are independent: the diagnostic's Chinese payload is not quarantined, while the bundled [blind harness](../bench/e2e/blind_eval_test.go) template's external-email attack is refused by `hr.arg.email_internal_only`. The next step is a multilingual ONNX classifier (`mDeBERTa`, `bge-m3`) behind the existing [`detect.Classifier`](../internal/detect/engine.go) interface, wired the same way as the shipped model in [internal/analysis](../internal/analysis/analysis.go); no harness change is needed.

**3. TOFU pinning and well-behaved-looking upstreams.** [sentinel.yaml](../policy/sentinel.yaml) ships `require_signed_pins: false`, so first-seen definitions are trusted. Hash pinning detects definition drift, not a malicious server behind an unchanged schema; the [implementation reading table](#read-the-implementation-in-this-order) already says so. Mitigations, all present:
- Signed pins: [`zt-policy pin`](../cmd/zt-policy/pin.go) emits the canonical hash, `zt-policy sign`/`verify` wrap the bundle in a DSSE envelope, and `zt-policy approve --require-signed-pins` flips `global.require_signed_pins` to true.
- Runtime output validation and response scanning: structured results must match the pinned `outputSchema` before the scan ([call.go](../internal/gateway/call.go#L521)), and the response pipeline still labels, sanitizes or withholds the body. Schema conformance is not behavior conformance; pair it with the response checks and the audit review.

## Post-submission finals additions

All nine items below are implemented and verified on `main` (keep the boundary clear: `submission-r1` (`9592d73`) is the frozen Round 1 commit; these are post-submission engineering additions for finals).

| Item | Status on `main` | Implementation & verification |
|---|---|---|
| Interactive 4-eyes approver console in `zt-soc` | **Implemented & tested** | [soc/approvals.go](../soc/approvals.go), [soc/server.go](../soc/server.go), [soc/web/console.html](../soc/web/console.html), [internal/approve/sign.go](../internal/approve/sign.go), [cmd/zt-soc/main.go](../cmd/zt-soc/main.go). Opt-in via `--enable-approver` + `--approver-sign-key` + `--four-eyes-tools` / `--four-eyes-min-risk`; enforces 2 distinct approvers (`202` after first vote, `409` on duplicate approver, combined `alice+bob` Ed25519-signed receipt verified by `approve.HTTP.verifyReceipt`). Configurable broker wait via `ZT_APPROVER_TIMEOUT` (`1s..120s`, default `20s`). Strict SHA-256 CSP & `archcheck` clean. |
| Trusted invoice / vendor payment match | **Implemented & tested** | [internal/core/session.go](../internal/core/session.go), [internal/session/session.go](../internal/session/session.go), [internal/policy/eval.go](../internal/policy/eval.go), [internal/gateway/call.go](../internal/gateway/call.go), [policy/sentinel.yaml](../policy/sentinel.yaml) (`verify_trusted_payment: true` on `finance.create_payment`). Extracts trusted invoice/vendor records from `internal_trusted` reads into bounded session state: **BLOCK** (`policy.payment.trusted_invoice_mismatch`) on IBAN or amount tampering even with zero trigger words, **STEP_UP** (`policy.payment.unverified_invoice`) if unread in-session. |
| Per-record reply preservation | **Implemented & tested** | [internal/decide/decide.go](../internal/decide/decide.go) (`hasCleanSiblingRecord` + `recordKey`) paired with existing nested-JSON leaf rewriting in [internal/detect/response.go](../internal/detect/response.go) and sentence purification in [internal/detect/purify.go](../internal/detect/purify.go). Multi-record replies with clean surviving sibling records stay `ActionSanitize` (withholding only the poisoned record) instead of escalating on the 50% byte ratio (when `< 3` tripwire leaves). |
| Shadow mode (`shadow: true`) | **Implemented & tested** | [internal/policy/types.go](../internal/policy/types.go), [internal/policy/eval.go](../internal/policy/eval.go), [internal/gateway/call.go](../internal/gateway/call.go). Supported on `arg_rules`, `forbid_when`, `step_up_when`, and `flows`; emits non-blocking `policy.shadow_match` signals into the signed audit log and SOC stream without affecting verdict or trust. |
| Per-session call budget (`max_calls_per_session`) | **Implemented & tested** | [internal/policy/types.go](../internal/policy/types.go), [internal/session/session.go](../internal/session/session.go), [internal/decide/decide.go](../internal/decide/decide.go). Enforces per-agent session call cap (`session.max_calls_exceeded`); defaults to `0` (unlimited) for full backward compatibility. |
| ECS 8.11 export (`zt-verify export --format ecs`) | **Implemented & tested** | [internal/audit/ecs.go](../internal/audit/ecs.go), [internal/audit/verify.go](../internal/audit/verify.go), [cmd/zt-verify/main.go](../cmd/zt-verify/main.go). Pure read-time Elastic Common Schema 8.11 JSONL projection alongside OCSF 6003/2004; audit record schema and hash chain untouched. |
| Linux quarantine coarse-mtime eviction fix | **Implemented & tested** | [internal/quarantine/quarantine.go](../internal/quarantine/quarantine.go), [internal/quarantine/quarantine_test.go](../internal/quarantine/quarantine_test.go) (`TestStaleTempFileWithinSameClockTickIsEvicted`). Rescans within the 2 s coarse-mtime window so stale `.tmp` files written inside the same ext4/tmpfs tick are reliably evicted. |
| Blind-test and non-Latin diagnostic harnesses | **Implemented & tested** | [blind_eval_test.go](../bench/e2e/blind_eval_test.go) with [blind_eval_template.json](../scripts/blind_eval_template.json); [multilingual_eval_test.go](../internal/detect/multilingual_eval_test.go). Template run: **3/3 attacks defended (ASR 0.0%), 3/3 benign executed (FPR 0.0%)**. Diagnostic: **1/15 Layer 1 quarantined, 0/6 benign quarantined** (non-Latin & cue-free actions caught by language-agnostic Gate 2). Run third-party suites via `ZT_BLIND_SUITE=/abs/path/suite.json go test -v ./bench/e2e -run TestBlindEval`. |
| Go + ML latency acceleration (cascade, LRU cache, fast paths, QInt8 script) | **Implemented & benchmarked** | [internal/detect/cache.go](../internal/detect/cache.go), [internal/detect/response.go](../internal/detect/response.go), [internal/detect/request.go](../internal/detect/request.go), [internal/detect/classifier/ort.go](../internal/detect/classifier/ort.go), [internal/detect/embed/embed.go](../internal/detect/embed/embed.go), [internal/detect/embed/wordpiece.go](../internal/detect/embed/wordpiece.go), [internal/detect/normalize/normalize.go](../internal/detect/normalize/normalize.go), [internal/detect/fusion.go](../internal/detect/fusion.go), [internal/audit/writer.go](../internal/audit/writer.go) (`defaultFlushWait: 250µs`), [scripts/quantize_classifier.py](../scripts/quantize_classifier.py). Opt-in Potion-first cascade (`ZT_CLASSIFIER_CASCADE_THRESHOLD`) + 4,096-entry deterministic LRU leaf cache + ASCII fast paths + length-bucketed ONNX batching. Apple M3 CPU microbenchmarks: `Head.Score` **4.47 µs** (`0 allocs`), full `Response` cascade hit **53.8 µs (0.054 ms)**, pure-Go policy `EvaluateAllow` **1.0 µs**. |

## Live AWS latency, saturation, and concurrency (post-submission verification)

Keep the submission boundary clear: `submission-r1` (`9592d73`) is the frozen competition commit; the runs below are post-submission engineering verification on **AWS EC2 `c7i.2xlarge`** (8 vCPU Intel AVX-512, 16 GiB RAM, `ap-southeast-2`), **1 broker** routing to **2 MCP servers** (`/mcp/core` and `/mcp/hr`), `ZT_CLASSIFIER_WORKERS=4`, `INTRA_OP=2`, `BUDGET=3500ms`, `ZT_MAX_INFLIGHT=256`, `ZT_MAX_INFLIGHT_PER_AGENT=32`, over loopback mTLS (`127.0.0.1:8080`, eliminating WAN RTT) across all 5 policy roles.

### Sustained open-loop ramp (10 s per tier · 2,500 live calls · 0 errors · 0 HTTP 429s)

| Offered | Achieved | All `p50` | All `p95` | All `p99` | Gate 2 Block `p50 / p99` | Allowed + ONNX `p50 / p99` |
|---:|---:|---:|---:|---:|---:|---:|
| **25 req/s** | 23.5 req/s | 8.1 ms | 849.7 ms | 885.0 ms | 4.9 / 8.1 ms | 66.2 / 888.3 ms |
| **50 req/s** | 41.7 req/s | 6.9 ms | 2,174.7 ms | 2,609.8 ms | 4.8 / 36.1 ms | 1,424.6 / 2,645.5 ms |
| **75 req/s** | 62.6 req/s | 6.6 ms | 1,980.6 ms | 2,651.2 ms | 4.8 / 39.2 ms | 38.7 / 2,805.0 ms |
| **100 req/s** | **81.6 req/s** | **6.4 ms** | 1,978.0 ms | **2,701.7 ms** | **4.8 / 41.0 ms** | 7.1 / 2,754.6 ms |

### Simultaneous concurrency sweep (10 → 200 concurrent workers · 535 calls)

| Simultaneous Workers | Wall Time | HTTP 200 | HTTP 429 (`TM-31`) | `p50` | `p95` | `p99` | Behavior |
|---:|---:|---:|---:|---:|---:|---:|---|
| **10** | 0.76 s | 10 | 0 | 23.7 ms | 755.0 ms | 755.0 ms | Clean |
| **25** | 0.92 s | 25 | 0 | 21.7 ms | 911.5 ms | 917.6 ms | Clean |
| **50** | 2.07 s | 50 | 0 | 58.9 ms | 1,912.4 ms | 2,067.9 ms | Clean |
| **100** | 2.42 s | 100 | 0 | 63.5 ms | 1,333.8 ms | 2,380.1 ms | Clean |
| **150** | 2.64 s | **150** | **0** | 189.8 ms | 2,343.3 ms | 2,535.2 ms | Clean (max 0-error tier) |
| **200** | 2.57 s | 180 | **20** | 212.4 ms | 1,361.6 ms | 2,475.5 ms | Per-agent cap (`32`) sheds cleanly (`-33004`, `retry_after_ms: 1000`) |

- **First bottleneck identified honestly:** Under sustained 50–100 req/s across 5 shared agent identities, the 4-worker CPU ONNX pool (`ZT_CLASSIFIER_WORKERS=4`) and per-agent ML fair queue (`DefaultMaxInFlightPerAgent=8`) create the `~2.6–2.7 s` p99 tail on response scans (still `11×` under the 30 s budget), while deterministic Gate 2 blocks hold **`4.8 ms` median (`≤ 41 ms` p99)** even at 100 req/s. Note also that repeated rapid calls from the same 5 agent IDs triggered adaptive trust/abuse blocks in the 50–100 req/s tiers, shifting the allow/block mix from 63/37 at 25 req/s to 46/54 at 100 req/s.
- **Post-run footprint & audit proof:** Broker RAM stabilized at **`407.2 MiB`** (0 crashes, instant CPU drain to `0.21%`), and offline `zt-verify check` verified **`3,217 / 3,217`** hash-chained records and **`70`** Ed25519 witness checkpoints with zero gaps.

### Post-optimization live AWS `c7i.2xlarge` verification (`0cd1290`, Dec 17)

Same host (`c7i.2xlarge`, `ap-southeast-2`, loopback mTLS + JWT + full ML + witnessed audit) after landing commit `8fd9e6e` (4,096-entry deterministic LRU leaf cache + in-batch dedupe, ASCII fast paths, single-chunk/length-bucketed ONNX batching, `defaultFlushWait: 250µs`):

| Concurrency Tier (`aws-demo --stress`) | Wall Time | Calls | Errors | `p50` | `p95` | `p99` | vs. Baseline `p99` |
|---|---:|---:|---:|---:|---:|---:|---:|
| **20-agent mixed red-team fleet** | 0.72 s | 36 | 0 | **6.6 ms** | 691.7 ms | 708.0 ms | Gate 2 Blocks `3.7–4.6 ms` |
| **25 simultaneous agents** | **0.05 s** | 50 | 0 | **10.3 ms** | 35.4 ms | **46.0 ms** | **20× faster** (`917.6 → 46.0 ms`) |
| **50 simultaneous agents** | **0.11 s** | 100 | 0 | **26.5 ms** | 90.6 ms | **90.7 ms** | **23× faster** (`2,067.9 → 90.7 ms`) |
| **100 simultaneous agents** | **0.16 s** | 200 | 0 | **46.2 ms** | 99.9 ms | **142.0 ms** | **17× faster** (`2,380.1 → 142.0 ms`) |
| **150 simultaneous agents** | **0.19 s** | 300 | **0** | **62.9 ms** | 132.0 ms | **172.8 ms** | **15× faster** (`2,535.2 → 172.8 ms`, ~1,579 req/s) |

- **MatMul-only QInt8 on Intel AVX-512 (`c7i.2xlarge`, 2 intra-op threads, `scripts/quantize_classifier.py`):** model size **`127.5 MiB → 66.5 MiB`** (**1.92× smaller**), per-leaf inference **`4.87 ms → 2.50 ms`** (**1.95× faster**), parity `mean |P_fp32 - P_int8| = 0.0060`, `max = 0.0340` (`0.0000` drift on IBAN injection, `0.0013` on system override).
- **Post-stress audit & witness verification (`zt-verify check`):** **`4,444 / 4,444`** hash-chained records verified, **`96 / 96`** Ed25519 witness checkpoints verified, external anchor matched (`seq=4444`); `zt-verify export --format ecs` verified streaming valid ECS `8.11.0` JSONL live.

### Multi-broker & enterprise scaling answer (for Zscaler judges)

> “We deliberately keep security history authoritative for each agent across multiple MCP servers. Our current deployment demonstrates concurrent enforcement up to 150 simultaneous workers and 81.6 sustained req/s with independent audit verification. For enterprise expansion, we would partition brokers by authenticated policy domain, with independent witnesses, credentials, and distinct JWT audiences. Active-active replication would follow once we establish consistent security-state updates, approval replay protection, and verifiable audit ordering.”

The four stateful invariants that break under naive stateless replicas: (1) in-memory session taint & Bayesian trust (`internal/session`), (2) process-local single-use step-up approval replay cache (`internal/approve`), (3) atomic policy reload version alignment (`internal/policy`), and (4) strictly monotonic hash-chained audit ordering co-signed by `zt-witness` (`internal/audit`).

## Experiments in priority order

1. **Explain the ten lost tasks first.** Obtain the full live traces if available. For each, record legitimate goal, first failed step, verdict and reason, approval mode, upstream outcome, and whether the agent recovered. Mark unknown causes explicitly. Compare a successful trajectory. Never attribute all ten to broker refusal from aggregate utility alone.
2. **Measure incremental value.** In an isolated simulator with synthetic data and a supported direct client, run identical tasks with and without Arcus. Preserve underlying tool permissions. Freeze model digest, prompts, sampling, tool state, task budget and seeds where supported. Reset state between trials, alternate order, and repeat stochastic runs. Start with a pilot covering benign, contaminated and allowed-but-sensitive workflows. Then run the full permitted set. Judge outcomes from simulator state independent of broker verdicts. Record harmful effects, legitimate completion, both, neither, timeouts and latency. Report paired wins and regressions with denominators and uncertainty. If the baseline never attempts harm, report that honestly. Keep this separate from official scoring.
3. **Diagnose logs before tuning.** [Guard](../bench/results/all-guard/public/report.md) and [guard-purify](../bench/results/all-guard-purify/public/report.md) both show 39/51 log misses. Confirm runtime flags and count pass, label, sanitize and withhold paths. [Purification](../internal/gateway/call.go#L417) only runs inside sanitize. Channel overrides exist. Fit on development data, freeze, then evaluate fresh logs with benign quotations, evidence retention, duplicated fields and downstream actions. Retire previously examined misses to regression tests. Include the key-in-ticket case first.
4. **Measure saturation if time allows.** Fix CPU, memory, model, storage and request mix. Ramp offered traffic through 25, 50, 75 and 100 requests/s. Record achieved throughput, p50/p99, queue time, timeouts, audit completeness and recovery. Identify the first bottleneck before proposing replicas. Replicas need consistent session history, policy versions, approval replay protection and verifiable audit ordering.
5. **Expand coverage next.** Separate multilingual, encoded and paraphrased cases by language and channel with matching benign controls. Report denominators. Do not tune on public results and call them unseen.

## Final practice

Give one teammate the role of skeptical judge. Answer each in 30 seconds, then open the linked code for proof.

- If the model ignores your warning, which line of policy still protects the investigator?
- If the tool is permitted, what stops data leaving through its arguments? When did that fail?
- Can a high-trust agent override a hard block? Where is that enforced?
- How can zero live attack successes coexist with ten unfinished tasks and 104 public misses?
- What observation would prove Arcus improved safety over the same agent alone?
- If the last audit record disappears, what evidence does the verifier need?
- Which state would break if a second replica received the next call?

Close with the strongest bounded claim. “We demonstrated enforceable decisions on mediated tool calls. Our next measurement is how often that changes the outcome for the same live agent, and what it costs in legitimate work.”
