# Arcus finals rehearsal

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
