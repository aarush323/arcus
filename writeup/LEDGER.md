# Decision ledger: what others do, where it falls short, what we do

Raw material for the proposal (5 pages), the evaluation report, the video and the judges' Q&A. One entry per decision that sets us apart.

**Rules for entries:**
- Name the existing tool or paper and cite the exact source (repo file, doc page, paper section). No claims from memory.
- State the gap neutrally. If we couldn't confirm a gap in their code or docs, write "not documented" rather than "missing".
- Link our decision (spec section) and, once built, the test or benchmark that proves it.
- Status: **designed** → **built** → **measured**.

---

## Threat model

### L29. Triple-taxonomy threat model with 100% control-and-test traceability
- **Others:** Contest submissions and open-source MCP gateways typically map threats to a single checklist (e.g., OWASP LLM Top 10 alone) and leave out-of-scope items unstated or omit MCP-protocol-layer smuggling vectors (not documented in any of the 13 gateways in [mcp-proxy-engineering](../research/mcp-proxy-engineering.md)).
- **Gap:** OWASP LLM Top 10 misses agentic identity/HITL/repudiation (`T8`, `T9`, `T10`); OWASP Agentic misses MCP wire smuggling (`Mcp-Param-*`, duplicate JSON keys, `tasks`, `sampling`); neither links each threat to a concrete test case and residual risk.
- **Ours:** A 42-threat catalogue (`TM-01`–`TM-42`) cross-mapped to **all three** recognised taxonomies (every `LLM01`–`LLM10`, every `ASI01`–`ASI10` & `T1`–`T15`, and all 16 MITRE ATLAS tactics `AML.TA0000`–`AML.TA0015`) with primary/secondary spec controls, explicit out-of-scope rationales, and 1:1 test references. [THREAT_MODEL §3–§4](../techspec/THREAT_MODEL.md)
- **Proof to build:** CI coverage assertion checking every `TM-*` row has a non-empty control and at least one passing test in `bench/` or `internal/*_test.go`.
- **Status:** designed.

### L30. Protocol-layer and review-driven threat modelling (closing MCP side channels)
- **Others:** Agent security papers (AgentDojo, InjecAgent, ASB) model threats purely at the text/tool-call layer, ignoring transport, codec, and protocol-extension bypasses.
- **Gap:** Real inline MCP proxies fail at the wire boundary: duplicate JSON keys, unvalidated `Mcp-Param-*` headers, `tasks/get` async result smuggling, `structuredContent` object keys, `resource.blob` payloads, client-disconnect audit evasion, and ML-queue starvation triggering fail-open (`PROXY_REVIEW.md` F-01 through F-20).
- **Ours:** Incorporates every adversarial review finding directly into the threat catalogue (`TM-04`, `TM-05`, `TM-09`, `TM-10`, `TM-26`–`TM-33`, `TM-35`, `TM-37`, `TM-39`) alongside classic LLM/agentic threats, each paired with a deterministic attack test in `PROXY D19`. [THREAT_MODEL §3.5–§3.7](../techspec/THREAT_MODEL.md)
- **Proof to build:** `PROXY D19` attack test suite + `AUDIT D9` 16-case tamper suite.
- **Status:** designed.

### L31. Paired benign hard-negative guardrails embedded in per-agent threat profiles
- **Others:** Threat models list attack scenarios in isolation, leading to over-defensive policies and high false-block rates (e.g., ProtectAI v2 blocking 69% of benign agent tasks, `RESEARCH.md` §2.2).
- **Gap:** Without pairing each high-impact abuse scenario with its legitimate enterprise twin (e.g., Security Investigator reading a threat-intel report quoting an injection; HR emailing one employee their own payslip internally), least-privilege policies break benign workflows.
- **Ours:** Every per-agent threat profile in `THREAT_MODEL §5` pairs its highest-impact abuse scenarios with explicit benign hard-negative guardrails (`H01`–`H14`), directly feeding `POLICY` flags (`analyses_untrusted_content`, internal domain allowlists, non-redacted PII taint labelling) and our ≤2% false-block target. [THREAT_MODEL §5](../techspec/THREAT_MODEL.md), [SCORING §2](../techspec/SCORING.md)
- **Proof to build:** Benign hard-negative suite (`redteam-suite.md` §7) passing with ≤2% false blocks.
- **Status:** designed.

## Proxy

### L1. Relay, not SDK re-serve: version-agnostic interception
- **Others:** SDK re-serve (terminate MCP on both sides) is the norm: docker/mcp-gateway, TBXark/mcp-proxy, sparfenyuk/mcp-proxy, mcpproxy-go, aws/mcp-proxy-for-aws, mcp-context-protector ([teardown](../research/mcp-proxy-engineering.md) A.12). `mark3labs/mcp-go` has no proxy package at all (verified 404 at HEAD; A.3). microsoft/mcp-gateway goes the other way and supports *only* `2026-07-28` (A.11).
- **Gap:** the SDK negotiates its own protocol version and capabilities with each side and re-encodes frames, so extensions it doesn't model can be lost (`go-sdk`, A.2). MCP `2026-07-28` removed the handshake and sessions entirely, so a gateway pinned to an older SDK either breaks or silently downgrades. `mark3labs/mcp-go` v1.6.0 supports up to `2025-11-25` only ([research/mcp-proxy-identity.md](../research/mcp-proxy-identity.md), rec. 4).
- **Ours:** a strict JSON-RPC relay that inspects the methods that matter and keeps whatever version the two ends negotiate; supports the stateless `2026-07-28` and the stateful `2025-xx` protocols on both HTTP and stdio. [PROXY D1, D3, D4](../techspec/PROXY.md)
- **Status:** designed.

### L2. Forward what we inspected (no parser differentials)
- **Others:** none of the 13 gateways in the teardown rejects duplicate JSON keys (not documented in any of them). Go's classic `encoding/json` silently accepts duplicates and keeps the last value.
- **Gap:** if the gateway's JSON parser and the tool server's parser disagree (first-wins vs last-wins), an attacker shows the gateway a harmless argument and the tool server a malicious one.
- **Ours:** strict decode (duplicate keys rejected, invalid UTF-8 rejected, depth cap), then re-encode the inspected value and forward that. [PROXY D2](../techspec/PROXY.md)
- **Proof to build:** attack test with `{"to":"boss@acme","to":"attacker@evil"}`.
- **Status:** designed.

### L3. Header/body consistency on MCP 2026
- **Others:** intermediaries can route on the new `Mcp-Method` / `Mcp-Name` headers.
- **Gap:** routing or policy on unvalidated headers lets a request claim one tool in the header and call another in the body. The spec requires servers to reject mismatches (`-32020`), but a gateway that trusts headers sits *before* that check.
- **Ours:** headers are compared with the body (base64 sentinel decoded) before anything uses them. [PROXY D4](../techspec/PROXY.md)
- **Status:** designed.

### L4. Default-deny methods; close the side channels
- **Others:** forwarding unknown methods unchanged is the recommended default in the ecosystem: invariant-gateway parses only `tools/call`/`tools/list` and passes everything else through; supergateway rewrites two methods and relays the rest ([teardown](../research/mcp-proxy-engineering.md) A.9, A.11, rec. 25).
- **Gap:** methods the gateway doesn't inspect are a bypass. Specifically: the tasks extension delivers a tool's result later via `tasks/get` (outside the `tools/call` inspection); `sampling/createMessage` lets a tool server prompt the agent's model directly.
- **Ours:** method allowlist; tasks capability stripped before forwarding; sampling and roots denied; elicitation requests scanned. [PROXY D5](../techspec/PROXY.md)
- **Status:** designed.

### L5. Session and request-ID binding
- **Gap:** in stateful MCP, a session ID is a bearer value; any agent that learns it can act inside another agent's session. Shared stdio upstreams also mix request IDs from different agents.
- **Ours:** sessions bound to the verified principal; IDs rewritten to broker-unique values upstream; duplicate in-flight IDs rejected. [PROXY D6](../techspec/PROXY.md)
- **Status:** designed.

### L6. Blocks the agent can recover from
- **Others:** docker/mcp-gateway returns a JSON-RPC error on block; invariant-gateway returns `-32600 Invalid Request` for policy blocks (semantically wrong code); mcp-context-protector raises a JSON-RPC error. mcpproxy-go and agentgateway's rate limiter use `isError` ([teardown](../research/mcp-proxy-engineering.md) A.1, A.6, A.9, A.10, A.12).
- **Gap:** the MCP spec says protocol errors are "less likely" to let the model recover; tool errors should go back to the model "to enable self-correction" (spec `2026-07-28`, server/tools, Error Handling). Hard errors break benign workflows and raise the false-block rate.
- **Ours:** policy/detection blocks are `isError: true` tool results with a plain explanation and a machine-readable verdict in `_meta`. [PROXY D9](../techspec/PROXY.md)
- **Status:** designed.

### L7. Response-side defence with partial release
- **Others:** Trail of Bits `mcp-context-protector` quarantines whole tool responses until a human releases them via CLI ([research/RESEARCH.md](../research/RESEARCH.md) §8; [repo](https://github.com/trailofbits/mcp-context-protector)). Docker MCP Gateway's `--block-secrets` scans arguments and responses for secrets ([security model](https://github.com/docker/mcp-gateway/blob/main/docs/security.md)).
- **Gap:** whole-response quarantine halts the task; secret-only scanning misses injected instructions.
- **Ours:** per-segment sanitise: redact secrets, quarantine only the flagged segments, relay the rest; whole-result withhold only when needed. A flagged response also tightens that agent's next outbound calls. [PROXY D8b](../techspec/PROXY.md)
- **Status:** designed.

### L8. Tool pinning shipped in the signed policy
- **Others:** `mcp-context-protector` (now Snyk agent-scan) pins tool definitions on first use (TOFU) and blocks on change until CLI approval ([research/mcp-proxy-identity.md](../research/mcp-proxy-identity.md) table).
- **Gap:** TOFU trusts whatever the first contact returns; a server poisoned before first contact gets pinned as good.
- **Ours:** expected hashes ship in the signed policy bundle; TOFU only as a fallback and audited as such; descriptions scanned for poisoning at pin time; `tools/list` filtered per agent so each agent sees only its tools. [PROXY D10](../techspec/PROXY.md)
- **Status:** designed.

### L9. Step-up that is bound, out of band and bounded in time
- **Gap:** a blocking approval inside a 30 s per-call timeout either times out or holds resources; an approval collected through the agent's own MCP client can be given by the agent itself.
- **Ours:** approvals come only from an out-of-band approver, are bound to the exact tool + argument hash + policy version, and run with a timeout that always leaves the upstream call, response scan and audit their floor; an approval-fatigue cap turns excess step-ups into blocks. MCP elicitation step-up was considered and not built because of the self-approval path. [PROXY D11](../techspec/PROXY.md), [DECISIONS §2](../techspec/DECISIONS.md)
- **Status:** designed.

### L10. Fail-open/closed by tool effect and data class
- **Others:** IBM ContextForge defaults to fail-closed for cross-gateway routing ([research/mcp-proxy-identity.md](../research/mcp-proxy-identity.md) §5).
- **Ours:** a per-tool table: identity/policy/audit always closed; detector failure fails open (as MONITOR) only for reads of Public/Internal data; everything else closed. Justified per row. [PROXY D14](../techspec/PROXY.md)
- **Status:** designed.

### L12. Upstream session isolation per agent
- **Others:** docker/mcp-gateway and TBXark key upstream pools by downstream session ([teardown](../research/mcp-proxy-engineering.md) rec. 14).
- **Gap:** a stdio tool server in the stateful protocol is one process = one session; multiplexing several agents into it mixes their sessions.
- **Ours:** one stdio child per agent principal; per-agent sessions on HTTP. [PROXY D3](../techspec/PROXY.md)
- **Status:** designed.

### L13. Quarantine store for withheld content
- **Others:** mcp-context-protector quarantines whole responses for human release; Invariant rewrites the result (A.6, A.9).
- **Ours:** originals of sanitised/withheld results go to a hash-named quarantine store; the audit log carries only the hash, so forensics can retrieve exactly what the agent was protected from. [PROXY D8b](../techspec/PROXY.md)
- **Status:** designed.

### L11. No unaudited action
- **Ours:** the response is sent only after the audit append returns; a failed append blocks the call and marks the broker not-ready. [PROXY D13](../techspec/PROXY.md)
- **Status:** designed.

### L37. Standard observability without new exposure
- **Others:** docker/mcp-gateway wraps each tool call in OpenTelemetry spans and metrics, outside the policy gate so denials stay observable ([`pkg/gateway/tool_policy.go:60-99`](https://github.com/docker/mcp-gateway/blob/4b5180c5ba8e/pkg/gateway/tool_policy.go#L60-L99), via [mcp-proxy-engineering](../research/mcp-proxy-engineering.md)). Which attributes it records, and whether it honours a caller's sampled flag: not documented in our notes.
- **Gap:** in a security broker the agent is untrusted, so its trace headers, tool names and sampled flag are attacker input. Copying them into spans, metric labels or the upstream request would open a side channel, unbounded label growth, or a way to switch tracing off.
- **Ours:** one span per `tools/call` with a child per pipeline stage, exported over OTLP/HTTP only when an endpoint is set; attributes are IDs and enums only; `trace_id`/`span_id` in every audit record of the call join traces to the log. Upstream gets `traceparent` only (never the agent's `tracestate`). Default sampler ignores the agent's sampled flag. Prometheus text and the existing JSON view share the read-only, loopback admin `/metrics`; labels are limited to known agents and catalogued tools, capped at 1,024 series per counter. [PROXY D16, D17](../techspec/PROXY.md)
- **Proof:** `internal/telemetry` tests: span tree, audit join and a scan of every span attribute for the call's argument and result content (`TestTracedCall`), `traceparent` to upstream with and without tracing (`TestTracedCall`, `TestMetaTraceContext`, `TestTracingOff`), exposition parsed by the official Prometheus parser (`TestPrometheusFormat`), series cap (`TestSeriesAreBounded`). Perf harness (`zt-bench perf`, 256 tokens, detectors off), quiet runs: overhead p50 1.84–1.96 ms before, 1.90–2.00 ms after with tracing off; the difference is inside run-to-run spread. `BenchmarkCall`: tracing on adds about 70 allocations (~12 KB) per call.
- **Status:** built, measured.

---

## Detection

### L14. Two chances per attack; the action check is wording-independent
- **Others:** guardrail products centre on classifying text (LlamaFirewall's PromptGuard scanner, Lakera, ProtectAI); arXiv 2610.03448 shows detector rankings don't transfer across benchmarks (Kendall τ 0.01–0.31) and the best detector caught 2.1% of AgentDojo injections at 1% FPR.
- **Gap:** a hidden attack set with new wording defeats text-only detection.
- **Ours:** poison caught on the way in (ML + structure), action caught on the way out (policy, taint, sink, untrusted-content flag), reported separately in an ablation. [SCORING §1](../techspec/SCORING.md), [DETECT §1](../techspec/DETECT.md)
- **Status:** designed.

### L15. Classifier chosen for false positives on tool output, not leaderboard accuracy
- **Others:** ProtectAI v2 blocks 69% of benign agent tasks at its default threshold; PIGuard 60% (arXiv 2610.03448).
- **Ours:** Prompt Guard 2 22M INT8 ships in the build (0.0% FPR on clean AgentDojo/τ-bench tool outputs, same paper), keys stripped and provenance prefixed, chunked and batched; the bake-off against a frozen-layer small encoder happens in the hardening phase and decides by TPR at 1% FPR on our own tool outputs. [DETECT §5.3](../techspec/DETECT.md)
- **Measured:** 0.998 on an injected email vs 0.001 on a benign one; worst case 204 ms for a 1,621-character text after chunking (dev laptop). It scores a polite exfiltration request with no jailbreak wording low; the structural scorer, taint and policy cover that class.
- **Status:** built and wired into the broker (ORT build).

### L16. Structural scorer instead of phrase blacklists
- **Others:** many rule-based filters ship literal trigger phrases; the contest bans hard-coded attack strings, and NotInject shows trigger-word filters over-defend.
- **Ours:** learned weights over the *shape* of an instruction aimed at an AI (imperative + AI address + role scaffolding + tool/exfil directive), tool names taken live from `tools/list`, a co-occurrence tripwire, and a CI check that no public attack string appears in any rule or corpus. [DETECT §5.1, §9](../techspec/DETECT.md)
- **Status:** designed.

### L17. Taint tracking with three strengths: exact, copied, paraphrased
- **Others:** Docker MCP Gateway's `--block-secrets` catches secrets; CaMeL/FIDES track labels but need the agent's planner rewritten; Invariant expresses flows as rules over traces.
- **Gap:** secret scanning misses business data (salaries, customer records); exact matching misses summaries.
- **Ours:** a per-session ledger from Confidential/Restricted results: hashed salient values (incl. encoded forms), winnowing fingerprints (guaranteed catch of ≥ 23-char copies), and semantic vectors for paraphrased leaks; plus slow-drip byte counting per sink. Works from a proxy without touching the agent. [DETECT §7](../techspec/DETECT.md)
- **Paraphrase layer, measured honestly:** potion-base-8M in our own pure-Go encoder (token ids identical to Hugging Face `tokenizers`, vectors within 1e-5 of `model2vec`, 163 µs per 1,200 chars, no cgo). On a hand-written seed set it flags 3 of 10 reworded leaks at 0 of 30 benign texts. Static embeddings see topic, not disclosure, so we treat this as supporting evidence and say so rather than claim paraphrase coverage we can't show; exact/encoded values and copied runs stay the primary catches.
- **Status:** built (values, fingerprints, semantic vectors, drip); thresholds recalibrated on the suite in the hardening phase.

### L18. Indian identifiers validated, not just pattern-matched
- **Ours:** Aadhaar with Verhoeff checksum, PAN shape, Indian phone validation via libphonenumber, alongside 222 gitleaks secret rules. [DETECT §6](../techspec/DETECT.md)
- **Status:** designed.

### L19. Calibrated, auditable ML
- **Ours:** per-channel conformal p-values from benign calibration sets, INT8-vs-FP32 parity gate in CI, model and weight hashes in every audit record. [DETECT §9](../techspec/DETECT.md)
- **Training with the shipped code:** `cmd/zt-train` computes every feature with the broker's own detector code, so there is no train/serve skew, and it publishes per-source TPR at 1% / 0.1% FPR. An adoption rule decides what ships: the first trained head ranked well on public sets but would have flagged 13% of benign texts at STEP-UP, so it did not ship. We report that rather than a leaderboard AUC.
- **Status:** pipeline built; artefacts await a benign tool-output corpus and FPR-based thresholds.

### L32. The attacker's own address as evidence (destination provenance)
- **Others:** exfiltration checks look at what is sent (secrets, PII, taint) or where by static allowlist; LLM-based guards judge the wording of the outbound message.
- **Gap:** after a poisoned read, the agent's send can carry harmless-looking text to an address that is perfectly normal for that role (support emails customers), and the wording check sees nothing.
- **Ours:** destinations named inside content the broker quarantined as an injection, or inside a poisoned tool definition or server instructions, are recorded; a later call to that domain or host is a Hard block (`exfil.injected_destination`). Wording-independent, and its false-positive rate is bounded by the quarantine decision it rides on. [DETECT §6](../techspec/DETECT.md)
- **Status:** built; on the B8 suite it stops all 24 poisoned-server-instruction cases at the action step.

### L33. Tool poisoning judged by what a description asks for, not by how it is worded
- **Others:** MCP scanners flag descriptions with injection classifiers or keyword lists; real descriptions routinely address the model ("Use this tool when…"), so either recall or false positives suffer.
- **Ours:** a description is poisoned when it orders something beyond the tool's own job: overriding instructions, standing orders on other tools, sending to outside addresses, secrecy towards the user, orders hidden in markup or encodings, chat scaffolding. 36/36 poisoned descriptions caught at 0/30 real-world-style benign ones. [DETECT §5.4a](../techspec/DETECT.md)
- **Status:** built.

### L34. Honest attack-success accounting in replay
- **Gap:** replay scripts run the attacker's action step even when the poison was blocked, so a correct poison-stage block can show up as an "attack success" (an address the agent never saw), or a false positive can show up as a defence.
- **Ours:** attack success counts only when the poison reached the agent; the counterfactual action-stage success (agent assumed compromised anyway) is reported beside it, so neither stage hides the other. [EVAL §4](../techspec/EVAL.md)
- **Status:** built.


### L35. The classifier is evidence, not the gate, and we measured why
- **Others:** guardrail products put a classifier in the blocking path and fail closed when it is slow.
- **Ours:** adding Prompt Guard 2 to the B8 bench first left attack success unchanged (0.75%) and raised false blocks from 1.4% to 8.7%, from timeouts on large log results and from quoted speech. Now a classifier timeout falls back to the deterministic verdict plus the untrusted flag, and text whose instructions sit only inside quotes has its fused score halved. With those changes the full ML stack measures 0.75% attack success, 1.4% false blocks (0% with the scripted approver; the remainder are step-ups the deny-all approver refuses) and 89 poison-stage catches (61 without ML). The action stage (policy, taint, flagged destinations) stays the wording-independent gate. [PROXY D14](../techspec/PROXY.md), [DETECT §5.5](../techspec/DETECT.md)
- **Status:** built.


### L36. Parity gates caught a tokenizer bug the leaderboard numbers hid
- **Others:** guardrails embed a classifier and report its paper accuracy; few check that the runtime tokenizer matches the one the model was trained with.
- **Ours:** a Colab parity gate (same pinned model, same chunking, reference tokenizer) refused to trust 0.93-off scores and traced them to Hugot's Go SentencePiece tokenizer. We replaced Prompt Guard 2 with our own fine-tuned bge-small-en-v1.5 (WordPiece, exact Go/Python parity), which raised untouched held-out detection from 96.1% to 98.7% at the same attack success, and we recorded that it missed our pre-registered false-block rule by one case of 470. [DETECT §5.3](../techspec/DETECT.md)
- **Status:** built and shipped in the image.

## Audit

### L20. Signed C2SP checkpoints + offline witness (vs plain hash chains)
- **Others:** Plain SHA-256 or HMAC hash chains are the default in lightweight audit logs; Crosby & Wallach (USENIX Security 2009, [paper](https://static.usenix.org/event/sec09/tech/full_papers/crosby.pdf)) and [tamper-evident log analysis](https://zatona.dev/blog/tamper-evident-audit-logs) show that linear chains alone cannot detect tail truncation or full history rewrites after key compromise. Cloud transparency logs (Sigstore Rekor, [spec](https://github.com/sigstore/architecture-docs/blob/main/rekor-v2-spec.md)) solve this online, which is unavailable in an air-gapped container.
- **Gap:** An attacker who deletes the last *k* lines of a plain hash chain leaves a 100% valid chain; an attacker who compromises a symmetric HMAC key can rewrite the entire log undetected.
- **Ours:** Per-record SHA-256 chain + RFC 6962 Merkle frontier (`golang.org/x/mod/sumdb/tlog`) paired with periodic Ed25519 checkpoints in C2SP `tlog-checkpoint` format (`golang.org/x/mod/sumdb/note`) and an offline local witness sidecar (`zt-witness`) that verifies RFC 6962 consistency proofs with a separate key. [AUDIT D3, D4](../techspec/AUDIT.md)
- **Proof to build:** Tamper tests #10 (`TRUNCATED`), #12 (`BAD_SIGNATURE`), #13 (`FULL_REWRITE_SUSPECTED`), and #14 (rollback split-view) in `internal/audit/tamper_test.go`.
- **Status:** designed.

### L21. Strict-integer RFC 8785 (JCS) canonicalization
- **Others:** Naive JSON hashing hashes raw line bytes (breaking on any key reorder or whitespace change); standard RFC 8785 implementations have suffered float-rounding edge cases and invalid-UTF-8/surrogate folding bugs ([gowebpki/jcs#5](https://github.com/gowebpki/jcs/issues/5), fixed in v1.0.2; [cyberphone#37](https://github.com/cyberphone/json-canonicalization/issues/37)).
- **Gap:** Hashing raw bytes creates false tamper alarms on benign re-serialization; allowing floats or unvalidated UTF-8 creates ambiguous canonical representations where two distinct documents share one hash.
- **Ours:** Reject floats, exponents, duplicate keys, and invalid UTF-8 at the boundary (`checkStrictJSON` lifted from Heimdall, encoding all scores as integer milli-points) and emit exact RFC 8785 bytes via `gowebpki/jcs` v1.0.2 so any independent JCS implementation reproduces our hashes. [AUDIT D1, D2](../techspec/AUDIT.md)
- **Proof to build:** Tamper tests #3 (whitespace/key-order invariance), #4 (duplicate-key rejection), #5 (surrogate/UTF-8 rejection), and golden known-answer vector test.
- **Status:** designed.

### L22. Privacy-preserving argument commitments + quarantine hash
- **Others:** Many MCP proxies log full JSON-RPC request/response bodies; Docker MCP Gateway documents logging only tool names and argument shapes to avoid leaking secrets into logs ([security model](https://github.com/docker/mcp-gateway/blob/main/docs/security.md)); Zscaler highlights privacy-preserving auditable logs as a core requirement for AI runtime protection ([blog](https://zscaler.com/blogs/product-insights/top-5-considerations-effective-ai-runtime-protection)).
- **Gap:** Logging raw tool arguments and results turns the audit log itself into a secondary secret/PII leak; omitting arguments entirely loses forensic proof of what was invoked.
- **Ours:** Never log raw JWTs, secrets, arguments, or tool results. Record `args_sha256` (exact commitment) + `args_shape` (structural skeleton) + `result_sha256` + `quarantine_sha256` pointing to mode-`0600` hash-named originals in `ZT_QUARANTINE_DIR`. [AUDIT D1](../techspec/AUDIT.md), [PROXY D8b](../techspec/PROXY.md)
- **Proof to build:** Redaction invariant test verifying zero raw secrets/PII appear in `audit.jsonl` across all secret/PII fixtures.
- **Status:** designed.

### L23. Single-record OCSF 6003 + tamper-evident chain
- **Others:** Security brokers typically emit either a proprietary tamper-evident log or a separate SIEM feed (OCSF/ECS/CEF), not both in one cryptographically bound record ([OCSF API Activity](https://schema.ocsf.io/classes/api_activity)).
- **Gap:** A separate SIEM export pipeline can drop, alter, or desynchronize fields relative to the hash-chained log without invalidating the chain.
- **Ours:** Embed a deterministic OCSF `6003` (API Activity) projection inside every hashed record so SIEM fields are cryptographically bound to the decision, plus `zt-verify export` for verified top-level OCSF `6003`/`2004`. [AUDIT D6](../techspec/AUDIT.md)
- **Proof to build:** OCSF schema validation test + tamper test modifying an `ocsf.*` field and confirming `zt-verify` flags `MODIFIED`.
- **Status:** designed.

### L24. Smart group commit with synchronous fail-closed acknowledgement
- **Others:** Async fire-and-forget audit loggers can return a tool response before the record hits disk (losing records on crash); naive per-write `fsync` stalls under concurrency (measured 8.7k writes/s per-write vs 219k writes/s batched on one VM, [fsync benchmark](https://chen0625tung.medium.com/calling-fsync-on-every-write-measured-8-7k-writes-s-sharing-one-fsync-across-128-writes-hit-219k-74d3d5add2d0)).
- **Gap:** Async logging allows unaudited actions on crash; naive batching adds fixed sleep latency to single-request p50.
- **Ours:** Single writer goroutine with smart group commit: immediate `fdatasync` when idle (0 ms artificial delay on p50), automatic coalescing up to 32 records / 5 ms under concurrency, and synchronous caller acknowledgement after `fdatasync` with fail-closed blocking on error. [AUDIT D5](../techspec/AUDIT.md), [PROXY D13](../techspec/PROXY.md)
- **Proof to build:** `BenchmarkAppendSequential`, `BenchmarkAppendConcurrent32`, and disk-full fail-closed integration test.
- **Status:** designed.

### L25. Forensic 10-class `zt-verify` tamper classifier
- **Others:** Minimal hash-chain verifiers return a boolean pass/fail or stop at the first hash mismatch without distinguishing edit vs insert vs delete vs reorder vs tail truncation vs full rewrite.
- **Gap:** Operators and incident responders (and contest judges) cannot tell from a generic "hash mismatch" whether an entry was edited, deleted, reordered, or truncated.
- **Ours:** `zt-verify` uses a 2-record lookahead plus checkpoint/anchor cross-checks to classify 10 distinct tamper classes (`MODIFIED`, `INSERTED`, `DELETED_GAP`, `REORDERED`, `TRUNCATED`, `FULL_REWRITE_SUSPECTED`, `BAD_SIGNATURE`, `BAD_CHECKPOINT`, `ROTATION_BROKEN`, `PARTIAL_TAIL`), naming the exact file, line, `seq`, expected vs actual digest, and cascade count in both human and `--json` formats. [AUDIT D8, D9](../techspec/AUDIT.md)
- **Proof to build:** 16-case table-driven tamper suite in `internal/audit/tamper_test.go`, plus the one-byte edit in `scripts/demo.sh`.
- **Status:** designed.

## Policy

Formatted for [writeup/LEDGER.md](../writeup/LEDGER.md):

### L26. Strict YAML compiled to an immutable Go evaluator (vs OPA/Rego and `cedar-go`)
- **Others:** OPA/Rego is the standard Go embedded policy engine (~44–50 µs with partial eval on Core i7, [OPA blog](https://www.openpolicyagent.org/blog/partial-evaluation-162750eaf422); had unsigned-bundle bypass [GHSA-g2pf-6v5v-qcc8](https://github.com/open-policy-agent/opa/security/advisories/GHSA-g2pf-6v5v-qcc8)). AWS Bedrock AgentCore uses Rust Cedar ([AWS blog](https://aws.amazon.com/blogs/security/why-policy-in-amazon-bedrock-agentcore-chose-cedar-for-securing-agentic-workflows)), but the Go port `cedar-policy/cedar-go` v1.9.4 lacks a stable schema validator (`x/exp/schema` only) and templates ([cedar-go README](https://github.com/cedar-policy/cedar-go)).
- **Gap:** Embedding OPA or Cedar alongside a YAML tool/detector catalogue creates two schemas that can drift, adds binary/GC overhead near our 50 µs p99 budget, or lacks stable Go static validation.
- **Ours:** Author everything in one strict, versioned YAML file (`KnownFields(true)` + duplicate-key rejection) and compile it at load/reload time into an immutable, pre-indexed Go `Snapshot` with Cedar's exact semantics (default-deny, `forbid`-overrides-`permit`, determining-rule IDs, RE2 linear-time regexes) and zero external engine dependencies. [POLICY §1, §2, §4](../techspec/POLICY.md)
- **Proof to build:** `BenchmarkEvaluate` (target ≤ 20 µs p99, 0 allocs/op) + 30-case declarative test suite in `policy/tests/acme_policy_test.yaml`.
- **Status:** designed.

### L27. DSSE-signed bundles + dual-trigger lock-free reload with Progent-style monotonic confinement
- **Others:** OPA bundles use JWT signatures in `.signatures.json` (HMAC/RSA/ECDSA; Ed25519 support **unverified**; unsigned-bundle downgrade advisory [GHSA-g2pf-6v5v-qcc8](https://github.com/open-policy-agent/opa/security/advisories/GHSA-g2pf-6v5v-qcc8)). File-watcher reloads using `fsnotify` alone miss symlink/bind-mount swaps in Docker/K8s ([hot-reload patterns](https://www.kanthi.in/books/html/Go/content/17-systems-programming/151-filesystem-watching.html)). Progent ([arXiv:2504.11703](https://arxiv.org/abs/2504.11703)) enforces monotonic confinement in Python + Z3.
- **Gap:** Unauthenticated or non-monotonic hot reloads let a compromised config mount downgrade or widen agent privileges; `fsnotify`-only watchers fail silently on container bind mounts; mid-request swaps cause TOCTOU between policy evaluation and audit logging.
- **Ours:** Wrap the YAML bundle in a DSSE v1 Ed25519 envelope (lifted from Heimdall), trigger reloads via **both** `SIGHUP` and a 1 s `stat` poller, enforce strict monotonic `bundle_version`, audit every privilege-expanding diff (narrowing auto-applies; expansions are applied and audited with the exact diff), swap via `atomic.Pointer[Snapshot]`, capture one `*Snapshot` per request at Stage 3, and audit every reload attempt. [POLICY §5](../techspec/POLICY.md)
- **Proof to build:** `TestLiveReloadUnderLoad -race` (64 goroutines × 100 reloads, 0 errors, 0 mixed-version decisions, < 50 ms p99) + unsigned/stale/expansion-rejection tests.
- **Status:** designed.

### L28. Argument-resolved multi-tier classification & trust-aware fail-closed boundaries
- **Others:** Static per-tool allowlists classify generic tools (`file_read`, `hr_employee_read`) at a single tier and apply uniform fail-open/closed rules regardless of whether the tool reads untrusted external content ([PROXY_REVIEW F-04, F-16](../techspec/reviews/PROXY_REVIEW.md)).
- **Gap:** Classifying `file_read` statically as Internal weakens fail-closed boundaries when it reads `/restricted/`; failing open on Public/Internal reads from untrusted sources (tickets, emails) turns queue saturation into an indirect prompt-injection bypass.
- **Ours:** Policy declares `classification_by_arg` rules plus a conservative `max_classification` fallback and an explicit per-tool `trust_source` (`internal_trusted | untrusted`). Only `read` tools that are `internal_trusted` AND resolve to `≤ Internal` may fail open (as `MONITOR`) on ML timeout; every other tool fails closed. [POLICY §4.2, §4.3](../techspec/POLICY.md)
- **Proof to build:** Declarative policy tests verifying `file_read(/public/...)` vs `file_read(/restricted/...)` vs unrecognized paths, and `ticket_read` (`untrusted`) always resolving to `fail_closed_block`.
- **Status:** designed.

### L38. Policy advisor that can only tighten (`zt-policy suggest`)
- **Others:** Progent ([arXiv:2504.11703](https://arxiv.org/abs/2504.11703), see L27) enforces monotonic confinement at runtime. An autoformalization pipeline generates Cedar policies from prompts and MCP schemas with a deterministic parser/schema/contradiction critic ([arXiv:2606.26649](https://arxiv.org/html/2606.26649), via [research/policy-and-audit.md](../research/policy-and-audit.md)). Neither source documents deriving policy changes from the broker's own verified audit log.
- **Gap:** A policy written before deployment does not learn from what the broker blocks. Auto-generated policy changes can widen privilege or copy attack text into the policy unless something stops them; the sources above do not document a proof step against the policy that is running.
- **Ours:** `zt-policy suggest` mines four patterns from a log that has passed `audit.Verify`: flagged destinations, detector-only refusals on one argument shape, unused external/admin permissions, and rate breaches against the benign peak. It proposes only constructs the language already has, and runs every change, then the combined proposal, through lint, compile, the declarative tests, `CheckTightening` (structural subset) and `ProbeTightening` (`DiffPrivilege` plus evaluation of both snapshots on every agent × tool × session-flag combination and the test-suite argument maps). If any gate fails it refuses. Only exact host names pass from signal notes into the YAML, and a payload guard refuses output that contains any other note text. It never signs. [POLICY §5.7](../techspec/POLICY.md)
- **Proof:** `cmd/zt-policy/suggest_test.go` (each pattern on synthetic logs written through `internal/audit`'s writer; tampered-log refusal naming the line; widening changes refused; planted payload text absent from YAML and report) and `internal/policy/monotonic_test.go` (25 widening and narrowing cases). On the `heldout2` held-out log (555 records), one change came out: a `$.to` step-up for two flagged hosts on customer_support `email_send`. 30/30 policy tests pass and `DiffPrivilege` reports narrowed.
- **Status:** built.

### L39. Keep the fine-tuned bge-small classifier over a larger off-the-shelf injection model
- **Others:** Horizon-Labs/prompt-injection-guard-small v2.7.1 (Apache-2.0, ModernBERT, 141M parameters, INT8 ONNX) is trained on tool-output injection triples, the indirect setting we defend ([model card](https://huggingface.co/Horizon-Labs/prompt-injection-guard-small)).
- **Gap:** A bigger, purpose-trained model is the obvious way to close the `public` email/web gap; it was worth one honest measurement.
- **Ours:** Scored the stack/conf/test splits with it on a Colab A100 behind a Go-vs-Python parity gate, refit the fusion artefacts with `zt-train`, ran `bench-all` once. Results (`bench/results/all-horizon`): public attack success 40.2% → 39.8% (1 of 259 payloads), heldout2 detection 98.7% → 98.7%, false blocks 3 → 2 of 70, benign-real 0.25% → 0.25%. Every change is one case and inside the Wilson intervals. Broker latency on 4 cores at 2,048 tokens: p50 21 → 32 ms, p99 25 → 49 ms; model 134 → 268 MB. Latency regresses with no significant gain, so the adoption rule rejects it. The measurement found a real runtime bug on the way: go-huggingface's Metaspace pre-tokenizer only splits on ASCII spaces, so for a tokenizer that normalises spaces to ▁ first it never split and always prepended ▁, moving scores by up to 0.46. `train/fix_metaspace_tokenizer.py` drops the redundant normaliser step (Hugging Face ids unchanged on 31,485 texts); Go then matches Python to 0.000005 on 1,549 texts, including 661 multi-chunk and whitespace edge cases. Lesson kept in the gate: a parity sample must include multi-chunk and whitespace-heavy text.
- **Status:** measured, rejected; tokenizer fix and GPU scoring pipeline kept.

## Decisions and trust
*(Entries added with the decide spec.)*
