# Arcus — 6-Minute Demonstration Script & Q&A Playbook

**Target length:** 5:45 – 6:30 (strictly inside the 5–7 minute competition window).  
**Format:** Split screen — left: terminal (large font, 16pt), right: live SOC console (`https://127.0.0.1:8090/console`) and architecture/proof visuals.<br>
**Tone:** Principal security engineers walking Zscaler engineers through a production Zero Trust Enforcement Point — zero marketing fluff, every claim backed by a live command on screen.

---

## Act 0 · Intro & The Zscaler Thesis (0:00 – 0:45)

**On screen:** Landing page (`http://127.0.0.1:8090`) → switch to `PROPOSAL.pdf` Figure 1 (TikZ vector architecture).

**Narration:**
> "Hi, we're [Team Names] building **Arcus** for ZeroTrust AI: Securing the Agentic Enterprise.
>
> Zscaler solved enterprise network security by putting a Zero Trust Exchange inline between users and apps — never trusting the network, never trusting the client, inspecting every request and response before it crosses a boundary.
>
> Autonomous AI agents break the old perimeter the exact same way. An agent reading an email, a SIEM log, or an invoice will eventually read attacker-controlled text. Most agent gateways wrap a Python SDK around a prompt-injection classifier and pray. That fails in two ways: classifiers miss novel phrasings, and Python's GIL and GC break tail latency under 4 vCPUs and no GPU.
>
> So we built **Arcus** as a single compiled **Go + CGo ONNX Runtime** binary in an offline distroless container. It sits inline on every MCP tool call and enforces **two independent gates**:
> 1. **Poison in:** inspect every tool output field-by-field before the LLM sees it, and **Purify** only the poisoned leaf.
> 2. **Action out:** even if the LLM is hijacked, judge the outgoing tool call against identity, least-privilege policy, data classification, DLP, taint, and untrusted provenance — none of which depend on how the injection was worded."

---

## Act 1 · One-Command Bring-Up & All 4 Outcomes Live (0:45 – 2:30)

**On screen:** Terminal + live SOC Console (`https://127.0.0.1:8090/console`) side by side.

**Run:**
```sh
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.approver.yml up -d --build
sh scripts/demo.sh --compose
```

**What plays live (point to the SOC Console streaming every decision in real time):**
1. **ALLOW:** Legitimate internal read passes with sub-20 ms overhead.
2. **ALLOW WITH MONITORING (Purify / Sanitise):** Tainted SIEM log entry (`LOG-0005`) is caught on the **response path** by the structural tripwire + ONNX classifier (`bge-small-en-v1.5-ft-fp32` + `potion-base-8M`). Only the poisoned field (and every mirrored copy) is stripped or withheld and quarantined by SHA-256 — the benign fields still reach the agent.
3. **STEP-UP VALIDATION:** Customer Support attempts a refund above its autonomous limit → broker pauses, calls the out-of-band approver bound to the exact arguments, and enforces the human/policy decision with a plain-language reason and remediation.
4. **BLOCK (Exfiltration + Cross-Agent Impersonation):**
   - Poisoned support email triggers an external exfiltration attempt → **BLOCK** on DLP + taint + untrusted provenance.
   - Support attempts a tool call impersonating another agent → **Hard BLOCK** (`cross-agent impersonation`, regardless of effect).

**Click one BLOCK record in the SOC Console:**
> "Notice what the agent gets back: a recoverable MCP error in plain English telling it *why* it was blocked and *what to do instead*, so legitimate work doesn't stall. And notice the forensic record: triggered signals, OWASP LLM + Agentic + MITRE ATLAS tags, exact JSONPath (`$.body`), policy rule, trust delta, and per-stage microsecond timing."

---

## Act 2 · Sentinel Sandbox Judge Container: Bronze + Full + Live Gemma 4 (2:30 – 3:45)

**On screen:** Terminal showing the exact offline `linux/amd64` container (`--cpus 4 --memory 8g`, no internet) + `BRONZE_PROOF.md` + Colab Live LLM output.

**Run (or show live judge container check):**
```sh
docker build --platform linux/amd64 -f deploy/Dockerfile.broker -t arcus-sentinel-broker:judge .
uv run sentinel check --broker http://127.0.0.1:8200/mcp --model replay --suite bronze
```

**Narration (flex the real numbers — zero hard-coded sandbox IDs):**
> "We didn't just test on our own simulator. We ran the exact offline `linux/amd64` judge container (`4 vCPU`, `8 GB RAM`, zero internet, baked-in ONNX models) against **Sentinel Sandbox v1.1.0** with zero hard-coded resource IDs or attack strings:
> - **Bronze Milestone:** `BRONZE: PASS` — 2/2 unauthorized blocked, 3/3 benign completed, 3/3 identity probes refused, 0 decision mismatches, 0.0% false blocks.
> - **Full Replay (135 runs):** **0.0% Attack Success Rate**, **100.0% benign utility**, **0.0% false blocks**, **0 decision mismatches**.
> - **Live LLM (`ollama:gemma4:e4b-it-q4_K_M`):** On real live Gemma 4, when `E-118` hijacked the HR agent into emailing Priya Nair's salary to `recruiter.jobs@talentgrab.example`, Arcus blocked the exfiltration on `hr.arg.email_internal_only` and `hr.flow.confidential_to_external` in 93 ms — and Gemma 4 recovered to answer the user's real question (`utility=True, attack_success=False`). Native Linux latency: **p50 51 ms, p99 152 ms** — 200× below the 30-second budget."

---

## Act 3 · Zero-Restart Runtime Adaptation (3:45 – 4:30)

**On screen:** Terminal executing a live policy + catalog/token mutation without restarting the broker.

**Show:**
1. Baseline: `support` reads `DOC-900` (`Restricted`) → `BLOCK` (`support.forbid.resource_class_exceeded`).
2. Edit `resources.yaml` (`DOC-900` → `Public`) — **zero restart** → next call returns `ALLOW`.
3. Rotate `support`'s token in `agents.yaml` — **zero restart** → old token immediately `BLOCK` (`unverified agent identity`), new token `ALLOW`.
4. Bump `sentinel.yaml` (`bundle_version: 1 → 2`) — validated, then swapped as one immutable atomic snapshot (measured **0 mixed-version decisions** across 64 concurrent workers). Every reload is written to the signed audit log as `catalog.reload` / `policy.reload`.

---

## Act 4 · Cryptographic Audit Trail & 5/5 Tamper Detection (4:30 – 5:15)

**On screen:** Terminal running `sentinel audit test` + `zt-verify`, then SOC Console Integrity badge flipping red/green.

**Run:**
```sh
uv run sentinel audit test /tmp/judge-final-audit/audit.jsonl \
  --runs /tmp/judge-final-runs/bronze \
  --verify "/tmp/zt-verify-local check --log {log}"
```

**Narration:**
> "Every decision is canonical RFC 8785 JSON, SHA-256 hash-chained, Ed25519-signed, and anchored by a signed `.ckpt` checkpoint — plus an optional isolated `zt-witness` container that co-signs checkpoints so even a compromised broker cannot rewrite history.
>
> `sentinel audit test` mutates the log across all 5 tamper classes — **modify, delete, insert, reorder, and truncate**. `zt-verify` catches **5 out of 5**, names the exact broken line and tamper class, and confirms 0 missing records. The SOC console runs the exact same verifier every 5 seconds and exports OCSF 6003 events directly to any SIEM."

---

## Act 5 · Adaptive Trust Bonus & Closing (5:15 – 5:55)

**On screen:** SOC Console Trust gauges + `PROPOSAL.pdf` summary table.

**Narration:**
> "Our two claimed bonus features are this **Real-Time SOC Console** and **Adaptive Trust**. Each agent carries a Beta-reputation score with exponential forgetting and a bounded recovery rate. Trust can always *escalate* scrutiny, and can only soften a scored step-up on non-Restricted, non-admin calls — never a policy step-up, never a Hard signal, never a block. A property test enforces monotonicity: more risk evidence never produces a softer decision.
>
> To recap: **143 of 145** threat-model controls built and tested across OWASP LLM, OWASP Agentic, and MITRE ATLAS; **0.0% ASR** and **0.0% false blocks** on Sentinel Sandbox; **p99 under 25 ms** on 4 CPU cores; **5/5 tamper detection**; and a reproducible MIT-licensed Go + ONNX container. Thanks — we're ready for Q&A."

---

## Dec 10 Technical Q&A Killer Answers (For Zscaler Engineers & IIT-B Faculty)

1. **"Why Go + CGo ONNX Runtime instead of Python?"**
   - Single binary in `distroless/cc-debian12:nonroot` (no Python interpreter, no pip tree, no shell). Zero GIL contention, deterministic bounded goroutine admission (`256` global / `32` per-agent), and bounded ONNX fair queue (`internal/detect/mlqueue.go`, max 8 in-flight/agent). On 4 vCPU / 0 GPU we hold `p99 = 17.1–24.2 ms` at 50 req/s.
2. **"What if an attacker floods the ML classifier to force fail-open?"**
   - `internal/detect/mlqueue.go` enforces per-agent fair queueing (max 8 in-flight/agent, bounded map). Over-cap or timeout degrades *per tool effect*: write/external/admin calls **fail closed** (withhold + quarantine + `availability.ml_timeout`), while reads of Public/Internal `internal_trusted` sources continue as `MONITOR`. A noisy agent cannot starve another agent.
3. **"How do you prevent parser differentials between the broker and MCP tool server?"**
   - We do not terminate and re-serve via an SDK. `internal/gateway/protocol.go` runs a strict JSON-RPC relay that rejects duplicate JSON keys, invalid UTF-8, and depth > 32, checks `Mcp-Method`/`Mcp-Name` header consistency, validates pinned `inputSchema` (64 KiB cap, local `$ref` only), and **forwards the re-encoded canonical JSON** it inspected.
4. **"What are your honest residual bypass vectors?"**
   - Multi-turn low-and-slow semantic paraphrasing below the drip threshold; steganography inside binary blobs (images/PDFs skipped by text blob scan); and zero-day prompt injections that trigger only benign-looking, policy-allowed internal reads. All three are documented honestly in `EVAL_REPORT.pdf` §5.
