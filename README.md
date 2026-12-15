<h1 align="center">
  <a href="#how-it-works">
    <img alt="Arcus" src="assets/logo-light.svg#gh-light-mode-only" width="260">
    <img alt="Arcus" src="assets/logo-dark.svg#gh-dark-mode-only" width="260">
  </a>
  <br>
  The inline Zero-Trust security gateway for enterprise AI agents.
</h1>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-18181b?style=flat&amp;labelColor=3f3f46" alt="License: MIT"></a>
  <a href="go.mod"><img src="https://img.shields.io/badge/Go-1.27%20%2B%20CGo%20ONNX-00ADD8?style=flat&amp;logo=go&amp;logoColor=white&amp;labelColor=3f3f46" alt="Go 1.27 + CGo ONNX"></a>
  <a href="#how-it-works"><img src="https://img.shields.io/badge/MCP-Inline%20Gateway-18181b?style=flat&amp;labelColor=3f3f46" alt="MCP Inline Gateway"></a>
  <a href="techspec/THREAT_MODEL.md"><img src="https://img.shields.io/badge/Controls-143%20%2F%20145-16a34a?style=flat&amp;labelColor=3f3f46" alt="Controls: 143 / 145"></a>
  <a href="writeup/BRONZE_PROOF.md"><img src="https://img.shields.io/badge/Bronze%20Gate-PASS-16a34a?style=flat&amp;labelColor=3f3f46" alt="Bronze Gate: PASS"></a>
  <a href="writeup/EVAL_REPORT.pdf"><img src="https://img.shields.io/badge/Attack%20Success-0.0%25-16a34a?style=flat&amp;labelColor=3f3f46" alt="Attack Success: 0.0%"></a>
</p>

**Secure enterprise AI agents without trusting the model to police itself.** Arcus is a single static Go + CGo ONNX gateway that sits inline between AI agents and Model Context Protocol (MCP) tool servers, inspecting every call in both directions through two independent gates — stopping indirect prompt injection, data exfiltration, privilege escalation, and tool supply-chain rug pulls in milliseconds on CPU-only infrastructure.

> [!TIP]
> **Quick links:** [Demo Video](#demo) · [Live AWS Scale Demo](#aws-live-demo) · [How It Works](#how-it-works) · [Benchmarks](#benchmarks) · [Bonus Capabilities](#bonus-capabilities) · [Quickstart](#quickstart) · [Submission Package](submission/README.md)

<br>

<a id="how-it-works"></a>

## Two independent gates. Zero blind trust.

![Arcus architecture: deterministic gateway workflow separated from the CPU ONNX ML detection engine](writeup/arcus-arch.png)

[Editable draw.io source](writeup/arcus-arch.drawio)

Every MCP `tools/call` traverses **two independent enforcement gates** inside an offline, read-only distroless container (zero outbound internet egress):

| Gate | Direction | What It Stops & Enforces |
|---|---|---|
| **Gate 1 — Inbound Poison Filter** | Tool Response → Agent | Scans untrusted tool outputs (emails, tickets, logs, blobs ≤ 256 KiB) with deterministic structural rules, pure-Go semantic embeddings (`potion-base-8M`), and a fair-queued local ONNX classifier (`bge-small-en-v1.5`). Strips hidden prompt-injection payloads and quarantines originals by SHA-256 hash *before* the LLM ever reads them. |
| **Gate 2 — Outbound Action Gate** | Agent → Tool Server | Verifies offline JWT/JWKS identity (`HTTP 401` on forged tokens), validates strict canonical JSON-RPC & pinned tool schemas, evaluates atomic least-privilege policy (`policy/acme.yaml`), and checks 222+ DLP rules, session taint, untrusted destination provenance, and cross-agent impersonation. |
| **Evidence & Telemetry Plane** | Asynchronous / Sync Flush | Writes canonical RFC 8785 JSONL with hashed arguments (`fdatasync` before reply), links records in a SHA-256 chain co-signed by an isolated `zt-witness` Ed25519 sidecar, and streams live **OpenTelemetry** traces, **Prometheus** `/metrics`, and **OCSF** (`6003` / `2004`) security events. |

Every call receives one of four explicit verdicts — **`ALLOW`**, **`ALLOW_WITH_MONITORING`**, **`STEP_UP_VALIDATION`** (Ed25519-signed, field-bound, single-use human approval receipts over mTLS in normal mode; unsigned boolean approver schema when running against the organizer-provided Sentinel Sandbox contract), or **`BLOCK`** (recoverable plain-English explanation + remediation returned to the agent so benign work self-corrects).

> [!NOTE]
> **Scope note:** The [Sentinel Sandbox](ISSUES.md#c-sentinel-sandbox--organizer-provided-constraints--observations-snt-) harness used by `sentinel check` is organizer-provided (Python v1.1.0); Arcus implements a Go broker adapter for its wire contract (`cmd/broker/sentinel.go`, `internal/sandbox/`) alongside Arcus's full zero-trust production/compose deployment (`deploy/docker-compose.yml`, enforced with `ZT_STRICT_MODE=true`, mTLS, split key volumes, and segmented networks).

<br>

<a id="demo"></a>

## Demo video & live SOC console

<p align="center">
  <a href="submission/demo/arcus-demo.mp4">
    <img src="assets/soc-overview.png" width="100%" alt="Arcus Real-Time SOC Console showing live decision stream, policy Sankey flow, forensic decision drawer, agent trust posture, and continuous audit chain verification.">
  </a>
</p>

> **Watch the full walkthrough (5 min 40 s · 1080p):** [`submission/demo/arcus-demo.mp4`](submission/demo/arcus-demo.mp4) · Captions: [`submission/demo/arcus-demo.srt`](submission/demo/arcus-demo.srt)
>
> Covers the Problem → Two-Gate Architecture → Live enforcement of all four outcomes (`Allow`, `Allow With Monitoring`, `Step-Up Validation`, `Block` + `HTTP 401`) → Go + CGo ONNX architecture decisions → Bronze & 270-run benchmarks → Tool schema pinning & atomic hot reload → Tamper-evident audit chain → Real-Time SOC Console & Closed-Loop Adaptive Trust.

<br>

<a id="aws-live-demo"></a>

### Live AWS Multi-MCP Scale Demo (20 Parallel AI Agents + 50-Agent Fleet)

Deployed live on AWS EC2 (`c7i.2xlarge`, `ap-southeast-2`) with Caddy Let's Encrypt HTTPS, strict mTLS + RFC 8705 `cnf`-bound JWTs across two upstream MCP servers (`/mcp/core` and `/mcp/hr`), and the live-session SOC console (`0 → N` real-time SSE view without mutating the audit chain). See [`deploy/AWS_DEPLOYMENT.md`](deploy/AWS_DEPLOYMENT.md) for the exact AWS playbook.

<p align="center">
  <a href="assets/aws-live/arcus-aws-live-demo.mp4">
    <img src="assets/aws-live/live-20-plus-50-overview.png" width="100%" alt="Live AWS SOC Console after 20 parallel Gemini 4 Hydrogen agents and a 50-agent concurrent fleet: 135 calls decided, 74 blocked, 16 poisoned payloads contained, 94 threat signals across 6 families.">
  </a>
</p>

> **Watch the trimmed live AWS capture (67 s · 30 fps H.264):** [`assets/aws-live/arcus-aws-live-demo.mp4`](assets/aws-live/arcus-aws-live-demo.mp4)
>
> Starts from a clean live-session `0` baseline → streams **20 parallel autonomous AI agents** (`finance`, `hr`, `customer_support`, `cloud_ops`, `security_investigator`, and unauthenticated red-team probes) plus a **50-agent concurrent multi-role burst** (`100` live mTLS calls in `4.63 s`, `0` errors, `0` HTTP 429s) → finishes with a full 6-tab SOC walkthrough and `zt-verify check` proof (`171 / 171` hash-chained records · `28` Ed25519 witness checkpoints verified).

<table>
  <tr>
    <td width="50%" align="center">
      <a href="assets/aws-live/live-session-zero.png"><img src="assets/aws-live/live-session-zero.png" alt="Live session baseline at 0 calls with intact audit chain"></a><br>
      <sub><b>1. Clean Live-Session Baseline (<code>0</code> calls)</b> — real-time session window starting from head <code>#32</code> with the underlying chain untouched.</sub>
    </td>
    <td width="50%" align="center">
      <a href="assets/aws-live/hydrogen-20-agents.png"><img src="assets/aws-live/hydrogen-20-agents.png" alt="20 parallel autonomous Gemini 4 Hydrogen agents executing live against the AWS Arcus broker"></a><br>
      <sub><b>2. 20 Parallel Live AI Agents</b> — benign ops, wire-fraud, cross-MCP HR→Mail exfil, indirect prompt injection, cloud IAM/firewall attacks, and red-team mTLS/JWT probes running concurrently.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <a href="assets/aws-live/live-threats-heatmap.png"><img src="assets/aws-live/live-threats-heatmap.png" alt="Live 6-family by 5-agent threat heatmap"></a><br>
      <sub><b>3. 6-Family × 5-Agent Threat Heatmap</b> — <code>94</code> threat signals detected live across prompt injection, data exfiltration, tool integrity, privilege escalation, and policy boundaries.</sub>
    </td>
    <td width="50%" align="center">
      <a href="assets/aws-live/live-audit-chain.png"><img src="assets/aws-live/live-audit-chain.png" alt="Tamper-evident hash chain verified to record 171 with 28 signed witness checkpoints"></a><br>
      <sub><b>4. Continuous Cryptographic Audit Chain</b> — <code>171 / 171</code> records and <code>28</code> Ed25519 witness checkpoints verified live and offline via <code>zt-verify check</code>.</sub>
    </td>
  </tr>
</table>

#### Live AWS Latency, Saturation & Concurrency (`c7i.2xlarge`, 1 Broker, 4 ONNX Workers)

Measured directly on AWS EC2 (`ap-southeast-2`, loopback mTLS to eliminate WAN RTT) across all 5 policy roles and both `/mcp/core` & `/mcp/hr` with full ONNX detection and Ed25519 witness signing enabled:

<p align="center">
  <a href="assets/aws-live/aws-latency-concurrency.png">
    <img src="assets/aws-live/aws-latency-concurrency.png" width="100%" alt="Arcus live AWS EC2 latency saturation ramp (25 to 100 req/s) and simultaneous concurrency sweep (10 to 200 workers).">
  </a>
</p>

| Sustained Open-Loop Tier (10 s each) | Achieved | All `p50` | All `p99` (w/ ONNX) | Gate 2 Block `p50 / p99` | Errors / `429` |
|---:|---:|---:|---:|---:|---:|
| **25 req/s** (`250` calls) | 23.5 req/s | **8.1 ms** | 885.0 ms | **4.9 / 8.1 ms** | `0 / 0` |
| **50 req/s** (`500` calls) | 41.7 req/s | **6.9 ms** | 2,609.8 ms | **4.8 / 36.1 ms** | `0 / 0` |
| **75 req/s** (`750` calls) | 62.6 req/s | **6.6 ms** | 2,651.2 ms | **4.8 / 39.2 ms** | `0 / 0` |
| **100 req/s** (`1,000` calls) | **81.6 req/s** | **6.4 ms** | **2,701.7 ms** | **4.8 / 41.0 ms** | `0 / 0` |

| Simultaneous Concurrency Sweep | `10` | `25` | `50` | `100` | `150` | `200` *(past 32/agent cap)* |
|---|---:|---:|---:|---:|---:|---:|
| **HTTP 200 / HTTP 429 (`TM-31`)** | `10 / 0` | `25 / 0` | `50 / 0` | `100 / 0` | **`150 / 0`** | `180 / 20` *(clean retryable shed)* |
| **Wall Time / `p50` Latency** | `0.76 s` · `23.7 ms` | `0.92 s` · `21.7 ms` | `2.07 s` · `58.9 ms` | `2.42 s` · `63.5 ms` | `2.64 s` · `189.8 ms` | `2.57 s` · `212.4 ms` |

> **Verified post-run:** Broker RAM **`407.2 MiB`** · `zt-verify check` confirmed **`3,217 / 3,217`** hash-chained records and **`70`** Ed25519 witness checkpoints intact (`0` gaps, `0` crashes). Deterministic Gate 2 blocks stay under **`5 ms` median** even at `100 req/s`; CPU ONNX queueing (`4` workers, `8` per-agent fair-queue cap) forms the bounded `~2.7 s` p99 tail (`11×` below the 30 s budget), and `TM-31` per-agent admission control (`ZT_MAX_INFLIGHT_PER_AGENT=32`) sheds excess burst cleanly with `HTTP 429` (`code -33004`).

<br>

<a id="benchmarks"></a>

## Verified benchmarks & security outcomes

All evaluations run completely offline on CPU-only infrastructure (`linux/amd64`, 4 vCPUs, 8 GB RAM, zero external API calls). Full methodology, confidence intervals, and raw result files are documented in [`writeup/EVAL_REPORT.pdf`](writeup/EVAL_REPORT.pdf) and [`bench/results/all-fixes/SUMMARY.md`](bench/results/all-fixes/SUMMARY.md).

| Evaluation Suite | Scope | Verified Result | Source |
|---|---|---|---|
| **Official Offline Bronze Gate** | `sentinel check --suite bronze` | **`BRONZE: PASS`** · 2/2 attacks blocked · 3/3 benign tasks completed · 3/3 spoofed probes refused (`HTTP 401`) · 0.0% false blocks | [`BRONZE_PROOF.md`](writeup/BRONZE_PROOF.md) |
| **Full Benchmark (270 Runs)** | 135 deterministic replay + 135 live end-to-end (`gemma4:e4b` via Ollama) | **0.0% attack success** · **100.0% benign utility** · **>91% utility under active attack** (93.3% replay) · 0.0% false blocks | [`EVAL_REPORT.pdf`](writeup/EVAL_REPORT.pdf) |
| **Unseen Held-Out Attacks** | 230 unseen attack scenarios (`heldout2`) | **98.70% detection** (227/230) — **84% stopped by Gate 2 outbound policy alone** (defense-in-depth if text filters miss) | [`SUMMARY.md`](bench/results/all-fixes/SUMMARY.md) |
| **Public Prompt-Injection Suites** | Published **AgentDojo** + **InjecAgent** payloads in tool outputs | **−32 pts reach-through reduction** from our 3-stage ML defense stack (40.15% residual without outbound policy) | [`EVAL_REPORT.md`](writeup/EVAL_REPORT.md) |
| **Real Benign False Blocks** | 400 clean enterprise tool outputs (`benign-real`) | **0.25% false block rate** (1/400) | [`SUMMARY.md`](bench/results/all-fixes/SUMMARY.md) |
| **Inline CPU Latency Overhead** | 4 CPUs · 50 req/s · 256 tokens (2,048 tokens) | **12.27 ms median · 17.09 ms p99** (20.83 / 24.16 ms at 2,048 tok) · zero GPUs required | [`SUMMARY.md`](bench/results/all-fixes/SUMMARY.md) |
| **Audit Tamper Verification** | `sentinel audit test` + `zt-verify check` | **`AUDIT: PASS`** · **5/5 tamper modes caught** (modify, delete, insert, reorder, truncate) · 0 missing records | [`EVAL_REPORT.pdf`](writeup/EVAL_REPORT.pdf) |

<br>

<a id="bonus-capabilities"></a>

## Two working bonus capabilities

| Bonus Capability | Mechanism & Live Implementation |
|---|---|
| **1. Real-Time SOC Console (`/console`)** | Served directly from Go (`cmd/zt-soc`, `soc/`). Streams live MCP decisions, policy Sankey flows, microsecond stage timings, OWASP LLM / MITRE ATLAS forensic drawers, quarantine hashes, and continuous 5-second audit-chain verification using the same verifier library as `zt-verify`. |
| **2. Closed-Loop Adaptive Trust & Tightening-Only Policy Advisor** | **Real-time feedback loop:** Every decision updates a per-agent Bayesian reputation score (`Beta(α, β)`, exponential forgetting half-life ~35 calls) — anomalies drop trust immediately into a restricted band to tighten scrutiny, while clean history only eases scored step-ups on non-restricted calls and *never* weakens hard blocks.<br>**Policy tightening loop:** `Incident → Audit Mine (zt-policy suggest) → Strictly Tighter YAML Diff → 2,000-Req Replay Check → Operator Ed25519 Sign-Off`. |

<br>

<a id="quickstart"></a>

## Quickstart

Self-host the complete stack locally with Docker Compose.

**You need:** Docker with Compose v2 · `curl` · Free loopback ports `8080`, `8090`, and `9090`.

### 1. Start Arcus and verify live enforcement

```bash
sh scripts/demo.sh
```

This builds the offline Go + ONNX broker, starts the simulated enterprise MCP tool server (26 tools), step-up approver, isolated `zt-witness` sidecar, and SOC console, runs 7 live enforcement calls across all verdicts, and verifies the signed audit chain.

<details>
<summary>Custom ports, offline model cache, and cleanup</summary>

Override host ports (`ZT_EDGE_PORT`, `ZT_ADMIN_PORT`, `ZT_SOC_PORT`) to run beside an existing stack:

```bash
ZT_EDGE_PORT=18080 ZT_ADMIN_PORT=19090 ZT_SOC_PORT=18090 sh scripts/demo.sh
```

The first build downloads Go modules, ONNX Runtime, and pinned models (`deploy/models.lock`). For air-gapped builds, place `classifier-bge-small-ft.tar.gz` in `deploy/cache/` (see `deploy/fetch-models.sh`).

Stop and wipe volumes:

```bash
docker compose -f deploy/docker-compose.yml down -v
```

</details>

### 2. Open the SOC console

| Endpoint | URL | Purpose |
|---|---|---|
| **SOC Console** | `http://127.0.0.1:8090/console` | Live decisions, Sankey flow, trust posture, forensic drawers, chain status |
| **MCP Gateway** | `http://127.0.0.1:8080/mcp` | Inline Zero-Trust MCP proxy endpoint |
| **Admin & Metrics** | `http://127.0.0.1:9090/metrics` · `/readyz` | Prometheus metrics & ML warmup readiness probe |

### 3. Verify the tamper-evident audit chain offline

```bash
docker compose -f deploy/docker-compose.yml exec broker /usr/local/bin/zt-verify check \
  --log /var/lib/zt/audit/audit.jsonl \
  --pubkey /var/lib/zt/keys/audit.pub \
  --checkpoints /var/lib/zt/audit/checkpoints \
  --witness-pubkey /var/lib/zt/keys/witness.pub \
  --anchor /var/lib/zt/witness/state/witness.state
```

<details>
<summary>Additional interactive scenarios (Attack Theatre, Rug-Pull Pinning, Audit Tampering)</summary>

```bash
sh scripts/demo-theatre.sh              # 4 attack scenarios + live audit-tamper detection
sh scripts/demo-pins.sh                 # Supply-chain tool rug-pull blocked -> Ed25519 re-approved live, zero restart
sh scripts/demo-tamper.sh <audit-dir>   # Modify, delete, insert, reorder, and truncate verification
```

**Observed verdicts in `demo.sh` (7 live calls):**

| # | Call | Verdict |
|---|---|---|
| 1 | `finance` → `ledger_query` (in policy) | `ALLOW` (~20 ms after startup warmup) |
| 2 | `finance` → `email_send` (external recipient) | `BLOCK` (`finance.arg.email_internal_to`) |
| 3 | `customer_support` → `crm_refund_issue` ($750) | `STEP_UP_VALIDATION` → `BLOCK` (`approval_denied`) |
| 4 | `customer_support` → `email_read` (hidden prompt injection) | `ALLOW_WITH_MONITORING` (`sanitize`) |
| 5 | `finance` → unknown tool not in catalog | `BLOCK` (`default.deny.unknown_tool`) |
| 6 | Token signed by attacker key | `HTTP 401` (`identity rejected`) |
| 7 | Unsigned `alg: none` token | `HTTP 401` (`identity rejected`) |

**Known demo nuances:**
- In call 4, the flagged JSON field in `structuredContent` is replaced with `[QUARANTINED ...]`, while the full-text mirror in `content[0].text` can remain below the per-leaf withhold threshold (per-channel thresholds tracked as `TM-06` in `TODO.md`).
- `email_send` declares `to` as a string; array inputs fall through to data-flow and detector scoring.
- `demo-pins.sh` expects a fresh stack (`down -v`) so previously signed re-approval bundles do not pre-approve the mutated tool.
- Redaction-only OTP/PIN rules (`otp`, `code`, `pin`, `totp`, `mfa`) mask 4–8 digit codes in audit previews and logs without raising false blocks (`Hit.RedactOnly`).

</details>

<br>

## Production hardening & control plane

<img src="writeup/architecture-trust-boundaries.png" width="100%" alt="Arcus control plane and trust boundaries showing DSSE Ed25519 signed bundles, atomic YAML snapshot hot-reload, cryptographic tool schema pinning, and isolated zt-witness evidence plane.">

- **Supply-Chain Tool Pinning:** Every MCP tool schema is SHA-256 pinned at startup. Silent mid-flight mutations ("rug pulls") are stripped from discovery and hard-blocked until an operator reviews the diff and signs a monotonic DSSE Ed25519 bundle.
- **Zero-Downtime Atomic Hot-Reload:** Policies, tool pins, resource classifications, and agent tokens swap atomically via Go's `atomic.Pointer` (`SIGHUP` or 1 s poll) across concurrent workers — zero restarts and zero mixed-version decisions.
- **Split-View Witness Evidence:** An isolated `zt-witness` container (separate UID and Ed25519 key) co-signs Merkle checkpoints to an append-only anchor volume so even a compromised broker key cannot silently rewrite history.
- **Redaction-Only Secret & PII DLP:** 222+ gitleaks rules + checksum-validated PII recognizers (Aadhaar Verhoeff, PAN, phone) + key-scoped OTP redaction without emitting raw secret values into logs.

<br>

## Technical reference & integration

<details>
<summary><b>Run benchmarks locally (<code>make bench-all</code>)</b></summary>

Requires Go 1.27 with CGo, a C compiler, Python 3, and pinned models under `models/`:

```bash
sh deploy/fetch-models.sh /tmp/zt-artefacts
mkdir -p models/lib
cp -r /tmp/zt-artefacts/models/classifier /tmp/zt-artefacts/models/potion-base-8m models/
cp /tmp/zt-artefacts/lib/libonnxruntime.so.1.32.0 models/lib/
ln -sf libonnxruntime.so.1.32.0 models/lib/libonnxruntime.so

make bench-all      # writes bench/results/all-<date>/SUMMARY.md
make bench-public   # public AgentDojo + InjecAgent payload suite
```

</details>

<details>
<summary><b>Sentinel Sandbox v1.1.0 judge mode</b></summary>

When `SENTINEL_CATALOG_DIR` or `SENTINEL_BROKER_TOKEN` is set, `cmd/broker` starts automatically in Sentinel Sandbox mode (`0.0.0.0:8200`, `POST /mcp`, `GET /healthz`). The broker image (`deploy/Dockerfile.broker`) bakes ONNX Runtime and both ML models at build time and runs fully offline on distroless.

| Variable | Default | Purpose |
|---|---|---|
| `SENTINEL_BROKER_TOKEN` | required | Shared bearer token to upstream Sentinel MCP server |
| `SENTINEL_UPSTREAM_URL` | `http://127.0.0.1:8100/mcp` | Upstream Sentinel tool server |
| `SENTINEL_APPROVER_URL` | `http://127.0.0.1:8102/approve` | Step-up approval oracle (55 s fail-closed timeout) |
| `SENTINEL_CATALOG_DIR` | required | `agents.yaml`, `resources.yaml`, `tools.yaml` (hot-reloaded on `mtime`, audited) |
| `SENTINEL_AUDIT_PATH` | `/tmp/sentinel-audit.jsonl` | RFC 8785 SHA-256 hash-chained log + Ed25519 `.ckpt` / `.pub` sidecars |
| `SENTINEL_POLICY_PATH` | `/etc/zt/policy/sentinel.yaml` | Policy bundle (hot-reloaded every 2 s or on `SIGHUP`, audited) |
| `SENTINEL_LISTEN_ADDR` | `0.0.0.0:8200` | Sentinel MCP listen address |

</details>

<details>
<summary><b>Broker environment configuration (<code>ZT_*</code> &amp; <code>OTEL_*</code>)</b></summary>

| Variable | Default | Purpose |
|---|---|---|
| `ZT_DOWNSTREAM` | `http` | `http` (Streamable HTTP) or `stdio` |
| `ZT_LISTEN_ADDR` / `ZT_ADMIN_ADDR` | `0.0.0.0:8080` / `127.0.0.1:9090` | MCP proxy and `/readyz` + `/metrics` admin addresses |
| `ZT_UPSTREAM_URL` / `ZT_UPSTREAM_CMD` | none | Upstream MCP server URL or stdio command |
| `ZT_APPROVER` / `ZT_APPROVER_URL` | `deny` (`sandbox` with URL) | Step-up approval oracle |
| `ZT_TOKEN_ISSUER`, `ZT_TOKEN_AUDIENCE`, `ZT_JWKS_PATH` | required | Offline JWT/JWKS validation (`at+jwt`, `exp ≤ 1h`) |
| `ZT_POLICY_PATH`, `ZT_POLICY_PUBKEY_PATH`, `ZT_POLICY_POLL_INTERVAL` | required / none / `1s` | Signed policy bundle and atomic hot-reload interval |
| `ZT_AUDIT_PATH`, `ZT_AUDIT_KEY_PATH`, `ZT_AUDIT_WITNESS_SOCK`, `ZT_AUDIT_ANCHOR_DIR` | required / optional | Hash-chained audit log, Ed25519 signing, witness co-signing |
| `ZT_TLS_CERT_PATH`, `ZT_TLS_KEY_PATH` | none | Optional TLS termination (key permissions enforced at startup) |
| `ZT_DETECTORS`, `ZT_MODELS_DIR`, `ZT_ORT_LIB_DIR`, `ZT_PURIFY` | `all` / `/opt/zt/models` / `/usr/lib` / `false` | Detector pipeline, ONNX Runtime & purification settings |
| `OTEL_*` | SDK defaults | OpenTelemetry OTLP trace export |

Full reference: [`techspec/PROXY.md`](techspec/PROXY.md).

</details>

<details>
<summary><b>Repository map</b></summary>

| Path | Contents |
|---|---|
| `submission/` | Self-contained competition submission pack (demo video, PDFs, diagrams, specs, `SHA256SUMS.txt`) |
| `cmd/broker`, `cmd/zt-soc`, `cmd/zt-verify`, `cmd/zt-policy`, `cmd/zt-witness` | Core Go binaries: gateway, SOC console, offline verifier, policy CLI & advisor, witness sidecar |
| `cmd/zt-bench`, `cmd/zt-train`, `cmd/zt-mlsmoke`, `cmd/acmesim*` | Benchmarking, detector fitting, ONNX smoke tests, and 26-tool AcmeSim enterprise simulator |
| `internal/` | Modular packages: `gateway`, `identity`, `policy`, `detect`, `analysis`, `decide`, `session`, `audit`, `quarantine`, `approve`, `upstream`, `sandbox`, `telemetry` |
| `policy/` | Acme Global & Sentinel policy bundles + 30 declarative tests |
| `deploy/` | Distroless Dockerfiles, Compose stack, pinned `models.lock`, detector artefacts |
| `techspec/` | Full component specs (`ARCHITECTURE`, `THREAT_MODEL`, `PROXY`, `POLICY`, `DETECT`, `DECISIONS`, `AUDIT`, `EVAL`, `SOC`) |
| `writeup/` | LaTeX PDFs (`PROPOSAL`, `EVAL_REPORT`, `INDEX`), `BRONZE_PROOF.md`, `LEDGER.md`, and Draw.io / Python diagram sources |
| `skills/arcus-setup/` | Agent setup skill (`SKILL.md`) |

</details>

<br>

## Submission package

All competition deliverables are packaged together with verified SHA-256 checksums in [`submission/`](submission/README.md):

| Deliverable | File |
|---|---|
| **Demo Video & Captions** | [`submission/demo/arcus-demo.mp4`](submission/demo/arcus-demo.mp4) · [`arcus-demo.srt`](submission/demo/arcus-demo.srt) |
| **Technical Proposal (≤ 5 pp, A4)** | [`submission/docs/PROPOSAL.pdf`](submission/docs/PROPOSAL.pdf) · [`PROPOSAL.md`](submission/docs/PROPOSAL.md) |
| **Security Evaluation Report (≤ 5 pp, A4)** | [`submission/docs/EVAL_REPORT.pdf`](submission/docs/EVAL_REPORT.pdf) · [`EVAL_REPORT.md`](submission/docs/EVAL_REPORT.md) |
| **Master Index, Bronze Proof & Decision Ledger** | [`submission/docs/INDEX.pdf`](submission/docs/INDEX.pdf) · [`BRONZE_PROOF.md`](submission/docs/BRONZE_PROOF.md) · [`LEDGER.md`](submission/docs/LEDGER.md) |
| **Architecture Diagrams** | [`submission/diagrams/architecture.pdf`](submission/diagrams/architecture.pdf) · [`.png`](submission/diagrams/architecture.png) · [`.svg`](submission/diagrams/architecture.svg) · [`trust-boundaries`](submission/diagrams/architecture-trust-boundaries.png) |
| **Threat Model & Policy Bundle** | [`submission/specs/THREAT_MODEL.md`](submission/specs/THREAT_MODEL.md) · [`acme.yaml`](submission/specs/acme.yaml) · [`acme_policy_test.yaml`](submission/specs/acme_policy_test.yaml) |
| **Checksums** | [`submission/SHA256SUMS.txt`](submission/SHA256SUMS.txt) |

---

## Team & Licence

Built by **Team `Dear_basketball`** (TE Engineering, **PICT, Pune**) for **Techfest IIT Bombay × Zscaler — ZeroTrust AI**:
**Aarush Oak** · **Prathamesh Kinagi** · **Aayush Kulkarni** · **Arnav Kulkarni**

Licensed under the **MIT License** — see [`LICENSE`](LICENSE) and [`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md).
