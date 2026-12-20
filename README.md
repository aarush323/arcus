<h1 align="center">
  <a href="#how-it-works">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
      <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg">
      <img alt="Arcus" src="assets/logo-light.svg" width="260">
    </picture>
  </a>
  <br>
  A zero-trust gateway for AI agents
</h1>

<p align="center">
  <strong>Winner of Techfest ZeroTrust AI 2026</strong> · IIT Bombay × Zscaler
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-18181b?style=flat&amp;labelColor=3f3f46" alt="License: MIT"></a>
  <a href="go.mod"><img src="https://img.shields.io/badge/Go-1.27%20%2B%20CGo%20ONNX-00ADD8?style=flat&amp;logo=go&amp;logoColor=white&amp;labelColor=3f3f46" alt="Go 1.27 + CGo ONNX"></a>
  <a href="#how-it-works"><img src="https://img.shields.io/badge/MCP-Inline%20Gateway-18181b?style=flat&amp;labelColor=3f3f46" alt="MCP Inline Gateway"></a>
  <a href="techspec/THREAT_MODEL.md"><img src="https://img.shields.io/badge/Controls-143%20%2F%20145-16a34a?style=flat&amp;labelColor=3f3f46" alt="Controls: 143 / 145"></a>
  <a href="writeup/BRONZE_PROOF.md"><img src="https://img.shields.io/badge/Bronze%20Gate-PASS-16a34a?style=flat&amp;labelColor=3f3f46" alt="Bronze Gate: PASS"></a>
  <a href="writeup/EVAL_REPORT.pdf"><img src="https://img.shields.io/badge/Attack%20Success-0.0%25-16a34a?style=flat&amp;labelColor=3f3f46" alt="Attack Success: 0.0%"></a>
</p>

Arcus sits between AI agents and Model Context Protocol (MCP) tool servers. It checks whether an agent can perform an action before the tool runs, then scans the reply for hidden instructions before it reaches the agent. The gateway runs in Go and uses ONNX Runtime for local CPU inference.

> [!TIP]
> **Quick links:** [Two-minute demo](assets/demo/arcus-full.mp4) · [60-second film](assets/demo/arcus.mp4) · [Live Demo](#demo) · [How It Works](#how-it-works) · [Benchmarks](#benchmarks) · [Bonus Capabilities](#bonus-capabilities) · [Quickstart](#quickstart)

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
> **Scope note:** The [Sentinel Sandbox](docs/project/ISSUES.md#c-sentinel-sandbox--organizer-provided-constraints--observations-snt-) harness used by `sentinel check` is organizer-provided (Python v1.1.0); Arcus implements a Go broker adapter for its wire contract (`cmd/broker/sentinel.go`, `internal/sandbox/`) alongside Arcus's full zero-trust production/compose deployment (`deploy/docker-compose.yml`, enforced with `ZT_STRICT_MODE=true`, mTLS, split key volumes, and segmented networks).

<br>

<a id="demo"></a>
## Live demo & SOC console

[![Arcus console showing the output scan for a quarantined email](soc/web/assets/console.jpg)](assets/demo/arcus-full.mp4)

**[Watch the two-minute demo](assets/demo/arcus-full.mp4)** · [English captions](assets/demo/arcus-full.srt) · [60-second cut](assets/demo/arcus.mp4) · [Short cut captions](assets/demo/arcus.srt)

Jump to **00:28** for the local console, **01:11** for the audit tampering test or **01:21** for why we chose Go. The last section shows how Arcus limits simultaneous scans per agent and applies signed policy updates under load.

[Local test results](video/production/test-run.txt) · [Run the Docker demo](deploy/README.md#run-the-demo) · [Production notes](video/README.md)

The film follows a simulated support email through a real local broker and SOC console. In **Overview & flow**, choose **Quarantined** and select **Trace** beside an email read. Select any stage for its purpose and recorded evidence. **Replay path** walks the recorded stages. **Inspect record** opens the underlying inputs, response, timings and integrity details. **Follow latest** resumes live updates.

<a id="aws-live-demo"></a>

### Earlier AWS demonstration

Deployed live on AWS EC2 (`c7i.2xlarge`, `ap-southeast-2`) with Caddy Let's Encrypt HTTPS, strict mTLS + RFC 8705 `cnf`-bound JWTs across two upstream MCP servers (`/mcp/core` and `/mcp/hr`), and the live-session SOC console (`0 → N` real-time SSE view without mutating the audit chain). See [`deploy/AWS_DEPLOYMENT.md`](deploy/AWS_DEPLOYMENT.md) for the exact AWS playbook.

<p align="center">
  <a href="assets/aws-live/arcus-aws-live-demo.mp4">
    <img src="assets/aws-live/arcus-aws-live-demo.gif" width="100%" alt="Narrated Live AWS Arcus Demo: multi-MCP baseline, Gate 1 quarantine, Adaptive Trust, live 4-eyes Ed25519 approval, 20 parallel autonomous Gemini 4 Hydrogen LLM subagents, 1-byte tamper proof, and live Grafana/Prometheus telemetry.">
  </a>
</p>

> **Narrated Live AWS Demo (2 min 27 s · 1080p 30 fps H.264):** [`assets/aws-live/arcus-aws-live-demo.mp4`](assets/aws-live/arcus-aws-live-demo.mp4) ([captions](assets/aws-live/arcus-aws-live-demo.srt)) · **Unedited Live SOC Console — 20 Autonomous Hydrogen Agents (1 min 55 s · 1440×900):** [`assets/aws-live/arcus-live-console-20-hydrogen.mp4`](assets/aws-live/arcus-live-console-20-hydrogen.mp4) · **Original submission walkthrough (5 min 40 s · 1080p):** [`submission/demo/arcus-demo.mp4`](submission/demo/arcus-demo.mp4) ([captions](submission/demo/arcus-demo.srt))
>
> Starts from a clean **`0`-state** AWS EC2 deployment → streams **76 legitimate calls across 5 least-privilege roles & 2 isolated MCP servers** (`/mcp/core`, `/mcp/hr`) → quarantines indirect prompt injection (`SIEM LOG-0005`), blocks **32 multi-vector attacks** pre-execution, and drives compromised Adaptive Trust straight to `RESTRICTED` → demonstrates **live 4-Eyes Ed25519 step-up** (`Alice 202` → `Alice duplicate 409 Conflict` → `Bob 200` signed receipt bound to `args_sha256` + `policy_digest`) → unleashes **20 real parallel autonomous Gemini 4 Hydrogen LLM subagents** live against AWS → catches a **1-byte audit edit** (`TAMPER DETECTED [MODIFIED] tampered.jsonl:3 seq=3`) → finishes with **live-spiking Grafana** & **Prometheus mTLS** (`arcus-broker 1/1 UP`).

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
  <a href="soc/web/assets/aws-latency-concurrency.png">
    <img src="soc/web/assets/aws-latency-concurrency.png" width="100%" alt="Arcus live AWS EC2 latency saturation ramp (25 to 100 req/s) and simultaneous concurrency sweep (10 to 200 workers).">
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

Run the full stack on your machine. You need Docker with Compose v2, `curl`, and free loopback ports `8080`, `8090`, and `9090`.

### 1. Start the stack

```bash
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.approver.yml up -d --build
```

This builds the offline Go + ONNX broker, the simulated enterprise MCP server (26 tools), the step-up approver, the isolated `zt-witness` sidecar, and the SOC console. The first build downloads Go modules, ONNX Runtime, and the models pinned in `deploy/models.lock`. To reuse a downloaded classifier, place `classifier-bge-small-ft.tar.gz` in `deploy/cache/`. Docker still needs any missing dependencies.

The demo uses the approver override for the two-person approval step. It also enables policy editing and gives the SOC access to demo signing keys. Use the base Compose file alone for a read-only SOC that denies step-ups.

The edge relay publishes TLS on loopback only. Trust the demo CA from the issuer volume before a browser session (`deploy/README.md` shows the `curl` form).

| Endpoint | URL | Purpose |
|---|---|---|
| **SOC Console** | `https://127.0.0.1:8090/console` | Live decisions, Sankey flow, trust posture, forensic drawers, chain status |
| **MCP Gateway** | `https://127.0.0.1:8080/mcp` | Inline Zero-Trust MCP proxy (client certificate required) |
| **Admin & Metrics** | `https://127.0.0.1:9090/metrics` · `/readyz` | Prometheus metrics and ML warmup readiness |

<details>
<summary>Custom ports, offline model cache, and cleanup</summary>

To run beside another stack, choose a separate project name and ports. Keep these variables set in the shell that runs the demo and cleanup commands.

```bash
export COMPOSE_PROJECT_NAME=arcus-demo ZT_EDGE_PORT=18080 ZT_ADMIN_PORT=19090 ZT_SOC_PORT=18090
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.approver.yml up -d --build
```

Stop and wipe volumes:

```bash
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.approver.yml down -v
```

</details>

### 2. Run the scripted scenario

Run this from the repository root after starting the stack. Outside 07:00–20:00 UTC, the HR policy requests approval, so some baseline calls can time out and be blocked.

```bash
sh scripts/demo.sh --compose
```

`scripts/demo.sh` is the single scenario runner. With `ZT_PUBLIC_IP` unset it stays on the local stack. The scenario mints tokens for the five Acme roles, runs the baseline the script labels as 76 legitimate calls, quarantines an indirect prompt injection, blocks multi-vector pre-execution attacks, walks a 4-eyes Ed25519 step-up, and (on `--local` and `--tailscale`) checks the audit chain plus a one-byte tamper. Compose mode prints the console URL and leaves chain verification to the SOC audit view.

<details>
<summary>Remote demo and the checks that live in tests</summary>

A remote run reads `deploy/demo.local.env` (copy [`deploy/demo.local.env.example`](deploy/demo.local.env.example); the filled file is gitignored). With `ZT_PUBLIC_IP` set, `sh scripts/demo.sh` targets that broker. `--tailscale` forces the remote path. `--hydrogen` adds the parallel Gemini 4 Hydrogen subagents and is remote-only. `--start` also needs `ZT_EC2_INSTANCE_ID`.

Rug-pull re-approval and the five tamper classes are covered by the Go tests cited in [`techspec/THREAT_MODEL.md`](techspec/THREAT_MODEL.md) (`TestSignedPinReapprovalWithoutRestart`, `TestTamperSuiteD9`) and by `zt-verify` in the remote and `--local` demo paths. The older standalone `scripts/demo-theatre.sh`, `demo-pins.sh`, `demo-tamper.sh`, and `demo-finals.sh` names are not in this tree.

</details>

### 3. Verify the audit chain

```bash
docker compose -f deploy/docker-compose.yml exec broker /usr/local/bin/zt-verify check \
  --log /var/lib/zt/audit/audit.jsonl \
  --pubkey /var/lib/zt/public/audit.pub \
  --checkpoints /var/lib/zt/audit/checkpoints \
  --witness-pubkey /var/lib/zt/public/witness.pub \
  --anchor /var/lib/zt/witness/anchor
```

**Known demo nuance:** a flagged JSON field in `structuredContent` can be replaced with `[QUARANTINED ...]` while the full-text mirror in `content[0].text` stays below the per-leaf withhold threshold (per-channel thresholds are `TM-06` in [`TODO.md`](docs/project/TODO.md)). Redaction-only OTP/PIN rules (`otp`, `code`, `pin`, `totp`, `mfa`) mask 4–8 digit codes in audit previews and logs (`Hit.RedactOnly`).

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
| `cmd/broker`, `cmd/zt-soc`, `cmd/zt-verify`, `cmd/zt-policy`, `cmd/zt-witness` | Gateway, SOC console, offline verifier, policy CLI, witness sidecar |
| `cmd/zt-bench`, `cmd/zt-train`, `cmd/zt-mlsmoke`, `cmd/acmesim*` | Benchmarks, detector fitting, ONNX smoke tests, 26-tool AcmeSim |
| `internal/` | `gateway`, `identity`, `policy`, `detect`, `analysis`, `decide`, `session`, `audit`, `quarantine`, `approve`, `upstream`, `sandbox`, `telemetry` |
| `soc/` | SOC console server and web UI |
| `sim/` | AcmeSim data, issuer, approver and MCP server |
| `assets/` | Project logos, demo recordings and captions |
| `video/` | 3D renderer, narration, sound and film edit |
| `policy/` | Acme and Sentinel bundles, plus declarative policy tests |
| `deploy/` | Distroless Dockerfiles, Compose stack, pinned `models.lock` |
| `scripts/demo.sh` | Scripted local or remote demo |
| `bench/`, `train/` | Evaluation harness, published result summaries, training scripts |
| [`docs/guides/`](docs/guides/LEARN_ARCUS.md) | Architecture guide, [printable HTML](docs/guides/LEARN_ARCUS.html), [editable diagram](docs/guides/arcus-architecture.excalidraw) |
| [`docs/project/`](docs/project/) | [Engineering backlog](docs/project/TODO.md), [handoff](docs/project/HANDOFF.md), [audit](docs/project/ZERO_TRUST_AUDIT.md) and [issue tracker](docs/project/ISSUES.md) |
| [`research/`](research/README.md), [`ideas/`](ideas/README.md) | Research notes and design explorations |
| `techspec/` | `ARCHITECTURE`, `THREAT_MODEL`, `PROXY`, `POLICY`, `DETECT`, `DECISIONS`, `AUDIT`, `EVAL`, `SOC` |
| `writeup/` | Proposal, evaluation report, bronze proof, diagrams, demo pack |
| `submission/` | Frozen competition package (video, PDFs, checksums) |
| `skills/arcus-setup/` | Agent setup skill (`SKILL.md`) |

</details>

---

## Team & Licence

**Team `Dear_basketball`** · PICT, Pune

**Aarush Oak** · **Prathamesh Kinagi** · **Aayush Kulkarni** · **Arnav Kulkarni**

The Go module path is `github.com/aarush323/zscalerthon`. This GitHub repository is [`aarush323/arcus`](https://github.com/aarush323/arcus).

Licensed under the **MIT License** — see [`LICENSE`](LICENSE) and [`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md).
