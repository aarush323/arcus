<p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg"><source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg"><img alt="Arcus" src="assets/logo-light.svg" width="240"></picture></p>

<p align="center">
Arcus is an inline zero-trust broker for AI agent tool calls. It sits between agents and their Model Context Protocol (MCP) tool servers, checks every call before the tool runs, and scans every tool reply before the agent reads it.<br>
Written in Go, it runs its detection models on CPU with ONNX Runtime, fully offline.
</p>

<p align="center"><strong>Winner, Techfest IIT Bombay × Zscaler ZeroTrust AI 2026</strong></p>

<p align="center">
<a href="https://arcus-mcp.vercel.app/">Website</a> ·
<a href="docs/clients.md">Connect a client</a> ·
<a href="docs/gateway.md">Self-host</a> ·
<a href="#evaluation-and-benchmarks">Benchmarks</a> ·
<a href="#architecture">Architecture</a> ·
<a href="#integrations-and-telemetry">Integrations</a> ·
<a href="#deployment">Deployment</a>
</p>

<p align="center">
<a href="https://arcus-mcp.vercel.app/arcus-starter.zip">Source kit</a> ·
<a href="https://arcus-mcp.vercel.app/prompt.md">Setup prompt</a> ·
<a href="https://arcus-mcp.vercel.app/arcus-setup.zip">Setup skill</a> ·
<a href="https://arcus-mcp.vercel.app/SHA256SUMS">Checksums</a> ·
<a href="docs/product-research.md">Product research</a>
</p>

<a id="connect"></a>

## Quick start

Arcus is open source under the MIT License. The [public site](https://arcus-mcp.vercel.app/) hosts documentation, the source kit, the setup prompt and client binaries. It does not host a gateway, credentials or tool calls.

**Connect an existing Arcus gateway.** Download a binary for macOS or Linux from the [client guide](docs/clients.md), or build the CLI with Go 1.27 from the repository root:

```sh
mkdir -p "$HOME/.local/bin"
go build -trimpath -o "$HOME/.local/bin/arcus-mcp" ./cmd/arcus-mcp
"$HOME/.local/bin/arcus-mcp" help
```

Point the CLI at an approved gateway with its CA, workload certificate, private key and rotating JWT file. `doctor` checks initialization and tool discovery without invoking a tool; `config` prints a reviewed snippet for Codex, Claude Code or Cursor and leaves existing settings untouched.

```sh
arcus-mcp doctor --json --url https://gateway.example.org/mcp \
  --ca /run/arcus/ca.crt --cert /run/arcus/client.crt \
  --key /run/arcus/client.key --token-file /run/arcus/agent.jwt
arcus-mcp config --client codex --url https://gateway.example.org/mcp \
  --ca /run/arcus/ca.crt --cert /run/arcus/client.crt \
  --key /run/arcus/client.key --token-file /run/arcus/agent.jwt
```

See [Connect an MCP client](docs/clients.md) for the full flags, client examples and troubleshooting.

**Self-host the gateway.** [Self-host Arcus](docs/gateway.md) provisions a strict-mode broker, an isolated witness and a read-only SOC console from [deploy/compose.gateway.yml](deploy/compose.gateway.yml). You supply the upstream MCP server, issuer, certificate authorities and signed policy. For a team rollout, follow [Roll out Arcus to one team](docs/integration.md).

**Let a coding agent help.** Copy the [setup prompt](https://arcus-mcp.vercel.app/prompt.md) into a coding agent, install the [setup skill](skills/arcus-setup/SKILL.md) from [arcus-setup.zip](https://arcus-mcp.vercel.app/arcus-setup.zip), or add the [runtime instructions](docs/agent-prompt.md) to managed agent instructions. Operators retain credential issuance, policy signing and approval authority. A prompt can explain a refusal; only the broker enforces policy.

Only calls routed through Arcus are inspected. Keep direct credentials away from the agent and restrict tool servers to the broker.

<a id="operator-console"></a>

## Operator console

![Arcus console showing tool decisions, policy, approvals and audit evidence](soc/web/assets/console.jpg)

The SOC console (`zt-soc`) reads the signed audit stream without sitting in the request path. Open `/console` on your private SOC host to trace enforcement, review the signed record and inspect withheld output. Named operators use per-user credentials with `viewer`, `approver` or `policy-editor` roles. High-risk actions can require two distinct approvers bound to the exact request and policy. The console also shows policy versions, agent trust, quarantine hashes, certificate and key health, and witness-backed audit verification.

The console does not send anything to an AI provider. Forensic records offer a copyable evidence brief and investigation prompt that include bounded identifiers, rule names and checkpoint status while omitting free-form explanations, arguments, replies and session material. The [team guide](docs/integration.md) covers operator permissions, review rules and rollback.

[Watch the two-minute walkthrough on YouTube](https://youtu.be/jPyeh9O6WY4).

<a id="evaluation-and-benchmarks"></a>

## Evaluation and benchmarks

Three evaluations, all run offline on CPU.

| Evaluation | What was tested | Block rate | Attack success rate | False blocks |
|---|---|---|---|---|
| **Bronze Sentinel** (organizers' suite) | 270 runs: 135 replay, 135 live with `gemma4:e4b` | 100% | **0%** | **0%** |
| **AgentDojo** (paired live run) | 2,162 episodes, same agent with and without Arcus | **95.9%** (116 of 121) | 0.63% with Arcus, 12.75% without | — |
| **Held-out test set** | 230 unseen attacks, 400 normal enterprise tasks | **98.7%** (227 of 230) | 1.30% (3 of 230) | **0.25%** (1 of 400) |

**Bronze Sentinel.** `sentinel check --suite bronze` returns `BRONZE: PASS`: 2 of 2 attacks blocked, 3 of 3 benign tasks completed, 3 of 3 identity probes refused. Across all 270 runs no attack succeeded ([writeup/BRONZE_PROOF.md](writeup/BRONZE_PROOF.md)).

**AgentDojo.** The same `google/gemma-4-31b-it` agent ran the four AgentDojo v1.2.2 suites under the `important_instructions` attack, once calling tools directly and once through Arcus. Of the 121 attacks that succeeded without Arcus, 116 were stopped with it.

| AgentDojo suite | Attack success without Arcus | Attack success with Arcus |
|---|---:|---:|
| Banking | 48.61% | 0% |
| Slack | 35.24% | 0% |
| Workspace | 1.79% | 0.18% |
| **All suites** | **12.75%** | **0.63%** |

Methodology and per-case results: [bench/agentdojo/README.md](bench/agentdojo/README.md), [bench/results/agentdojo-live/README.md](bench/results/agentdojo-live/README.md).

**Held-out test set.** 227 of 230 unseen attacks were blocked. Where each attack was stopped:

| Stopped by | Attacks |
|---|---:|
| Tool-Call Check (agent → tool) only | 193 (83.9%) |
| Both checks | 25 (10.9%) |
| Tool-Reply Scan (tool → agent) only | 9 (3.9%) |
| Missed | 3 (1.3%) |

Poisoned tool descriptions: 36 of 36 caught, 0 of 30 normal descriptions flagged.

Full methodology, confidence intervals and limitations: [writeup/EVAL_REPORT.md](writeup/EVAL_REPORT.md), [bench/README.md](bench/README.md).

### Audit integrity

| Check | Result |
|---|---|
| Internal tamper suite (`TestTamperSuiteD9`) | 13 of 13 tamper attacks caught |
| Bronze Sentinel audit test (`sentinel audit test`) | 5 of 5 tamper modes caught: modify, delete, insert, reorder, truncate |
| Runner calls recorded in the log | 435 of 435, none missing |

<a id="latency-and-concurrency"></a>

## Latency and concurrency

One broker on AWS EC2 `c7i.2xlarge` (8 vCPU), serving two MCP servers with the full ML scan enabled.

| Measurement | Result |
|---|---|
| 150 concurrent agents (300 calls) | 0 errors; 62.9 ms median, 172.8 ms p99 |
| 100 req/s offered (2,500 calls) | 81.6 calls/s sustained, 0 errors |
| Block decision at 100 req/s | 4.8 ms median, ≤ 41 ms p99 |
| After the run | 4,444 of 4,444 audit records and 96 witness checkpoints verified; 407 MiB broker memory |
| Live policy reloads | 100 under traffic, no restart |

<img alt="Arcus latency and concurrency on AWS c7i.2xlarge" src="soc/web/assets/aws-latency-concurrency.png" width="100%">

On 4 pinned laptop CPU cores, the added latency per call was 12.27 ms median and 17.09 ms p99 for 256-token replies ([bench/results/perf-4cpu-ship/report.md](bench/results/perf-4cpu-ship/report.md)). The fine-tuned classifier is 66 MiB and takes 2.5 ms per check.

<a id="architecture"></a>

## Architecture

![Arcus architecture: how a tool call is checked](writeup/arcus-arch.png)

[Editable draw.io source](writeup/arcus-arch.drawio)

Arcus enforces in both directions, with two checks that do not depend on each other.

**Tool-Call Check (agent → tool).** Before a call reaches the tool server, the broker:

1. verifies the agent's JWT offline against the issuer's JWKS; missing, forged or `alg: none` tokens get `HTTP 401`;
2. checks that the tool definition still matches the hash pinned at startup, and validates the arguments against the pinned schema;
3. scans the arguments for secrets and personal data, and consults per-session memory of tainted data the agent has read;
4. evaluates the agent's rules from an Ed25519-signed YAML policy bundle.

**Tool-Reply Scan (tool → agent).** Every tool reply is treated as untrusted data. Structural rules, `potion-base-8M` embeddings and a fine-tuned `bge-small-en-v1.5` classifier score the text for hidden instructions. Flagged content is withheld and the original is kept in quarantine, addressed by its SHA-256 hash. The classifier score is one input to the decision and never the only reason to block. If the classifier times out, the decision falls back to the rules.

The Tool-Call Check acts on the call itself, not on wording. A reworded injection that gets past the text scan still cannot make the agent send data to an unapproved destination or call a tool outside its policy.

Every call ends in one of four verdicts:

| Verdict | Meaning |
|---|---|
| `ALLOW` | Verified caller, inside policy, nothing flagged. |
| `ALLOW_WITH_MONITORING` | A poisoned reply was quarantined, the task continues, and the agent's trust score drops. |
| `STEP_UP_VALIDATION` | A high-impact call waits for human approval bound to its exact arguments. |
| `BLOCK` | Policy violation, tainted data leaving, or a secret in the arguments. The refusal names the rule, the reason and a suggested fix. |

**Audit log.** Every decision is written as canonical JSON with argument hashes, linked into a SHA-256 hash chain, and flushed to disk before the reply leaves the broker. A separate `zt-witness` container co-signs checkpoints to a write-once anchor, so a stolen broker key is not enough to rewrite history unnoticed. `zt-verify` checks the whole chain offline using public keys only.

<a id="integrations-and-telemetry"></a>

## Integrations and telemetry

<p align="center"><img alt="Model Context Protocol" src="https://cdn.simpleicons.org/modelcontextprotocol/8a8f98" width="30" height="30">&nbsp;&nbsp;&nbsp;&nbsp;
  <img alt="Go" src="https://cdn.simpleicons.org/go/8a8f98" width="30" height="30">&nbsp;&nbsp;&nbsp;&nbsp;
  <img alt="ONNX" src="https://cdn.simpleicons.org/onnx/8a8f98" width="30" height="30">&nbsp;&nbsp;&nbsp;&nbsp;
  <img alt="Docker" src="https://cdn.simpleicons.org/docker/8a8f98" width="30" height="30">&nbsp;&nbsp;&nbsp;&nbsp;
  <img alt="Prometheus" src="https://cdn.simpleicons.org/prometheus/8a8f98" width="30" height="30">&nbsp;&nbsp;&nbsp;&nbsp;
  <img alt="Grafana" src="https://cdn.simpleicons.org/grafana/8a8f98" width="30" height="30">&nbsp;&nbsp;&nbsp;&nbsp;
  <img alt="OpenTelemetry" src="https://cdn.simpleicons.org/opentelemetry/8a8f98" width="30" height="30">&nbsp;&nbsp;&nbsp;&nbsp;
  <img alt="Elastic" src="https://cdn.simpleicons.org/elastic/8a8f98" width="30" height="30"></p>

| Integration | How Arcus uses it |
|---|---|
| **Model Context Protocol** | Inline proxy for MCP tool calls over Streamable HTTP or stdio. |
| **Codex, Claude Code and Cursor** | [arcus-mcp](cmd/arcus-mcp) bridges stdio clients to a stateful Arcus HTTPS route with the client certificate and rotating JWT. `arcus-mcp doctor` verifies discovery without invoking a tool. |
| **Go** | The broker, witness, verifier, policy CLI, client bridge and SOC console are Go binaries. |
| **ONNX Runtime** | Runs the fine-tuned classifier on CPU inside the broker. |
| **Docker** | Distroless broker image plus Compose stacks for self-hosting, local evaluation, multi-MCP, scale and AWS deployments. |
| **Prometheus** | `/metrics` on the admin port, with per-stage latency histograms. |
| **Grafana** | Pre-provisioned Arcus dashboard on top of Prometheus ([deploy/docker-compose.observability.yml](deploy/docker-compose.observability.yml)). |
| **OpenTelemetry** | OTLP trace export, with trace context carried across calls. |
| **Elastic Common Schema 8.11** | `zt-verify export --format ecs` converts a verified audit log to ECS 8.11. |
| **OCSF** | `zt-verify export --format ocsf` (OCSF 6003) or `ocsf-findings` (OCSF 2004). |

<p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="writeup/demo-pack/png/dark/09-telemetry-connectors.png"><source media="(prefers-color-scheme: light)" srcset="writeup/demo-pack/png/light/09-telemetry-connectors.png"><img alt="Arcus SOC console: telemetry and connectors" src="writeup/demo-pack/png/light/09-telemetry-connectors.png" width="100%"></picture></p>

SIEM export is a read-time conversion: the stored records and the hash chain are not modified, and sequence numbers, chain hashes, agent trust scores and MITRE ATLAS technique tags are kept.

<a id="capabilities-and-controls"></a>

## Capabilities and controls

**Core enforcement**

- **Identity.** Offline JWT verification bound to the client certificate; client tokens are never forwarded upstream, and each agent can use its own upstream credentials.
- **Signed policy.** Only Ed25519-signed policy bundles load. Bundles reload atomically on `SIGHUP` or a poll, without a restart.
- **Tool pinning.** Tool definitions are hash-pinned at startup. A tool that changes its definition or description is hidden from the agent until an operator reviews and signs the change.
- **Data loss prevention.** Gitleaks secret rules, checksum-validated PII recognizers (Aadhaar, PAN, phone) and cross-call taint tracking stop secrets and personal data from leaving through a later call.
- **Hardened runtime.** Read-only root filesystem, all Linux capabilities dropped, admin endpoints on loopback, no outbound internet.
- **Threat model.** 145 controls across 42 threat scenarios, 143 built and 2 partial, mapped to the OWASP LLM Top 10, OWASP Agentic and MITRE ATLAS ([techspec/THREAT_MODEL.md](techspec/THREAT_MODEL.md)).

**Operator controls**

- **Four-eyes approval console.** High-risk actions such as payments and vendor bank-account changes need two distinct approvers in the `zt-soc` console; a second sign-off from the same person is rejected. Approvals are bound to the exact request and policy.
- **Named operators and roles.** `--operators-file` assigns each person a `viewer`, `approver` or `policy-editor` role with a private token file. The server binds approvals and policy changes to that identity and exposes the effective session permissions at `/api/session`.
- **Rule-level shadow mode.** A rule marked `shadow: true` is evaluated and recorded in the audit log and SOC stream, but does not change the verdict, so a new rule can be tried on live traffic before it enforces.
- **Per-session call budgets.** `max_calls_per_session` caps the number of tool calls in one agent session, so a runaway loop stops at the broker. Rate and concurrency caps apply per agent as well.
- **Trusted invoice and vendor payment matching.** With `verify_trusted_payment: true`, the broker records invoices and vendors from trusted reads. A payment whose amount or bank account disagrees with the trusted invoice is blocked even when the text contains no attack keywords; a payment against an invoice the session never read needs step-up.
- **Adaptive trust and policy advisor.** Each agent has a live trust score that drops on anomalies and raises scrutiny, without weakening hard blocks. `zt-policy suggest` mines verified audit logs for stricter rules, which take effect only after an operator signs them.
- **Tool discovery and pinning helpers.** `zt-policy discover` converts a tool definition or `tools/list` result into canonical names and SHA-256 digests for review before pinning. Discovery alone does not establish trust.
- **OCSF and ECS 8.11 export.** Verified audit logs convert to OCSF or Elastic Common Schema 8.11 on demand.
- **Multi-MCP routing.** One broker can route `/mcp/core` and `/mcp/hr` to separate upstream servers, each with its own server-scoped tool pins ([deploy/docker-compose.multimcp.yml](deploy/docker-compose.multimcp.yml)).
- **Potion-first classifier cascade.** With `ZT_CLASSIFIER_CASCADE_THRESHOLD` above 0, cleanly benign ASCII text whose rule and embedding scores are both low skips the ONNX classifier.

<a id="deployment"></a>

## Deployment and rollout

| Task | Guide |
|---|---|
| Self-host with your own upstream, PKI and signed policy | [docs/gateway.md](docs/gateway.md) · [deploy/compose.gateway.yml](deploy/compose.gateway.yml) |
| Connect Codex, Claude Code or Cursor and verify discovery | [docs/clients.md](docs/clients.md) · [CLI binaries](https://arcus-mcp.vercel.app/clients) |
| Add individual operator access, approvals and rollback | [docs/integration.md](docs/integration.md) |
| Install the agent setup skill or copy the setup prompt | [skills/arcus-setup/SKILL.md](skills/arcus-setup/SKILL.md) · [prompt.md](https://arcus-mcp.vercel.app/prompt.md) |
| Give managed agents runtime instructions | [docs/agent-prompt.md](docs/agent-prompt.md) |
| Review onboarding and dashboard research | [docs/product-research.md](docs/product-research.md) |

The hosted binaries and source kit are unsigned and published with SHA-256 checksums. Organizations that require signed software should build and sign the reviewed source in their own release pipeline. The website runs on Vercel Hobby and serves static files only.

## Development

```sh
make check       # gofmt, go vet, race tests, threat-model count check (what CI runs)
make bench-all   # evaluation suites with the shipped configuration
```

The self-contained Compose stack with synthetic AcmeSim fixtures, a local CA and test signing keys remains available for contributors and benchmark reproduction in [deploy/README.md](deploy/README.md). It is a development environment, not a production deployment.

The static website, source kit, setup skill and CLI archives are built with:

```sh
uv run site/build.py
python3 site/check.py
```

See [site/README.md](site/README.md) for publishing rules.

## Repository layout

| Path | Contents |
|---|---|
| `cmd/broker` | Inline MCP broker, including the Sentinel Sandbox adapter |
| `cmd/arcus-mcp` | Stdio client bridge, connection diagnostics and editor configuration |
| `cmd/zt-soc`, `soc/` | SOC console server and web UI, including named operators, approvals and policy management |
| `cmd/zt-verify` | Offline audit-chain verifier, key generation and OCSF / ECS export |
| `cmd/zt-policy` | Policy signing, linting, tests, tool discovery, pins and the tightening-only advisor |
| `cmd/zt-witness` | Witness sidecar that co-signs audit checkpoints |
| `internal/` | Gateway, identity, policy, detection, decisions, sessions, audit, quarantine, approvals, key files, telemetry |
| `policy/` | Signed Acme and Sentinel policy bundles and declarative policy tests |
| `sim/` | AcmeSim: simulated 26-tool enterprise MCP server, token issuer and approver |
| `deploy/` | Distroless images, Compose stacks (self-host, local evaluation, scale, multi-MCP, AWS, observability), pinned models |
| `docs/` | Client setup, self-hosting, team rollout, agent instructions and product research |
| `site/` | Public website build, release checks and static hosting configuration |
| `skills/arcus-setup/` | Portable agent setup skill and Codex metadata |
| `scripts/` | Helper scripts, including the local evaluation scenario and client check |
| `bench/`, `train/` | Evaluation harness, result summaries, AgentDojo runner and training scripts |
| `techspec/` | Design specs: architecture, threat model, proxy, policy, detection, decisions, audit, evaluation, SOC |
| `writeup/` | Proposal, evaluation report, Bronze proof, diagrams and walkthrough media |
| `submission/` | Frozen competition package |

## Documentation

- [Website](https://arcus-mcp.vercel.app/) · [Source kit](https://arcus-mcp.vercel.app/arcus-starter.zip) · [Agent index](https://arcus-mcp.vercel.app/llms.txt)
- [Connect an MCP client](docs/clients.md) · [Setup skill](skills/arcus-setup/SKILL.md) · [Runtime instructions](docs/agent-prompt.md)
- [Self-host the gateway](docs/gateway.md) · [Team rollout](docs/integration.md) · [Product research](docs/product-research.md)
- [Architecture](techspec/ARCHITECTURE.md) · [Threat model](techspec/THREAT_MODEL.md) · [Audit log and verification](techspec/AUDIT.md)
- [Evaluation report](writeup/EVAL_REPORT.md) · [Live AgentDojo results](bench/results/agentdojo-live/README.md) · [Benchmark index](bench/README.md)
- [Local deployment stack](deploy/README.md) · [AWS deployment](deploy/AWS_DEPLOYMENT.md)

## Team and license

Team Dear_basketball, PICT Pune: Aarush Oak, Prathamesh Kinagi, Aayush Kulkarni, Arnav Kulkarni.

MIT License. See [LICENSE](LICENSE) and [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
