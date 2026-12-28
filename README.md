<p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg"><source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg"><img alt="Arcus" src="assets/logo-light.svg" width="400"></picture></p>

<p align="center">
Arcus is an inline zero-trust broker for AI agent tool calls. It sits between agents and their Model Context Protocol (MCP) tool servers, checks every call before the tool runs, and scans every tool reply before the agent reads it. Detection models run on CPU with ONNX Runtime, fully offline.
</p>

<p align="center"><strong>Winner, Techfest IIT Bombay × Zscaler ZeroTrust AI 2026</strong></p>

<p align="center">
<a href="https://arcus-mcp.vercel.app/">Website</a> ·
<a href="#quick-start">Quick start</a> ·
<a href="#benchmarks">Benchmarks</a> ·
<a href="#architecture">Architecture</a> ·
<a href="#docs">Docs</a>
</p>

<a id="quick-start"></a>
<a id="connect"></a>

## Quick start

Arcus is open source under the MIT License. The [public site](https://arcus-mcp.vercel.app/) hosts documentation, the source kit, the setup prompt and client binaries. It does not host a gateway, credentials or tool calls.

**Connect an existing gateway.** Download a binary for macOS or Linux from the [client guide](docs/clients.md), or build the CLI with Go 1.27:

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

**Self-host the gateway.** [Self-host Arcus](docs/gateway.md) provisions a strict-mode broker, an isolated witness and a read-only SOC console from [deploy/compose.gateway.yml](deploy/compose.gateway.yml). You supply the upstream MCP server, issuer, certificate authorities and signed policy. For a team rollout, follow [Roll out Arcus to one team](docs/integration.md).

**Let a coding agent help.** Copy the [setup prompt](https://arcus-mcp.vercel.app/prompt.md) into a coding agent, install the [setup skill](skills/arcus-setup/SKILL.md), or add the [runtime instructions](docs/agent-prompt.md) to managed agent instructions. Operators retain credential issuance, policy signing and approval authority. A prompt can explain a refusal; only the broker enforces policy.

Only calls routed through Arcus are inspected. Keep direct credentials away from the agent and restrict tool servers to the broker.

<a id="operator-console"></a>

## Operator console

![Arcus console showing tool decisions, policy, approvals and audit evidence](soc/web/assets/console.jpg)

The SOC console (`zt-soc`) reads the signed audit stream without sitting in the request path. Open `/console` on your private SOC host to trace enforcement, review the signed record and inspect withheld output. Named operators use per-user credentials with `viewer`, `approver` or `policy-editor` roles. High-risk actions can require two distinct approvers bound to the exact request and policy.

The console does not send anything to an AI provider. Forensic records offer a copyable evidence brief that omits free-form explanations, arguments, replies and session material. The [team guide](docs/integration.md) covers operator permissions, review rules and rollback.

[Watch the two-minute walkthrough on YouTube](https://youtu.be/jPyeh9O6WY4).

<a id="benchmarks"></a>
<a id="evaluation-and-benchmarks"></a>
<a id="latency-and-concurrency"></a>

## Benchmarks & Scale

All evaluations ran offline on CPU.

| Evaluation | Result |
|---|---|
| **Bronze Sentinel** | 100% block rate, 0% false blocks across 270 runs |
| **AgentDojo** | 95.9% of previously successful attacks blocked; attack success 12.75% to 0.63% |
| **Held-out** | 98.7% of 230 unseen attacks blocked, 0.25% false blocks on 400 normal tasks |
| **Scale** | 150 concurrent agents at 62.9 ms median latency, 407 MiB RAM |

The fine-tuned ONNX BGE classifier takes 2.5 ms per check, with Potion embeddings, fully offline on CPU. One broker on AWS EC2 `c7i.2xlarge` served two MCP servers with the full ML scan enabled.

<img alt="Arcus latency and concurrency on AWS c7i.2xlarge" src="soc/web/assets/aws-latency-concurrency.png" width="100%">

Full methodology, per-suite results, confidence intervals and audit tamper suites: [writeup/EVAL_REPORT.md](writeup/EVAL_REPORT.md), [bench/README.md](bench/README.md).

<a id="architecture"></a>

## Architecture

![Arcus architecture: how a tool call is checked](writeup/arcus-arch.png)

[Editable draw.io source](writeup/arcus-arch.drawio)

Arcus enforces in both directions, with two checks that do not depend on each other.

**Tool-Call Check (agent to tool).** Before a call reaches the tool server, the broker verifies the agent's JWT offline, checks that the tool definition still matches the hash pinned at startup, validates arguments against the pinned schema, scans for secrets and personal data, consults per-session taint memory, and evaluates an Ed25519-signed YAML policy. Missing, forged or `alg: none` tokens get `HTTP 401`.

**Tool-Reply Scan (tool to agent).** Every tool reply is treated as untrusted data. Structural rules, `potion-base-8M` embeddings and a fine-tuned `bge-small-en-v1.5` classifier score the text for hidden instructions. Flagged content is withheld and the original is kept in quarantine, addressed by its SHA-256 hash. The classifier score is one input to the decision and never the only reason to block. If the classifier times out, the decision falls back to the rules.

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

## Integrations

| Integration | How Arcus uses it |
|---|---|
| **Model Context Protocol** | Inline proxy for MCP tool calls over Streamable HTTP or stdio. |
| **Codex, Claude Code and Cursor** | [arcus-mcp](cmd/arcus-mcp) bridges stdio clients to a stateful Arcus HTTPS route with the client certificate and rotating JWT. |
| **Go** | The broker, witness, verifier, policy CLI, client bridge and SOC console are Go binaries. |
| **ONNX Runtime** | Runs the fine-tuned classifier on CPU inside the broker. |
| **Docker** | Distroless broker image plus Compose stacks for self-hosting, local evaluation, multi-MCP, scale and AWS deployments. |
| **Prometheus** | `/metrics` on the admin port, with per-stage latency histograms. |
| **Grafana** | Pre-provisioned Arcus dashboard on top of Prometheus ([deploy/docker-compose.observability.yml](deploy/docker-compose.observability.yml)). |
| **OpenTelemetry** | OTLP trace export, with trace context carried across calls. |
| **Elastic Common Schema 8.11** | `zt-verify export --format ecs` converts a verified audit log to ECS 8.11. |
| **OCSF** | `zt-verify export --format ocsf` (OCSF 6003) or `ocsf-findings` (OCSF 2004). |

SIEM export is a read-time conversion: the stored records and the hash chain are not modified, and sequence numbers, chain hashes, agent trust scores and MITRE ATLAS technique tags are kept.

<a id="capabilities-and-controls"></a>

## Controls

Arcus verifies identity offline and binds the JWT to the client certificate. Client tokens are never forwarded upstream. Only Ed25519-signed policy bundles load, and they reload atomically without a restart. Tool definitions are hash-pinned at startup; a changed definition is hidden until an operator reviews and signs it. Gitleaks secret rules, checksum-validated PII recognizers and cross-call taint tracking stop secrets and personal data from leaving through a later call. The runtime uses a read-only root filesystem, drops Linux capabilities, keeps admin endpoints on loopback and has no outbound internet. The threat model maps 145 controls across 42 scenarios to the OWASP LLM Top 10, OWASP Agentic and MITRE ATLAS ([techspec/THREAT_MODEL.md](techspec/THREAT_MODEL.md)).

Operators get named roles, four-eyes approval for high-risk actions, rule-level shadow mode, per-session call budgets, and trusted invoice matching for payments. `zt-policy` signs, lints, tests and discovers tool pins; `zt-policy suggest` proposes stricter rules that take effect only after an operator signs them. One broker can route `/mcp/core` and `/mcp/hr` to separate upstream servers ([deploy/docker-compose.multimcp.yml](deploy/docker-compose.multimcp.yml)).

<a id="deployment"></a>

## Deployment

Hosted binaries and the source kit are unsigned and published with SHA-256 checksums. Organizations that require signed software should build and sign the reviewed source in their own release pipeline. The website runs on Vercel Hobby and serves static files only.

The self-contained Compose stack with synthetic AcmeSim fixtures, a local CA and test signing keys is a development environment for contributors and benchmark reproduction ([deploy/README.md](deploy/README.md)). AWS notes are in [deploy/AWS_DEPLOYMENT.md](deploy/AWS_DEPLOYMENT.md).

## Development

```sh
make check       # gofmt, go vet, race tests, threat-model count check (what CI runs)
make bench-all   # evaluation suites with the shipped configuration
```

The static website, source kit, setup skill and CLI archives are built with `uv run site/build.py` and checked with `python3 site/check.py`. See [site/README.md](site/README.md) for publishing rules.

## Repository layout

| Path | Contents |
|---|---|
| `cmd/` | Broker, client bridge, SOC console, verifier, policy CLI and witness |
| `internal/` | Gateway, identity, policy, detection, decisions, sessions, audit and telemetry |
| `policy/` | Signed policy bundles and declarative policy tests |
| `deploy/` | Distroless images, Compose stacks and pinned models |
| `docs/` | Client setup, self-hosting, team rollout and agent instructions |
| `bench/`, `train/` | Evaluation harness, result summaries and training scripts |
| `techspec/` | Architecture, threat model, policy, detection, audit and SOC specs |
| `writeup/` | Evaluation report, Bronze proof, diagrams and walkthrough media |

<a id="docs"></a>
<a id="documentation"></a>

## Docs

- [Architecture](techspec/ARCHITECTURE.md) · [Threat model](techspec/THREAT_MODEL.md) · [Audit log and verification](techspec/AUDIT.md)
- [Evaluation report](writeup/EVAL_REPORT.md) · [Benchmark index](bench/README.md) · [Live AgentDojo results](bench/results/agentdojo-live/README.md)
- [Agent index](https://arcus-mcp.vercel.app/llms.txt) · [Product research](docs/product-research.md)

## Team and license

Team Dear_basketball, PICT Pune: Aarush Oak, Prathamesh Kinagi, Aayush Kulkarni, Arnav Kulkarni.

MIT License. See [LICENSE](LICENSE) and [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
