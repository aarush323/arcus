<p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg"><source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg"><img alt="Arcus" src="assets/logo-light.svg" width="240"></picture></p>

<p align="center">
Arcus is an inline zero-trust broker for AI agent tool calls. It sits between agents and their Model Context Protocol (MCP) tool servers, checks every call before the tool runs, and scans every tool reply before the agent reads it.<br>
Written in Go, it runs its detection models on CPU with ONNX Runtime, fully offline.
</p>

<p align="center"><strong>Winner, Techfest IIT Bombay × Zscaler ZeroTrust AI 2026</strong></p>

<p align="center"><a href="#demo">Demo</a> · <a href="#evaluation-and-benchmarks">Benchmarks</a> · <a href="#latency-and-concurrency">Performance</a> · <a href="#architecture">Architecture</a> · <a href="#integrations-and-telemetry">Integrations</a> · <a href="#quickstart">Quickstart</a></p>

<a id="demo"></a>

## Demo

<img alt="Arcus landing page" src="writeup/demo-pack/png/observability/00-landing.png" width="100%">

<p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="writeup/demo-pack/png/dark/01-overview.png"><source media="(prefers-color-scheme: light)" srcset="writeup/demo-pack/png/light/01-overview.png"><img alt="Arcus SOC console: overview and live enforcement flow" src="writeup/demo-pack/png/light/01-overview.png" width="100%"></picture></p>

The SOC console (`zt-soc`) reads the signed audit stream and shows live decisions, the enforcement path of each call, block reasons, agent trust scores and the state of the audit chain.

[Watch the two-minute demo on YouTube](https://youtu.be/jPyeh9O6WY4)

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

Full methodology and confidence intervals: [writeup/EVAL_REPORT.md](writeup/EVAL_REPORT.md).

### Audit integrity

| Check | Result |
|---|---|
| Internal tamper suite (`TestTamperSuiteD9`) | 13 of 13 tamper attacks caught |
| Bronze Sentinel audit test (`sentinel audit test`) | 5 of 5 tamper modes caught: modify, delete, insert, reorder, truncate |
| Runner calls recorded in the log | 435 of 435, none missing |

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
| **Go** | The broker, witness, verifier, policy CLI and SOC console are Go binaries. |
| **ONNX Runtime** | Runs the fine-tuned classifier on CPU inside the broker. |
| **Docker** | Distroless broker image and Compose stacks for local, multi-MCP, scale and AWS deployments. |
| **Prometheus** | `/metrics` on the admin port, with per-stage latency histograms. |
| **Grafana** | Pre-provisioned Arcus dashboard on top of Prometheus ([deploy/docker-compose.observability.yml](deploy/docker-compose.observability.yml)). |
| **OpenTelemetry** | OTLP trace export, with trace context carried across calls. |
| **Elastic Common Schema 8.11** | `zt-verify export --format ecs` converts a verified audit log to ECS 8.11. |
| **OCSF** | `zt-verify export --format ocsf` (OCSF 6003) or `ocsf-findings` (OCSF 2004). |

<p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="writeup/demo-pack/png/dark/09-telemetry-connectors.png"><source media="(prefers-color-scheme: light)" srcset="writeup/demo-pack/png/light/09-telemetry-connectors.png"><img alt="Arcus SOC console: telemetry and connectors" src="writeup/demo-pack/png/light/09-telemetry-connectors.png" width="100%"></picture></p>

SIEM export is a read-time conversion: the stored records and the hash chain are not modified, and sequence numbers, chain hashes, agent trust scores and MITRE ATLAS technique tags are kept.

## Capabilities and controls

**Core enforcement**

- **Identity.** Offline JWT verification bound to the client certificate; client tokens are never forwarded upstream, and each agent can use its own upstream credentials.
- **Signed policy.** Only Ed25519-signed policy bundles load. Bundles reload atomically on `SIGHUP` or a poll, without a restart.
- **Tool pinning.** Tool definitions are hash-pinned at startup. A tool that changes its definition or description is hidden from the agent until an operator reviews and signs the change.
- **Data loss prevention.** Gitleaks secret rules, checksum-validated PII recognizers (Aadhaar, PAN, phone) and cross-call taint tracking stop secrets and personal data from leaving through a later call.
- **Hardened runtime.** Read-only root filesystem, all Linux capabilities dropped, admin endpoints on loopback, no outbound internet.
- **Threat model.** 145 controls across 42 threat scenarios, mapped to the OWASP LLM Top 10, OWASP Agentic and MITRE ATLAS ([techspec/THREAT_MODEL.md](techspec/THREAT_MODEL.md)).

**Operator controls**

- **Four-eyes approval console.** High-risk actions such as payments and vendor bank-account changes need two distinct approvers in the `zt-soc` console; a second sign-off from the same person is rejected. Approvals are bound to the exact request and policy.
- **Rule-level shadow mode.** A rule marked `shadow: true` is evaluated and recorded in the audit log and SOC stream, but does not change the verdict, so a new rule can be tried on live traffic before it enforces.
- **Per-session call budgets.** `max_calls_per_session` caps the number of tool calls in one agent session, so a runaway loop stops at the broker. Rate and concurrency caps apply per agent as well.
- **Trusted invoice and vendor payment matching.** With `verify_trusted_payment: true`, the broker records invoices and vendors from trusted reads. A payment whose amount or bank account disagrees with the trusted invoice is blocked even when the text contains no attack keywords; a payment against an invoice the session never read needs step-up.
- **Adaptive trust and policy advisor.** Each agent has a live trust score that drops on anomalies and raises scrutiny, without weakening hard blocks. `zt-policy suggest` mines verified audit logs for stricter rules, which take effect only after an operator signs them.
- **OCSF and ECS 8.11 export.** Verified audit logs convert to OCSF or Elastic Common Schema 8.11 on demand.
- **Multi-MCP routing.** One broker can route `/mcp/core` and `/mcp/hr` to separate upstream servers, each with its own server-scoped tool pins ([deploy/docker-compose.multimcp.yml](deploy/docker-compose.multimcp.yml)).
- **Potion-first classifier cascade.** With `ZT_CLASSIFIER_CASCADE_THRESHOLD` above 0, cleanly benign ASCII text whose rule and embedding scores are both low skips the ONNX classifier.

## Quickstart

You need Docker with Compose v2. Run from the repository root:

```sh
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.approver.yml up -d --build
sh scripts/demo.sh --compose
```

The first build downloads the Go modules, ONNX Runtime and the models pinned in [deploy/models.lock](deploy/models.lock). The approver override enables the two-person approval step used by the demo; without it the SOC console is read-only and step-ups are denied. `scripts/demo.sh --compose` runs the baseline calls, quarantines an injected email, blocks attacks before execution and walks through a four-eyes step-up.

The SOC console is at `https://127.0.0.1:8090/console`. The stack uses its own demo CA; [deploy/README.md](deploy/README.md) covers signing in, sending a call by hand and custom ports.

Verify the audit chain, including the witness co-signature and anchor:

```sh
docker compose -f deploy/docker-compose.yml exec broker /usr/local/bin/zt-verify check \
  --log /var/lib/zt/audit/audit.jsonl \
  --pubkey /var/lib/zt/public/audit.pub \
  --checkpoints /var/lib/zt/audit/checkpoints \
  --witness-pubkey /var/lib/zt/public/witness.pub \
  --anchor /var/lib/zt/witness/anchor
```

Stop the stack and remove its volumes:

```sh
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.approver.yml down -v
```

Development checks and benchmarks:

```sh
make check       # gofmt, go vet, race tests, threat-model count check (what CI runs)
make bench-all   # evaluation suites with the shipped configuration
```

## Repository layout

| Path | Contents |
|---|---|
| `cmd/broker` | The inline MCP broker, including the Sentinel Sandbox adapter |
| `cmd/zt-soc`, `soc/` | SOC console server and web UI, including the four-eyes approval console |
| `cmd/zt-verify` | Offline audit-chain verifier and OCSF / ECS export |
| `cmd/zt-policy` | Policy signing, linting, tests, tool pins and the tightening-only advisor |
| `cmd/zt-witness` | Witness sidecar that co-signs audit checkpoints |
| `internal/` | Gateway, identity, policy, detection, decisions, sessions, audit, quarantine, approvals, telemetry |
| `policy/` | Signed Acme and Sentinel policy bundles and declarative policy tests |
| `sim/` | AcmeSim: simulated 26-tool enterprise MCP server, token issuer and approver |
| `deploy/` | Distroless images, Compose stacks (local, approver, scale, multi-MCP, AWS, observability), pinned models |
| `scripts/demo.sh` | Scripted demo against the local or a remote stack |
| `bench/`, `train/` | Evaluation harness, result summaries, AgentDojo runner, training scripts |
| `techspec/` | Design specs: architecture, threat model, proxy, policy, detection, decisions, audit, evaluation, SOC |
| `writeup/` | Proposal, evaluation report, Bronze proof, diagrams, demo pack |
| `submission/` | Frozen competition package |

## Documentation

- [Architecture](techspec/ARCHITECTURE.md)
- [Threat model](techspec/THREAT_MODEL.md)
- [Deployment and demo](deploy/README.md) · [AWS deployment](deploy/AWS_DEPLOYMENT.md)
- [Evaluation report](writeup/EVAL_REPORT.md) · [Live AgentDojo results](bench/results/agentdojo-live/README.md) · [Benchmark index](bench/README.md)
- [Audit log and verification](techspec/AUDIT.md)
- [Setup skill for coding agents](skills/arcus-setup/SKILL.md)

## Team and license

Team Dear_basketball, PICT Pune: Aarush Oak, Prathamesh Kinagi, Aayush Kulkarni, Arnav Kulkarni.

MIT License. See [LICENSE](LICENSE) and [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
