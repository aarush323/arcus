# SOC console

Status: **built**. This file owns the console's design decisions. The SOC console is the operator surface for Arcus; the gateway remains the enforcement point and does not depend on the console being online.

## 1. What it shows

| Panel | Content | Source |
|---|---|---|
| Live decision feed | one row per call: time, agent, tool, outcome (colour per outcome), top signal, risk, response action; click → full explanation, signals with field paths, policy rules, trust before/after | audit records |
| Outcome mix | counts of ALLOW / MONITOR / STEP-UP / BLOCK per agent over the last 5 / 60 minutes | audit records |
| Trust per agent | the trust score over time per agent with band lines, annotated at each signal that moved it | audit records (`trust_before_milli`, `trust_milli`) |
| Threat map | signals by family × agent heat grid; which channel the poison came from vs where the action was stopped | audit records |
| Audit integrity | chain status (verified up to seq N, last signed checkpoint, witness cosigned yes/no), refreshed every 5 s by running the verifier library incrementally | `internal/audit` verifier |
| Policy | loaded policy version and digest, last reload time and duration, reload history, policy catalog | audit `policy_reload` records, signed policy bundle |
| Latency | p50 / p99 per stage over the last minute | broker `/metrics` |
| Quarantine | recent sanitised/withheld results by hash, reason, agent (content itself never shown in the dashboard) | audit records |
| Approvals | pending step-up requests, required reviewers, individual votes and final decisions | approval store and broker events |
| Administration | named operators and roles, agent registry, certificate and key metadata, client connection settings | operator file, policy bundle, audit records |

The console never shows raw arguments, results or secrets: it shows only what the audit record holds (hashes, shapes, signal names, field paths). Forensic evidence briefs and investigation prompts are generated locally and copy only bounded identifiers, rule names and checkpoint status; they omit free-form explanations, arguments, replies and session material. The console does not send them to an AI provider.

## 2. How it works

- **Separate process and container** (`soc/`, Go): reads the audit log **read-only** from the shared volume and tails it; it never talks to the broker's request path, so it cannot slow or break enforcement. Latency panels read the broker's read-only `/metrics` endpoint.
- **Server:** Go `net/http` serving one static page plus a Server-Sent Events stream of new records (`/events`) and a JSON API (`/api/summary`, `/api/record/<seq>`, `/api/session`, approval and policy endpoints). Incremental chain verification uses the same `internal/audit` verifier as `zt-verify`, so "verified" on screen means the same thing as the CLI.
- **Front end:** one static HTML page with plain JavaScript and inline SVG charts (no framework, no build step, no CDN at runtime because the container has no internet). Light and dark themes. The landing page and console direct operators to decisions, agents, approvals, policy, certificates, audit, logs and telemetry.
- **Access:** binds to `127.0.0.1:8090` by default (`SOC_LISTEN_ADDR`) and supports TLS. Use `--operators-file` for named operators with `viewer`, `approver` or `policy-editor` roles and per-user token files, or `--auth-token-file` for a single local token. Approval votes and policy changes are bound to the authenticated identity. Approvals and policy editing each remain disabled unless their explicit flags and signing material are configured. The default deployment is read-only.
- **Approvals:** when enabled, the broker submits a step-up request over mTLS using a broker certificate with common name `broker`. Two distinct approvers are required; a duplicate vote from the same identity cannot complete the approval. Approvals bind to the exact request arguments and policy.
- **Policy:** when enabled, a `policy-editor` can inspect, publish and revert signed policy changes. The server verifies the envelope against the configured public keyring and still requires the editor's role; the read-only console cannot mutate policy.

## 3. Operator workflows

- **Investigate a decision:** filter the feed on a verdict or agent, select a row for its trace, policy rules, signals, trust change and audit record, then copy an evidence brief or investigation prompt for local review.
- **Review a step-up:** an `approver` inspects the pending request and its bound arguments, votes, and a second independent approver completes the four-eyes check.
- **Publish a policy change:** a `policy-editor` reviews the privilege diff, signs off within the console, and confirms the loaded bundle version in the audit stream after the reload interval.
- **Check deployment health:** confirm live streams, model readiness, audit verification and witness checkpoints before expanding traffic. Read-only logs remain sensitive and should be protected like write controls.
- **Roll back safely:** stop the affected agent, preserve evidence, restore the last approved rules under a higher bundle version, repeat tests and signing, then verify the reload. See [docs/integration.md](../docs/integration.md).

## 4. Tests

API handler tests on fixture audit logs; tests that no field outside the audit record's redacted set is ever served; the integrity panel matches `zt-verify` on the tamper suite fixtures; operator-role and per-user credential tests cover duplicate-vote rejection, viewer write denial, policy-editor checks and `/api/session`; approval and policy-editor tests cover enabled and read-only modes.
