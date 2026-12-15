# Arcus Zero-Trust Audit

**Date:** 2026-12-15  
**Baseline (confirmed with owner):** 6 unified zero-trust principles derived from NIST SP 800-207 (7 tenets) and CISA Zero Trust Maturity Model v2 (5 pillars + 3 cross-cutting capabilities).  
**Scope:** Arcus-owned normal broker path (`cmd/broker`), policy, identity, transports, upstreams, audit/witness, SOC, and the shipped compose stack. The organizer-provided Sentinel Sandbox Python harness is covered separately in [ISSUES.md](ISSUES.md) (`SNT-*` constraints and `SA-*` Arcus adapter issues).  
**Method:** static code/config review, review of the original organizer `sentinel-sandbox` v1.1.0 Python zip, `docker compose config`, and `go test ./...` (all packages passed). No live exploit was run in this pass. No code was changed.

**Correction note (post-audit):** The original Sentinel Sandbox zip is an organizer-provided Python reference environment/harness, not Arcus code. The Go Sentinel mode added in commit `850aa98` is Arcus's own broker implementation of the published broker contract, not a Python-to-Go migration of the sandbox. Contract-mandated Sentinel behaviors (dev tokens, `X-Sentinel-*` headers, localhost HTTP URLs, unsigned-bool approver API, runtime catalog reload, raw `tools/list`) are organizer constraints, not Arcus defects, and have been moved out of Arcus's verdict into [ISSUES.md](ISSUES.md). Arcus-specific Sentinel adapter bugs (`SA-01`–`SA-06`) remain tracked separately.

**Status legend:** PASS / PARTIAL / FAIL / N/A. A principle is marked PARTIAL when the design has real strengths but one or more zero-trust requirements are not enforced end-to-end.

---

## 1. Verdict summary

| # | Principle | Verdict | Bottom line |
|---|---|---|---|
| 1 | **No implicit trust** — every actor, tool, service and data source is untrusted by default | ❌ **FAIL** | Strong default-deny policy core, but trust-anchor private keys are readable by the broker and SOC, tool pins default to trust-on-first-use, the app network is flat, and the demo tool server accepts unauthenticated direct calls (Arcus not guaranteed sole path). |
| 2 | **Per-request authentication and authorization** | ❌ **FAIL** | JWT validation is well built, but bearer tokens travel over plaintext with replay allowed, notifications are unauthenticated, step-up approvals are unsigned booleans, and token verification keys are loaded once at startup with no rotation/retirement. |
| 3 | **Dynamic, context-aware least privilege** | ⚠️ **PARTIAL** | Policy engine, classification, taint, DLP, flows and step-up rules are substantial. Request-side ML failure fails open for writes, signed pins are off, passthrough methods are unscanned, **truncated inspection (>2,000 leaves / 1 MiB) is not enforced**, post-dispatch failures don't report "outcome unknown"/idempotency, policy rollback protection is process-local, and URI/session-scope edge cases remain. |
| 4 | **Secure all communication regardless of network location** | ❌ **FAIL** | Internal MCP, upstream, approver, admin and SOC traffic is plaintext HTTP; TLS is optional; there is no mTLS; admin/SOC have no auth; the edge relay is raw TCP; Host allowlisting is not configured; tool server has no broker-only auth. Tracing is off by default but permits plaintext OTLP HTTP when configured. |
| 5 | **Assume breach: continuous monitoring, integrity, containment** | ⚠️ **PARTIAL** | Excellent audit-chain/witness design and runtime hardening on the broker, but witness failures are fail-open, witness recovery after restart can leave checkpoints unwitnessed, SOC does not cryptographically verify witness cosignatures, completion-audit errors are ignored (incomplete log can look intact), and key-file checks are incomplete. |
| 6 | **Data-centric protection & governance** | ⚠️ **PARTIAL** | Strong DLP, classification, redaction, quarantine and hashed audit args. But SOC/admin expose data without auth, normal approval responses are unauthenticated/plaintext (Sentinel sends raw args per organizer contract), key custody collapses under broker/SOC compromise, audit outcomes can be missing, and governance has unsafe defaults. |

**Overall:** **Not yet zero-trust compliant for Arcus-owned deployment surface.** The core broker code contains many strong controls, but the shipped compose deployment breaks several trust boundaries under an assume-breach model. Organizer-owned Sentinel Sandbox constraints are excluded here and listed separately in [ISSUES.md](ISSUES.md).

---

## 2. Findings

### P0 — Critical

#### ZT-01 — Trust-anchor private keys are readable by the broker and SOC
**Principles:** 1, 2, 5, 6

**Evidence**
- `deploy/docker-compose.yml:37-76` writes `issuer.json` (issuer signing key), `policy.key` (policy signing key), `audit.key`, witness key, JWKS, and agent tokens into one `zt_keys` volume; all keys are chowned to UID 65532 (lines 69-75), with `issuer.json` and `policy.key` mode 0600.
- `deploy/docker-compose.yml:196-201` mounts the whole `zt_keys` volume read-only into the broker.
- `deploy/docker-compose.yml:268-270` mounts the same whole volume read-only into the SOC container; `deploy/Dockerfile.soc:15` runs SOC as UID 65532 — the owner of those private keys.
- The broker also reads `ZT_AUDIT_KEY_PATH`, `ZT_POLICY_PATH`, `ZT_JWKS_PATH`, and can read `/var/lib/zt/keys/finance.token` and `hr.token` (mode 644, lines 75).
- `README.md`/`THREAT_MODEL.md` say a real deployment keeps the policy signing key off the broker host, but the shipped compose stack does not.

**Impact**
A compromised broker or SOC can:
- sign arbitrary policy bundles with `policy.key` (bypassing TB4);
- mint arbitrary agent JWTs for any identity with `issuer.json` (bypassing TB1);
- read agent bearer tokens directly;
- rewrite audit checkpoints with `audit.key` (the broker already needs this key; SOC should never have it).

This collapses identity, policy and audit trust anchors into one compromise domain.

**Fix**
- Give each service only the files it needs using separate volumes/subpaths (or a secrets manager): broker gets audit key, public trust anchors, and its own upstream credential; SOC gets public keys and the read-only audit log only.
- Generate and keep issuer/policy signing keys outside the broker host; never mount them into broker or SOC.
- Run SOC under a different UID from key owners and rotate all keys currently bundled in the demo volume.

---

#### ZT-02 — Step-up approval is not cryptographically bound or authenticated
**Principles:** 1, 2, 3, 4

**Evidence**
- `internal/gateway/gateway.go:42-67`: `ApprovalRequest` carries `DecisionID`, `AgentID`, `Tool`, `ArgsSHA256`, `ArgsShape`, `ExpiresAt`, etc.; `ApprovalAnswer` contains only `Approved`, `ApproverID`, `Reason`.
- `internal/gateway/call.go:195-234` (especially 214-227): after the approver returns `Approved: true`, the broker re-evaluates policy with `HasBoundApproval: true` without checking that the answer references the same decision, argument hash, tool, policy digest, or unexpired nonce.
- `internal/approve/approve.go:29-70`: plain HTTP client; no client authentication, no mTLS, no request signature, no response signature; it simply decodes a JSON bool.
- `deploy/docker-compose.yml:158-159` configures `ZT_APPROVER_URL: "http://approver:9001/approve"`; the approver service (lines 116-128) has no TLS/auth and shares `zt_internal` with the tool server and every other service.
- `internal/sandbox/broker.go:537-569` repeats this pattern because the organizer approver contract is unsigned bool + raw args (`SNT-05`); not counted as an Arcus defect in judge mode.
- `README.md:42` claims `STEP_UP_VALIDATION` is a "cryptographically bound out-of-band human approval". That is not true for the normal broker implementation or the organizer Sentinel contract; scope or correct the claim (ARC-13).

**Impact**
An on-path attacker on the plaintext approval channel or a compromised approver can spoof an approval and unlock payments, payroll, IAM, firewall, production deploy, or other high-impact calls; a generic `{"approved":true}` is enough. Normal mode sends only hashes/shapes, never raw arguments (`gateway.go:42-54`; raw args are Sentinel-only per organizer contract). The demo approver is configured `deny-all`, which limits current demo exploitability; ordinary network membership alone does not forge the broker's response.

**Fix**
- Approval receipt signed by the approver (Ed25519/JWS) and verified by the broker against a pinned approver public key.
- Bind signature payload to at least: decision ID, agent ID, tool name, canonical argument hash, policy bundle digest, expiry, and single-use nonce; reject mismatches/replays/expiry.
- Require HTTPS with pinned server identity and/or mTLS, or a local authenticated IPC channel; forbid plain `http://` approver URLs outside explicit tests.
- Fail closed if the approver is unauthenticated, unreachable, or returns an unverifiable receipt.

---

#### ZT-03 — Plaintext transport, unauthenticated admin/SOC, missing Host validation
**Principles:** 1, 2, 4, 6

**Evidence**
- `deploy/docker-compose.yml:155` (`http://acmesim:9000/mcp`), `:159` (`http://approver:9001/approve`), `:251-273` (SOC listens on `0.0.0.0:8090`, scrapes `http://broker:9090/metrics`), `:275-296` (raw `socat` TCP relay with no TLS/HTTP parsing, publishing MCP, admin and SOC on host loopback).
- Broker TLS is optional and unset in compose: `internal/config/config.go:158-162`, `cmd/broker/main.go:183-199`; the broker logs `tls=false` and serves plaintext HTTP.
- `internal/upstream/http.go:61-95` accepts both `http` and `https`, has no mTLS or pinned server key; `internal/approve/approve.go:35-40` also accepts plain HTTP.
- `internal/transport/admin.go:7-55` serves `/healthz`, `/readyz`, `/metrics` with no auth/TLS; `soc/server.go:86-103` serves all dashboard pages/APIs/SSE with no auth and `cmd/zt-soc/main.go:34-65` has no TLS or auth flags.
- `internal/config/config.go:130-133` defaults `ZT_ALLOWED_HOSTS` to empty; `internal/transport/http.go:147-161` only rejects `Origin` if present and only checks `Host` when the allowlist is set. `deploy/docker-compose.yml` sets neither `ZT_ALLOWED_HOSTS` nor `ZT_ALLOWED_ORIGINS`, despite `techspec/PROXY.md:52` saying compose sets Host validation.
- `internal/telemetry/trace.go:55-90` disables tracing when no endpoint is set (default off), but accepts an `http://` OTLP endpoint with no TLS enforcement when configured.

**Impact**
- Passive/on-path attacker on the Docker network or local host can read bearer JWTs, upstream tokens, approvals, tool arguments/results crossing the broker, SOC decision data, and metrics.
- Any container on `zt_internal` can reach the unauthenticated admin listener, SOC API/SSE stream, and approver directly.
- DNS-rebinding/browser-origin risk remains because Host is unchecked and no explicit allowed Hosts are configured.

**Fix**
- Require TLS (or mTLS) for broker↔upstream, broker↔approver, SOC↔broker, and host↔edge; replace raw `socat` with a TLS-terminating authenticated reverse proxy or terminate TLS in the broker and use a TLS-aware relay.
- Authenticate admin/SOC (at least bearer/mTLS or a local authenticated unix socket); do not expose admin/SOC to every container on the app network.
- Default `ZT_ALLOWED_HOSTS` to safe localhost/service names rather than "unchecked"; set `ZT_ALLOWED_ORIGINS` and Hosts in compose; fail closed on unknown Hosts.
- Require `https://` for upstream/approver/telemetry outside explicit loopback dev mode.

---

#### ZT-04 / ZT-05 — Reclassified: organizer-provided Sentinel Sandbox (not an Arcus defect)
The original Sentinel Sandbox zip is the organizer's Python reference harness (`sentinel-sandbox` v1.1.0). Its contract explicitly mandates static per-run dev tokens from `$SENTINEL_CATALOG_DIR/agents.yaml`, `X-Sentinel-Agent`/`X-Sentinel-Run` headers, HTTP localhost tool/approver endpoints, an unsigned-boolean approver API, mtime-hot-reloaded catalog files, and forwarding/filtering `tools/list`; the reference Python `broker_kit.py` implements the same model. Those constraints are tracked as `SNT-*` in [ISSUES.md](ISSUES.md), not counted against Arcus.

Arcus's own Go Sentinel adapter was written from scratch against the broker contract (commit `850aa98`), not migrated from Python. Its adapter-specific issues are tracked separately as `SA-01`–`SA-06` in [ISSUES.md](ISSUES.md): ephemeral sandbox audit key across restarts, redirect-following upstream client, looser JSON parsing, untested withhold-to-sanitize path, missing args/output in sandbox audit records, and unbounded per-run scope maps. Normal-broker findings below are unaffected.

---

### P1 — High

#### ZT-06 — Bearer token replay is enabled by default and no sender constraint exists
**Principles:** 2, 4

**Evidence**
- `internal/config/config.go:171` defaults `ZT_TOKEN_REPLAY_MODE=allow_reuse`; `deploy/docker-compose.yml:172` explicitly sets `allow_reuse`.
- `internal/identity/verifier.go:160-165`: replay store is consulted only in `single_use` mode; tokens with sensible `exp`/`iat`/`jti` are accepted repeatedly for up to `ZT_TOKEN_MAX_TTL` (1h).
- `techspec/THREAT_MODEL.md` R9 admits DPoP is not built.
- Plaintext transport (ZT-03) makes token theft trivial on-path.

**Impact**
A stolen agent JWT can be replayed from another connection/agent for its remaining TTL; single-use mode is only in-memory and resets on restart. This is not sender-constrained proof of possession.

**Fix**
- Prefer DPoP or mTLS-bound tokens per request; if not possible, default to short-lived single-use tokens and document the contract dependency, especially once TLS is enforced.
- At minimum enforce TLS so bearer tokens are not exposed in transit; consider binding tokens to session/agent workload and rotate keys via a watched JWKS.

---

#### ZT-07 — Notifications bypass authentication in the normal gateway
**Principles:** 2, 3

**Evidence**
- `internal/gateway/gateway.go:215-224`: after the audit-health check, `KindNotification` is routed directly to `g.notification(ctx, rc, out)` without calling `identify`.
- `internal/gateway/protocol.go:200-213`: `notifications/initialized` looks up a session by `streamKey(rc.in)` and calls `g.d.Upstream.Notify(ctx, si.principal, ...)` without verifying the supplied token or matching the principal. `cancel` (lines 216-229) similarly looks up `byClient` by session ID and request ID and cancels any tracked upstream call without authentication.
- `internal/gateway/gateway.go:192-214` only checks `Audit.Healthy`; no auth is performed for notifications.

**Impact**
Any caller who knows/guesses an `Mcp-Session-Id` can inject `notifications/initialized` into another principal's upstream session or cancel another agent's in-flight call without a token. Even if session IDs are hard to guess, this violates "authenticate every request".

**Fix**
- Run `identify` for notifications (and responses where applicable) and bind them to `si.principal` (and the session) before any upstream action.
- Require authenticated session ownership for cancellation; reject unauthenticated notifications with 401/403.

---

#### ZT-08 — Request-side ML timeout fails open for write/external/admin calls
**Principles:** 3, 5

**Evidence**
- `internal/gateway/call.go:179-182`: if `req.MLFailed != nil`, the broker only sets `MarkUntrusted = true` and raises the outcome to `AllowWithMonitoring`, regardless of tool effect, trust source, or classification.
- `internal/policy/eval.go:89-102` defines `FailModeFor`: ML failures fail open only for `read` + `internal_trusted` + resolved class `<= Internal`; everything else is `fail_closed_block`.
- `FailModeFor` is never consulted by the gateway (grep shows no gateway call); `FailModeTriggered` is not populated anywhere in the audit path.
- `internal/sandbox/broker.go:364-367` has the same always-MONITOR behavior; this is an Arcus Sentinel adapter gap, tracked with the Sentinel adapter work.

**Impact**
An attacker who can saturate the classifier fair queue or induce a timeout can cause a high-risk write/external/admin call with suspicious arguments to execute at `MONITOR` instead of being blocked. This contradicts POLICY §4.3/D14 and the fail-closed design goal.

**Fix**
- Use `ev.FailMode` / `FailModeFor` in `decideRequest`: on request-side ML failure, block when the fail mode is `fail_closed_block`; only allow the MONITOR degrade for the narrow read/internal/trusted case.
- Record `fail_mode_triggered` in the audit record and add tests for write/external/admin request classifier timeout.

---

#### ZT-09 — Tool/definition governance: TOFU pins, unscanned resource/prompt metadata, unscanned passthrough
**Principles:** 1, 3, 5

**Evidence**
- `policy/acme.yaml:10-14` sets `require_signed_pins: false` and contains no `pins:` block or `pin_sha256` entries. (Sentinel `tools/list` is organizer contract/reference behavior `SNT-04`, excluded here.)
- `internal/gateway/pins.go:120-122, 217-244`: when the bundle pins nothing, the first definition seen is trusted and pinned; later changes are blocked, but the initial definition is trust-on-first-use (TOFU). **Signed server instructions are not enforced on first sight:** `pins.go:330-355` accepts the first observation (`p.instrHash == ""`) even when it does not match a signed `pins.instructions` value.
- `internal/gateway/list.go:55-64`: `resources/list`, `resources/templates/list`, and `prompts/list` are only filtered by prefix/name; their descriptions/metadata are not scanned or pinned. `TODO.md:101` acknowledges this gap.
- `internal/gateway/lifecycle.go:232-245`: `passthrough` relays policy-listed custom methods with `ScanMode` not applied ("known gap: relayed unscanned"). Current bundles have `passthrough_methods: []`, so this is a latent bypass if enabled.

**Impact**
A compromised upstream can present a clean-scanning poisoned definition first (classifier miss) and it becomes trusted without operator-approved hashes; malicious instructions in resource/prompt descriptions reach the agent unscanned; enabling passthrough disables inspection entirely.

**Fix**
- Ship signed `pins:` for every approved tool and instructions, set `require_signed_pins: true`, and fail startup/reload if the active bundle has no pins for the upstream catalogue.
- Scan/pin resource and prompt definitions (or strip untrusted descriptions before returning them); implement `ScanMode` enforcement or reject passthrough methods.

---

#### ZT-10 — Witness fail-open, witness recovery loses last witnessed size, SOC verification gap
**Principles:** 5, 6

**Evidence**
- `internal/audit/writer.go:631-672`: if the witness is unavailable or rejects a checkpoint, the writer logs a warning, persists a broker-only checkpoint without cosignature, appends `witness_unavailable`, and remains healthy. `Gateway.Ready` / `/readyz` only checks `Audit.Healthy()`.
- `internal/audit/writer.go:836-838` restores only `lastCheckpointSize`, not `lastWitnessedSize`, while checkpoint submission depends on `lastWitnessedSize` (`writer.go:635-650`); the witness persists its own size and requires `old_size == lastSize` (`cmd/zt-witness/main.go:112-123`). After broker restart, growing checkpoints can be rejected and remain unwitnessed indefinitely while the broker serves. Startup does not cross-check existing log against checkpoints/anchor.
- `soc/integrity.go:26-55`: SOC's `audit.VerifyOptions` never sets `WitnessPubkeyPath` or anchor; `cmd/zt-soc/main.go:34-55` exposes no such flags. `soc/integrity.go:142-171` decides `WitnessCosigned` by searching the latest checkpoint text for a signature line containing the word "witness" — no cryptographic verification.
- `deploy/docker-compose.yml:63-66, 196-201`: broker-owned `anchor/` directory is writable by the broker; only the witness `state/` directory is in a different UID. The official README verification uses `state/witness.state`, which is good, but the anchor copy is not immutable against broker compromise.
- **Correction:** Compose does **not** regenerate audit/witness keys on every `up`: `zt-bench audit-keygen` returns early when the private key already exists (`cmd/zt-bench/main.go:62-64`). The restart problem is witness recovery state, not key regeneration.

**Impact**
An attacker who can block the witness socket or trigger witness rejection gets the broker to keep serving with only broker-signed checkpoints; after restart, the missing `lastWitnessedSize` can make the witness reject every subsequent growing checkpoint while the broker keeps serving; the SOC dashboard can show a false sense of witness/verification because it does not verify the witness signature.

**Fix**
- Make witness/anchor health part of readiness and fail closed for actions when a configured witness is unavailable; never silently downgrade to broker-only checkpoints.
- Restore `lastWitnessedSize` from witness/checkpoint state and fail closed on consistency rejection; cross-check existing log against checkpoints at broker startup.
- Verify witness cosignatures and anchor checkpoints in SOC (pass `--witness-pubkey` and `--anchor`); keep witness state/keys separate from broker-owned paths and make anchor append-only from the broker's perspective.

---

#### ZT-11 — Key-file permission checks omit trust anchors and credentials
**Principles:** 5

**Evidence**
- `internal/config/keymode.go:20-29` checks only `ZT_AUDIT_KEY_PATH`, `ZT_POLICY_PUBKEY_PATH`, and `ZT_TLS_KEY_PATH`.
- Missing from `KeyFiles()`: `ZT_JWKS_PATH` (identity verification trust anchor — a group/world-writable file lets a local attacker add a signing key), `ZT_UPSTREAM_TOKEN_PATH`, per-agent `ZT_UPSTREAM_TOKEN_DIR/*.token` (secret upstream credentials, no mode check), `ZT_TLS_CERT_PATH`, and witness/SOC key material.
- `cmd/zt-witness/main.go:237-255` loads its private key without any mode check; `zt-policy` also reads private keys without mode enforcement.

**Impact**
A local attacker with write access to JWKS can add a key and forge any agent token; readable upstream token files leak broker credentials; witness/SOC key files can be overly permissive without refusal.

**Fix**
- Extend `KeyFiles` to cover JWKS (non-secret, reject group/world write), upstream token file and token directory entries, TLS cert, and any other key material; apply checks in witness startup too; ensure owner-only modes on secrets.

---

#### ZT-12 — Flat application network and stdio upstream shares the broker's filesystem
**Principles:** 1, 4, 5

**Evidence**
- `deploy/docker-compose.yml:112-128, 202-203, 297-299`: `acmesim` (untrusted tool server), `approver`, `broker`, `soc`, `zt-witness`, `issuer-init`, and `edge` all share `zt_internal`; there is no per-service network policy. `acmesim`/`approver` lack `read_only`, `cap_drop`, and `no-new-privileges` hardening present on broker/witness/edge.
- Compromise of `acmesim` lets the attacker reach unauthenticated `broker:9090` (admin/metrics), `soc:8090` (dashboard), and `approver:9001` (approve endpoint) inside the network.
- `internal/upstream/stdio.go:400-405`: stdio upstream children are started with the broker's same UID/GID and no filesystem/namespace isolation. Environment is filtered (`buildChildEnv`), but the child can read the broker's mounted files (including `/var/lib/zt/keys` in compose and audit/quarantine directories) unless the deployment happens to isolate them externally.
- `internal/upstream/stdio.go:650-677` logs upstream stderr lines up to 64 KiB/s into broker logs; that content is untrusted and may contain secrets/PII (the redacting logger may not catch arbitrary data).

**Impact**
The tool server is treated as untrusted in the threat model, yet on the network it can directly interact with administrative and approval endpoints; a stdio tool server runs with the broker's filesystem authority and could read keys/audit data or tamper with broker-writable volumes.

**Fix**
- Split networks per trust zone (e.g., broker↔upstream only; admin/SOC on a management network; approver isolated; broker has no route to SOC/admin except explicit); apply `read_only`, `cap_drop: [ALL]`, `no-new-privileges` to simulator/approver containers too.
- For stdio upstreams, run the child with a dedicated unprivileged UID, read-only minimal root, no key/audit mounts, seccomp/no-new-privileges, and resource limits (or require HTTP upstream with mTLS).
- Redact/limit upstream stderr before logging.

---

### P2 — Medium

#### ZT-13 — Resource URI normalization and per-session limit scope
**Principles:** 3, 5

**Evidence**
- `internal/gateway/list.go:297-307` (`uriAllowed`) only rejects literal `..` and uses prefix/contains checks; it does not percent-decode or canonicalize paths. `internal/gateway/lifecycle.go:197-207` (`resourceClass`) matches raw prefixes against raw URIs; `internal/policy/eval.go:672-748` canonicalizes tool arguments (slashes/backslashes/literal `..`) but does not decode percent-encoding or Unicode normalization.
- A URI such as a `file:///finance/%2e%2e/security/...` path can pass the finance prefix allowlist while an upstream that decodes `%2e%2e` serves a different path; classification may also differ from the resource actually returned.
- Policy rate limits and `max_step_ups_per_session` are stored in per-session state (`internal/detect/request.go:354-381`, `internal/gateway/protocol.go:80-100`, `internal/gateway/sessions.go:14-16`). An agent can open up to 16 concurrent sessions and rotate them to multiply rate/step-up budgets; in-memory taint/trust/step-up/replay state resets on broker restart.

**Impact**
Potential authorization bypass/classification mismatch for resource reads; per-agent policy limits can be multiplied by session rotation; restart resets adaptive trust/taint/replay protections.

**Fix**
- Canonicalize and reject percent-encoded traversal/ambiguous Unicode for resource URIs before allowlist/classification checks; enforce classification on the normalized URI; consider treating upstream-supplied URI as untrusted when returned.
- Enforce rate limits/step-up budgets at the verified agent/principal level (not only per client-created session), or bind/limit session creation and account for total sessions; persist or safely reset security state across restarts.

---

#### ZT-14 — Governance, supply chain, and data-hygiene gaps
**Principles:** 5, 6

**Evidence**
- Base images are mutable tags, not digest-pinned: `deploy/Dockerfile.broker:8,20`, `deploy/Dockerfile.soc:5,12`, `deploy/Dockerfile.witness:9,16`; `alpine/socat:1.8.0.3` in compose is version-tagged, not digest-pinned. (Model downloads are checksum-verified by `deploy/fetch-models.sh`, which is good.)
- Insecure modes are selectable by env without an explicit production guard: `ZT_POLICY_ALLOW_UNSIGNED`, `ZT_TOKEN_REPLAY_MODE=allow_reuse`, no TLS, empty `ZT_ALLOWED_HOSTS`, missing witness/anchor, `ZT_DETECTORS=none`, shared upstream token.
- Broker policy volume is writable by the broker (`deploy/docker-compose.yml:196-201`), and signed reloads can expand privileges; the reload is audited (`policy_privilege_expanded`) but not gated by an independent approval.
- `internal/gateway/call.go:326-329` relays upstream JSON-RPC error objects to the agent without scanning; upstream-controlled error text is untrusted data.
- `internal/telemetry/trace.go:55-90` disables tracing when no endpoint is set (default off), but permits plaintext OTLP HTTP collector endpoints when configured (metadata only, still a communication/data-governance gap).
- `soc/server.go:155` uses a CSP with `script-src 'unsafe-inline'` and `style-src 'unsafe-inline'`; combined with unauthenticated SOC access, defense in depth is limited.

**Impact**
Supply-chain drift can replace trusted binaries/interfaces without review; misconfiguration can silently disable zero-trust controls; operational metadata can leak in plaintext; signed but privilege-expanding policy changes lack separation of duties.

**Fix**
- Pin base images by digest, add image/SBOM verification, and document/update process for bumping digests.
- Add a production-mode config check that refuses insecure combinations unless an explicit `ZT_DEV_INSECURE=true` is set.
- Make policy volume read-only to the broker; require an explicit operator approval (separate key) for privilege-expanding signed reloads.
- Scan/sanitize upstream error text before returning it; require HTTPS for OTLP; tighten SOC CSP and add auth.

---

### Additional findings from follow-up review (ARC-14–ARC-17 / ZT-15–ZT-18)

These were added from the reviewer's "DOT" feedback and independently verified against the code by **Gemini 4 Neon** on the **Antigravity_Benzene** provider (`gemini-4-neon-high`) on 2026-12-15. **GPT-6.3 Astra** (`codex` / `gpt-6.3-astra`, reasoning high) then performed a full independent six-principle review, agreed with the six verdicts, confirmed ARC-14–ARC-17, corrected several factual overclaims (witness key regeneration, normal approval raw args, telemetry default, SOC paths), and added ARC-18/ARC-19 and `SA-07`–`SA-09`; all corrections are applied below and maintained in [ISSUES.md](ISSUES.md).

#### ZT-15 (ARC-14) — P0 Critical — Tool server is unauthenticated in the demo; Arcus is not guaranteed to be the only path to tools
**Principles:** 1, 2, 4  
**Evidence:** `sim/server/service.go:156-169` serves MCP on both `/mcp` and `/` with no token/mTLS check and `DisableLocalhostProtection: true` (`:160-163`); `cmd/acmesim/main.go:26-34,66-68` accepts `--http` and serves plaintext `ListenAndServe`; `deploy/docker-compose.yml:93-94` passes `--http :9000` and `:87-114` puts AcmeSim on shared `zt_internal`; broker env (`:150-195`) sets `ZT_UPSTREAM_URL: "http://acmesim:9000/mcp"` with no `ZT_UPSTREAM_TOKEN_PATH`/`ZT_UPSTREAM_TOKEN_DIR`. Sibling containers on `zt_internal` can call the tool server directly and bypass Arcus/audit; host callers cannot because `zt_internal` is internal-only and `edge` forwards only broker/SOC ports (`:286-296`). **Broker code also lacks upstream mTLS client-cert support:** `internal/config/config.go:19-46` has no client-cert config and `internal/upstream/http.go:83-95` builds a transport without `TLSClientConfig`; it supports only static bearer tokens. (The organizer Sentinel tool server requires the broker credential; this is Arcus's AcmeSim/demo path, marked test-only in `cmd/acmesim/main.go:1-2`.)  
**Impact:** Arcus evaluates only calls routed through it; without tool-server-side authentication and network isolation, direct writes/egress are invisible to policy and audit.  
**Fix:** Add broker-side upstream mTLS support plus tool-server-side broker verification (mTLS client cert or broker-only credential), rejecting all other callers; broker-only network for the tool server; require credential/trust-anchor at tool-server startup; integration-test that direct calls fail.

#### ZT-16 (ARC-15) — P1 High — Token verification keys are loaded once at startup; no rotation/retirement process
**Principles:** 2, 5  
**Evidence:** `internal/identity/verifier.go:84-91` loads JWKS once; `internal/identity/jwks.go:30` states `KeySet` is immutable at startup; `cmd/broker/main.go:114-117` builds the verifier once; no JWKS watcher/reload/retirement exists. Policy `Reload` re-reads `PubkeyPath` (`internal/policy/loader.go:116-132`), but `pollOnce` only stats the policy bundle path (`loader.go:353-385`), so a keyring-only edit needs SIGHUP or a bundle change. **Upstream token rotation is also ineffective for cached clients:** `internal/upstream/multi.go:131-159` reads `<agentID>.token` on each call but returns an existing client without comparing/updating its token; only idle eviction refreshes it (`multi.go:175-183`).  
**Impact:** Rotating or retiring a signing key requires a restart, losing session/state continuity; a running broker keeps accepting a retired/compromised key's tokens until restarted; active upstream clients retain obsolete credentials.  
**Fix:** Watch/reload JWKS atomically (or SIGHUP/poll), support overlapping old/new keys during a grace window, reject retired `kid`s immediately, audit key-set changes, and document the rotation runbook; rebuild cached upstream clients when their token changes.

#### ZT-17 (ARC-16) — P1 High — Post-dispatch failures are ambiguous; no "outcome unknown"/idempotency, plus two companion bugs
**Principles:** 3, 5  
**Evidence:** `internal/gateway/call.go:499-521`: after forwarding, timeout/transport errors return plain-text `isError` with no `_meta`, `outcome`, `decision_id`, or `operation_id`; structured `v` (line 510) is discarded (`_ = v`, line 519). Pre-execution `refusal()` is structured JSON + `_meta` (`internal/gateway/util.go:166-186`), so this is not wire-identical to a block, but it is indistinguishable from an ordinary tool-side failure and still lacks outcome-unknown; cancellation returns no response (`call.go:512-514`). **Companion bug 1:** `internal/upstream/http.go:134,184,229` wraps errors with `%w: %v`, stripping `context.DeadlineExceeded`; `call.go:503` misclassifies HTTP timeouts as `upstream_error` instead of `timeout`. **Companion bug 2:** if a write executes and `scanResult` withholds the result (ML timeout non-read `call.go:379-384` or `ActionWithhold`), `call.go:334-336` replies with `refusal()` — `"status":"blocked","verdict":"BLOCK"` — identical to a pre-execution block despite execution. `internal/gateway/util.go:125-155` mints a fresh upstream JSON-RPC ID per attempt and forwards no stable operation/idempotency key; `sim/server` mutating tools have no dedup (`impl_finance_hr.go:139-157`, `impl_tickets_crm.go:87-101`, `service.go:203-209`).  
**Impact:** If a refund/payment/write executes upstream but the reply times out, is withheld, or is cancelled, the agent sees a failure or BLOCK and may retry, duplicating the side effect; it cannot distinguish "blocked before execution" from "executed, result unknown". Distinguish confirmed execution with withheld output from genuinely unknown execution (Astra nuance).  
**Fix:** Return an explicit structured `outcome: "unknown"` (distinct from pre-execution blocked) with `decision_id` and a stable `operation_id`; never return `refusal()`/BLOCK after a write was dispatched. Fix HTTP error wrapping to `%w`/`errors.Join` so timeouts classify correctly. Generate `operation_id` before dispatch and require tool-server idempotency/dedup; tell agents not to blind-retry; record pending reconciliation; never auto-retry writes inside the broker. **Use durable globally unique IDs:** `DecisionID` is `dec_<BrokerID>_<process-local counter>` (`internal/gateway/gateway.go:167-169`) with fixed compose `ZT_BROKER_ID` (`deploy/docker-compose.yml:164`), so IDs recur after restart; switch to UUID/ULID or epoch-bound IDs for reconciliation.

#### ZT-18 (ARC-17) — P1 High — Completion-audit errors are ignored; tamper-evident log can be complete-looking but missing outcomes
**Principles:** 5, 6  
**Evidence:** `internal/gateway/call.go:288-338` durably logs `call_dispatched` for non-read tools and blocks if that fails (`:290-298`), but `completeCall` ignores `g.audit`'s error (`_ = g.audit(...)`, line 482) and callers still return the result (`call.go:327-338,511-520`, `lifecycle.go:189-194`). `g.audit` logs and calls `Metrics.AuditAppendFailed()` (`internal/gateway/util.go:222-244`; Prometheus `zt_audit_append_failures_total`, JSON `audit_append_failures` in `internal/telemetry/metrics.go:164-166,407`). Reachable while `Healthy()` stays true: `auditBudget` timeout while queued (`internal/audit/writer.go:282-294,454-460`) or validation/`MaxRecordBytes` failure (`writer.go:469-474,564-566`) leaves `healthy=true` and later records chain with contiguous seq; `writeAndSync` failure flips unhealthy for future requests (`writer.go:494-501`, `gateway.go:211-214`) but the in-flight response is still delivered. Read calls (`lifecycle.go:136-195`) have no pre-dispatch record, so a failed completion append leaves zero record while returning data. **Non-tool completion gap:** `lifecycle.go:184-186` returns non-result upstream errors (e.g., `prompts/get`/`resources/read`) without `completeCall`, so they have no completion audit. No reconciler exists (`internal/audit/verify.go:101-485` verifies chain/checkpoints/anchors only; SOC has none).  
**Impact:** An intact hash chain can hide missing outcomes; operators cannot tell whether the action executed, and retrying to fill the log could double-execute a write.  
**Fix:** Treat completion-audit failure as `audit_incomplete`/degraded: post-dispatch writes return `outcome: "unknown"` and reconcile without retrying; **read calls fail closed and withhold the result** if completion cannot be durably appended. Audit non-tool upstream errors too; use durable globally unique IDs; add unmatched-`call_dispatched` checks to `zt-verify`/SOC plus a dedicated alert/SIEM signal, and reconcile against the tool server's side-effect ledger/idempotency records. Never re-execute a write merely to close the audit gap; add failure-injection tests for write, read and non-tool paths.

#### ZT-19 (ARC-18) — P0 Critical — Incomplete inspection can release or execute unscanned content
**Principles:** 1, 3, 5, 6  
**Evidence:** `internal/detect/fields/fields.go:20-25,64-93` stops extraction at 2,000 leaves or 1 MiB and turns the cap into `Result.Truncated` (not an error). `internal/detect/response.go:53-57` propagates `Truncated`, but `internal/gateway/call.go:358-433` never checks `rres.Truncated`; upstream responses may be up to 8 MiB (`internal/upstream/http.go:25`). On requests, `internal/detect/request.go:126-128` emits `scan_truncated` as a non-hard availability signal whose family weight is 0 (`internal/decide/tables.go:78-81`).  
**Impact:** Large/high-leaf-count results or arguments can hide injection, secrets, taint or malicious instructions beyond the scan cap; the broker executes/delivers content it did not fully inspect.  
**Fix:** Fail closed on truncation for requests and responses (withhold/block or require explicit policy/step-up); align upstream size limits with scan caps or fully stream/chunk inspection; never treat `scan_truncated` as non-blocking by default; add boundary tests with malicious content after 2,000 leaves/1 MiB.

#### ZT-20 (ARC-19) — P1 High — Signed policy rollback protection is process-local
**Principles:** 1, 3, 5  
**Evidence:** `internal/policy/loader.go:68-77` creates a fresh store at startup; `loader.go:172-180` checks `bundle_version` monotonicity only when an old snapshot exists. After restart an older valid signed bundle is accepted.  
**Impact:** A compromised broker/volume or operator mistake can replay an old signed policy with weaker rules/pins after restart while signatures still verify.  
**Fix:** Persist an independently protected minimum accepted version/digest (audit chain/witness state or separate signed monotonic counter), refuse lower versions on startup/reload, audit policy loads, and test old-bundle replay after restart.

**Astra Sentinel adapter additions:** `SA-05` raised to High (checkpoint failure can corrupt log/state continuity), plus new `SA-07` (catalog stale-cache/classification fail-open + unsigned local policy), `SA-08` (Sentinel taint accounting key mismatch), `SA-09` (Sentinel `Executed=false` on unknown upstream errors + missing upstream response-ID validation) in [ISSUES.md](ISSUES.md).

---

## 3. What is already strong (keep and build on this)

- **JWT/JWKS verification:** algorithm pinning (`EdDSA`/`RS256` only), `typ`/`iss`/`aud`/`exp` checks, max TTL, required `iat`, forbidden `jku`/`x5u`/`jwk`, per-key algorithm binding, `kid` required, RSA minimum size (`internal/identity/verifier.go:106-199`, `jwks.go:120-160`).
- **Strict JSON-RPC codec and limits:** duplicate-key/UTF-8/depth/size enforcement and re-encoding in `internal/jsonrpc/strict.go:43-77`; body/header/session caps in transport.
- **Default-deny policy core:** signed DSSE bundles with strict YAML decode, monotonic versions, lints L01-L10, agent allowlists/forbids, classification ceilings, argument rules, flows, time windows, rates, fail-mode derivation (`internal/policy/eval.go`, `validate.go`, `dsse.go`, `loader.go`).
- **Pinning/rug-pull design (when enabled):** canonical hash pinning, schema text/icon scanning, instruction pinning/drift, signed re-approval, cross-server collision handling (`internal/gateway/pins.go`, `list.go`, `lifecycle.go`).
- **Data-plane protections:** DLP/gitleaks rules, PII, taint/provenance, response sanitization, quarantine store mode 0600 using `os.Root`, schema validation, notification scanning and rate limiting, SSRF/redirect refusal in normal upstream/approver clients.
- **Audit design:** canonical JCS records, SHA-256 chain, fsync before replies for writes, RFC 6962 checkpoints, independent witness state/socket design, offline verifier, redacting logger; `go test ./...` passes.

---

## 4. Recommended remediation order (no product expansion)

1. **P0-1 (ZT-01):** Split key volumes/secrets and rotate all demo keys. Broker/SOC must never read issuer or policy signing keys; SOC must not read any private key.
2. **P0-2 (ZT-02):** Replace boolean approval with signed, bound, single-use approval receipts; verify signature/binding/expiry before executing; require TLS/mTLS for approver.
3. **P0-3 (ZT-03):** Enforce TLS/mTLS on every link, authenticate admin/SOC, replace raw edge relay with authenticated TLS termination, enable Host/Origin allowlists, require HTTPS outside explicit dev mode.
4. **P0-3b (ARC-14 / ZT-15):** Make the tool server accept calls only from Arcus (mTLS or broker-only credential) and isolate it on a broker-only network so Arcus is provably the sole path to tools.
5. **P0-3c (ARC-18 / ZT-19):** Make incomplete inspection fail closed (enforce `Truncated` on requests/responses, align size caps or stream/chunk, stop treating `scan_truncated` as non-blocking).
6. **P0-4 (Sentinel adapter, separate from organizer constraints):** Fix Arcus-owned `SA-*` items in [ISSUES.md](ISSUES.md), including High items: persist sandbox audit key, repair writer state/checkpoint failure handling, fail-closed catalog/classification, taint accounting by sink class, accurate execution/response-ID validation, disable redirects, strict parsing, withhold tests, audit args/output, bound run scope maps. Do not break the frozen organizer broker/audit contract (`SNT-*`).
7. **P1 (ZT-06–12, ARC-15–17, ARC-19 / ZT-16–18, ZT-20):** Default to single-use/DPoP-or-mTLS sender-constrained identity; fix `single_use` expiry leeway; add live JWKS rotation/retirement and upstream-token refresh; authenticate notifications; fail closed on request ML timeout for non-read calls; enable signed pins, enforce first-seen signed instructions, scan/pin resource/prompt metadata (or disable passthrough); persist policy version floor; add explicit outcome-unknown + durable operation/idempotency IDs for post-dispatch failures and fix the two companion bugs; stop ignoring completion-audit errors and add reconciliation alerts; make witness fail-closed with correct `lastWitnessedSize` recovery and SOC verification; fix key-mode coverage; isolate app networks and stdio children.
8. **P2 (ZT-13/14):** Canonicalize resource URIs, move limits to principal scope, pin base images, add production-mode config guard, sanitize upstream errors, enforce TLS for OTLP, tighten SOC CSP.

---

## 5. Out of scope / N/A

- **CISA Devices pillar:** Arcus has no managed endpoint fleet; endpoint-specific controls are N/A. Device pillar was assessed only as agent/workload and container runtime posture.
- **Host/kernel/container-runtime compromise, base LLM compromise, pure chat-channel attacks, out-of-band agent network exfiltration:** explicitly out of scope in `techspec/THREAT_MODEL.md` §2 and remain outside this audit.
- **Live penetration/exploit testing:** this audit is static evidence review plus the existing test suite; no live attack harness was run against a running compose stack.
