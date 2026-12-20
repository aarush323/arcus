---
name: arcus-setup
description: Install, configure and verify Arcus, the inline zero-trust broker that sits between AI agents and their MCP tools (identity, least-privilege policy, injection and exfiltration detection, signed audit log). Use when the user asks to put MCP agents behind Arcus, run its demo, wire it to OpenTelemetry or Prometheus, export decisions to a SIEM, or change and reload its policy.
---

# Set up Arcus

You put the user's MCP agents behind Arcus with the real binaries in this repository (`broker`, `zt-verify`,
`zt-policy`, `zt-soc`). Show each plan before you apply it, run every check, and report what you verified.

## Rules

1. **Never see a secret.** Signing keys, agent tokens and JWKS private keys stay in files. Pass paths, never values,
   and never print or commit them.
2. **Plan, then apply.** Show the env vars, files and compose changes before you write them.
3. **Fail closed stays on.** Do not set `ZT_POLICY_ALLOW_UNSIGNED=true` or widen a policy to make a call pass. If a
   legitimate call is blocked, show the decision and its rule, and propose the narrowest policy change.
4. **Say what you did not verify.** A check you could not run is `not verified`, with the reason.

## Step 1: run the demo first

```bash
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.approver.yml up -d --build
sh scripts/demo.sh --compose
```

Compose publishes TLS on `127.0.0.1:8080` (gateway), `:8090` (console), and `:9090` (admin). The script drives the
scenario and prints the console URL. `docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.approver.yml down -v` removes the stack and its
volumes. A remote demo needs `ZT_PUBLIC_IP` in `deploy/demo.local.env` (see `deploy/demo.local.env.example`).

## Step 2: put real agents behind it

1. Point each MCP client at the broker instead of the tool server, with that agent's token:
   `"url": "http://<broker>:8080/mcp"`, header `Authorization: Bearer <token from the user's issuer>`.
2. Configure the broker (all environment variables; full list in `internal/config/config.go`):
   - `ZT_UPSTREAM_URL` (HTTP tool server) or `ZT_UPSTREAM_CMD` (stdio)
   - `ZT_TOKEN_ISSUER`, `ZT_TOKEN_AUDIENCE`, `ZT_JWKS_PATH`, `ZT_TOKEN_AGENT_CLAIM`
   - `ZT_POLICY_PATH` (and `ZT_POLICY_PUBKEY_PATH` for signed bundles)
   - `ZT_AUDIT_PATH`, `ZT_AUDIT_KEY_PATH`, `ZT_AUDIT_CHECKPOINT_DIR`
   - `ZT_APPROVER_URL` for step-up
3. Write a policy for the user's agents from `policy/acme.yaml` as the template: one agent block per identity, only
   the tools it needs, argument constraints for anything that sends data out or moves money.

## Step 3: check the policy before it goes live

```bash
zt-policy lint  policy.yaml
zt-policy test  policy.yaml policy-tests.yaml
zt-policy diff  current.yaml policy.yaml      # must say narrowed or unchanged unless the user approved a widening
zt-policy sign  --key ops.key --key-id ops --in policy.yaml --out policy.dsse
```

The broker reloads on SIGHUP or when the file changes; the reload is atomic and audited.

## Step 4: observability and SIEM

- Traces: `OTEL_EXPORTER_OTLP_ENDPOINT=http://<collector>:4318`, `OTEL_SERVICE_NAME=arcus-broker`,
  optional `OTEL_TRACES_SAMPLER=parentbased_traceidratio` with `OTEL_TRACES_SAMPLER_ARG`.
- Metrics: scrape `http://<broker>:9090/metrics` (`zt_stage_duration_seconds`, `zt_calls_total`, `zt_refusals_total`,
  `zt_detector_signals_total`, `zt_policy_reloads_total`, `zt_audit_append_failures_total`).
- SIEM: `zt-verify export --log audit.jsonl --pubkey audit.pub --format ocsf` (class 6003) or `ocsf-findings` (2004).
  The export verifies the chain first and refuses a tampered log.
- Console: `zt-soc --audit audit.jsonl --pubkey audit.pub --metrics-url http://<broker>:9090/metrics`.

## Step 5: verify and report

```bash
zt-verify check --log audit.jsonl --pubkey audit.pub --checkpoints checkpoints/
```

Report: which agents are behind the broker, the policy digest, one test call per agent with its verdict, the
`zt-verify` result, and every check marked `not verified` with its reason.
