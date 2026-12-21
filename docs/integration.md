# Roll out Arcus to one team

Start with one agent, one read-only tool and a staging MCP server holding synthetic data. Name a service owner who can stop traffic and a policy reviewer who can authorize changes. Expand only after both can reproduce an allowed call, a blocked call and a verified audit trail.

Follow [Self-host Arcus](gateway.md) for the deployment layout. Run the commands below from the source root.

## Set the trust boundaries

| Connection | Pilot configuration |
| --- | --- |
| Agent → broker | Expose only the broker's HTTPS `/mcp` endpoint to the agent. Set `ZT_TLS_CERT_PATH`, `ZT_TLS_KEY_PATH`, `ZT_TLS_CLIENT_CA_PATH` and `ZT_TLS_REQUIRE_CLIENT_CERT=true`. Issue a distinct client certificate per workload. |
| Issuer → broker | Set `ZT_TOKEN_ISSUER`, `ZT_TOKEN_AUDIENCE` and `ZT_JWKS_PATH` for offline verification. Map `ZT_TOKEN_AGENT_CLAIM` to a policy agent. Require short-lived `at+jwt` tokens bound to the client certificate with `ZT_TOKEN_REQUIRE_CNF=true`. |
| Broker → tool server | Set `ZT_UPSTREAM_URL` and `ZT_UPSTREAM_LABEL`. Configure `ZT_UPSTREAM_CA_PATH`, `ZT_UPSTREAM_CERT_PATH` and `ZT_UPSTREAM_KEY_PATH` for a separate broker identity. Restrict the upstream to that identity and block direct agent access. |
| Operator → broker | Keep the admin listener private. Restrict access to readiness, metrics, audit storage and the SOC console. Keep the policy signing key off the broker and give the witness separate key storage. |

The broker sees tool arguments and replies in plaintext during inspection. Treat quarantine contents, audit records and exported telemetry as sensitive. Set retention and access rules before introducing real data. Review trace attributes before enabling external export. Calls outside this route bypass Arcus.

See the [broker reference](../techspec/PROXY.md) and [gateway configuration](../deploy/compose.gateway.yml). Keep step-ups denied until a trusted approval service is available.

## Give operators individual access

Use a separate identity for every person who reviews requests. A shared credential cannot establish independent review.

For a team, run `zt-soc` with `--operators-file /run/arcus/operators.json` in place of `--auth-token-file`. Provide `--tls-cert` and `--tls-key`. Mount a regular JSON file with mode 0600 and a separate private token file per operator. Use high-entropy tokens from your secret manager. The following example contains only paths.

```json
[
  {"id":"oncall","role":"viewer","token_file":"/run/arcus/oncall.token"},
  {"id":"reviewer-a","role":"approver","token_file":"/run/arcus/reviewer-a.token"},
  {"id":"reviewer-b","role":"approver","token_file":"/run/arcus/reviewer-b.token"},
  {"id":"release","role":"policy-editor","token_file":"/run/arcus/release.token"}
]
```

Sign in over HTTPS with the exact ID and token using Basic auth, or use the token as a bearer credential. The server binds approval votes and policy mutations to that identity. All three roles can read the console. Only approvers can vote and only policy editors can publish or revert. Both features still require their own explicit enable flags and signing material. For approvals, configure `--tls-client-ca` with a dedicated broker CA and a broker certificate with common name `broker`. Only a verified broker can submit approval requests. Keep the read-only default when using an external signer.

Check `GET /api/session` for the active mode, ID, role and effective permissions. Verify a viewer cannot publish, a duplicate vote cannot complete an approval, and a different reviewer can. Rotate or revoke credentials by updating the mounted files and restarting the console. This file-based mechanism has no federated login or automatic provisioning. Protect access to read-only logs as well as write controls.

## Prepare a signed policy

Run the reference suite first.

```sh
go run ./cmd/zt-policy lint policy/acme.yaml
go run ./cmd/zt-policy test policy/acme.yaml policy/tests/acme_policy_test.yaml
```

Adapt the [policy](../policy/acme.yaml) and [cases](../policy/tests/acme_policy_test.yaml) to the actual agent claims, tool definitions and argument limits. Keep the default action at `BLOCK`. Review each tool schema against its owner-approved definition. Generate pins with `zt-policy pin`, include them in the bundle and enable `global.require_signed_pins`. Treat a changed schema as a new review.

To inventory a local tool definition or a complete MCP tools/list JSON result, run `go run ./cmd/zt-policy discover --definition tools.json --server core`. The command emits names and canonical SHA-256 digests without contacting a server. Review them against the owner-approved definitions before pinning. Discovery alone does not establish trust.

On the signing host, set the variables below to your approved file paths and signer ID. Increment `bundle_version` for every release. Review the privilege diff before signing.

```sh
go run ./cmd/zt-policy pin --definition "$TOOL_JSON" --server "$UPSTREAM_LABEL" --yaml
go run ./cmd/zt-policy lint "$CANDIDATE"
go run ./cmd/zt-policy test "$CANDIDATE" "$CASES"
go run ./cmd/zt-policy diff "$CURRENT" "$CANDIDATE"
go run ./cmd/zt-policy sign --key "$SIGNING_KEY" --key-id "$SIGNER_ID" \
  --in "$CANDIDATE" --out "$ENVELOPE"
go run ./cmd/zt-policy verify --keyring "$KEYRING" --in "$ENVELOPE"
```

Provision the trusted public keyring at `ZT_POLICY_PUBKEY_PATH` independently. Publish the verified envelope at `ZT_POLICY_PATH` by atomic rename within the same filesystem. Mount the containing directory so replacements are visible. Confirm the active version in the audit records after the reload interval. Retain the reviewed source, signed envelope and test results.

## Connect and test each role

Follow the [client guide](clients.md) or use the [setup skill](../skills/arcus-setup/SKILL.md). The [agent prompt](agent-prompt.md) describes runtime behavior. Policy enforcement stays in the broker.

For stdio clients, [arcus-mcp](../cmd/arcus-mcp) needs a stateful MCP upstream that returns an `Mcp-Session-Id` on initialization. Pass the gateway URL with `--url` and local file paths with `--ca`, `--cert`, `--key` and `--token-file`. Keep credentials out of prompts and version control. Confirm initialization and tool discovery before testing calls.

Use separate sessions and identities. These examples come from the Acme suite. Substitute equivalent cases for every pilot role.

| Role | Expected allow | Expected block or approval |
| --- | --- | --- |
| Finance | Bounded ledger query | Block wildcard query |
| HR | Single employee read during permitted hours | Block bulk export of 5,000 records |
| Cloud operations | Status read | Block administrator access grant |
| Security investigator | SIEM search | Require approval for host isolation with an incident ID |
| Customer support | Refund at the configured limit | Require approval above the limit |

Run writes only against fixtures. For refusals, check the verdict in `result._meta["io.zerotrust/verdict"]` and compare upstream invocation counts. A refused tool call can return HTTP success with `isError: true`. Require zero upstream executions for denied and unapproved calls. Also test a mismatched token and certificate, an out-of-role call and a synthetic poisoned reply. Verify the agent never receives the hidden instruction.

## Observe, verify and roll back

Monitor `/readyz` and `/metrics` on the admin listener. Compare latency and denial rates against the pilot baseline. Investigate unexpected allows, policy reload failures and gaps in witness verification before adding roles.

For the pilot, run the verifier against a consistent snapshot with independently trusted public keys and the witness anchor.

```sh
go run ./cmd/zt-verify check --log "$AUDIT_LOG" --pubkey "$AUDIT_PUB" \
  --checkpoints "$CHECKPOINTS" --witness-pubkey "$WITNESS_PUB" --anchor "$ANCHOR"
```

If a release grants unintended access, stop the affected agent and preserve the evidence. Restore the last approved rules under a **higher bundle version**, repeat the tests and signing steps, then publish and verify the reload. The [loader](../internal/policy/loader.go) rejects stale versions and recovers a version floor from the audit log. Keep that log intact. Resume only when the role checks and witness verification pass.
