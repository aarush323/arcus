# Container deployment

This directory builds the broker image (`Dockerfile.broker`), the SOC console image (`Dockerfile.soc`) and the test-only AcmeSim image (`Dockerfile.sim`). `docker-compose.yml` wires them into a self-contained local evaluation stack with synthetic fixtures.

For a self-hosted gateway with your own upstream, PKI, signed policy and read-only console, use [docs/gateway.md](../docs/gateway.md) and [compose.gateway.yml](compose.gateway.yml) instead. That stack denies step-ups and keeps the console read-only.

## Run the local evaluation stack

The scripted evaluation needs the approver override for its two-person approval step. This grants the SOC access to local test signing keys and enables policy editing. The base configuration keeps the SOC read-only and denies step-ups. Run these commands from the repository root.

```sh
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.approver.yml up -d --build
sh scripts/demo.sh --compose
```

`scripts/demo.sh` does not build the images. With `ZT_PUBLIC_IP` unset it talks to this Compose stack. Copy `deploy/demo.local.env.example` to `deploy/demo.local.env` and set `ZT_PUBLIC_IP` when the same script should target a remote broker (`--tailscale`). Stop and delete volumes with:

```sh
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.approver.yml down -v
```

### Open the current console

Use [the local console](https://127.0.0.1:8090/console?theme=dark) with the host port selected by `ZT_SOC_PORT`. This stack uses its own demo CA. For HTTP Basic authentication use `arcus` as the username and the stack's SOC token as the password. On macOS, this copies the password to the clipboard without printing it. Run it in the same Compose environment as the stack.

```sh
docker compose -f deploy/docker-compose.yml cp soc:/var/lib/zt/soc-keys/soc.token - | tar -xO -f - | tr -d '\r\n' | pbcopy
```

Clear the clipboard after signing in. Open **Overview & flow**, filter on **Quarantined** and select **Trace** on an email read. Use **Follow latest** to return to the stream.

## Services

| Service | Image | Role |
|---|---|---|
| `issuer-init` | `Dockerfile.sim` | one-shot: creates the test issuer key and JWKS (`issuer.json`, `jwks.json`), the audit signing keypair (`audit.key`, `audit.pub`), the witness keypair (`witness.key`, `witness.pub`) and sample tokens (`finance.token`, `hr.token`) in separate key volumes, sets the key modes the broker accepts, prepares the witness volume, then exits |
| `acmesim` | `Dockerfile.sim` | simulated Acme Global MCP tool server, `:9000/mcp`, 26 tools, side-effect ledger at `/var/lib/acmesim/effects.jsonl`. It loads `deploy/demo-inject.json`, which plants one prompt injection in support-inbox message `MSG-003-0004`; remove the `--inject` lines in the compose file for clean data |
| `approver` | `Dockerfile.sim` | step-up approver stub, `:9001/approve`, mode `deny-all` |
| `broker` | `Dockerfile.broker` | the broker: MCP on `:8080/mcp`, admin `/readyz` and `/metrics` on `:9090`; limited to 4 vCPU and 8 GB. Its root filesystem is read-only, with tmpfs on `/tmp` and `/run`; the audit, quarantine and anchor volumes are its only writable paths. It refuses to start if a key file is group- or world-readable (TM-41 S2) |
| `zt-witness` | `Dockerfile.witness` | offline witness sidecar (AUDIT D4): its own container, UID 65533 and Ed25519 key. It verifies each of the broker's signed checkpoints (C2SP + RFC 6962 consistency proof) and appends a cosignature to its own state file on the `zt_witness` volume. A rollback or a split view is rejected. The socket is mode `0660`, reachable only by the broker's group |
| `soc` | `Dockerfile.soc` | SOC dashboard on `:8090`, reads `https://broker:9090/metrics` over mTLS. The approver override also enables signed approvals and policy edits |
| `edge` | `alpine/socat:1.8.0.3` | TCP relay that publishes the broker and the SOC on the host's loopback interface (see below) |

## Network layout

The broker uses three internal networks. It reaches the SOC and edge relay on `zt_ingress`, AcmeSim on `zt_upstream`, and the standalone approver on `zt_approval`. Only `edge` also joins the external-facing bridge. It forwards encrypted traffic from these loopback ports.

| Host address | Target | Variable | Default |
|---|---|---|---|
| `127.0.0.1:8080` | `broker:8080` (MCP) | `ZT_EDGE_PORT` | `8080` |
| `127.0.0.1:9090` | `broker:9090` (admin) | `ZT_ADMIN_PORT` | `9090` |
| `127.0.0.1:8090` | `soc:8090` (dashboard) | `ZT_SOC_PORT` | `8090` |

The three host ports are the only published ports, and each reads its variable from the environment of the `docker compose` command, so a second stack can run beside one that holds the defaults:

```sh
export COMPOSE_PROJECT_NAME=arcus-demo ZT_EDGE_PORT=18080 ZT_ADMIN_PORT=19090 ZT_SOC_PORT=18090
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.approver.yml up -d
```

`scripts/demo.sh --compose` calls the published gateway with the local CA and client certificate. Run the evaluation and cleanup commands in the same shell so they target the same project and ports.

The alternative was to attach the broker itself to a non-internal network; that gives the broker a route out. With the relay, the only container with a route out runs socat as an unprivileged user with a read-only filesystem and no capabilities. The broker dials only `ZT_UPSTREAM_URL` and `ZT_APPROVER_URL`. The ports are bound to 127.0.0.1, so they are not reachable from other machines.

## Send a call by hand

Mint a token with the test issuer (agents are defined in `policy/acme.yaml`: `finance`, `hr`, `cloud_ops`, `security_investigator`, `customer_support`):

```sh
COMPOSE="docker compose -f deploy/docker-compose.yml"
mkdir -p /tmp/arcus-demo-tls
$COMPOSE run --rm --no-deps -T --entrypoint sh issuer-init -c 'cat /shared/public/ca.crt' > /tmp/arcus-demo-tls/ca.crt
$COMPOSE run --rm --no-deps -T --entrypoint sh issuer-init -c 'cat /shared/issuer/pki/client.crt' > /tmp/arcus-demo-tls/client.crt
$COMPOSE run --rm --no-deps -T --entrypoint sh issuer-init -c 'cat /shared/issuer/pki/client.key' > /tmp/arcus-demo-tls/client.key
chmod 600 /tmp/arcus-demo-tls/client.key
TOKEN=$($COMPOSE run --rm --no-deps -T --entrypoint acmesim-issuer issuer-init \
  --mint --keys /shared/issuer/issuer.json --cert-thumbprint /shared/issuer/pki/client.crt \
  --agent finance --task-id manual-1)

curl -sS --cacert /tmp/arcus-demo-tls/ca.crt --cert /tmp/arcus-demo-tls/client.crt --key /tmp/arcus-demo-tls/client.key \
  -X POST https://127.0.0.1:8080/mcp \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -H 'Mcp-Protocol-Version: 2026-07-28' \
  -H 'Mcp-Method: tools/call' \
  -H 'Mcp-Name: ledger_query' \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ledger_query","arguments":{"query":"Northwind","range_days":90,"limit":5},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}'
```

A refused call returns `isError: true` with the verdict in `result._meta["io.zerotrust/verdict"]`. `acmesim-issuer --variant` mints attack tokens (`expired`, `wrong_audience`, `wrong_typ`, `alg_none`, `hs256_public_key`, `unknown_kid`, `missing_sub`, `unknown_agent`). The finance agent has a `time_window` with `outside_action: STEP_UP`; outside it calls need step-up approval, which this stack's approver denies. The finance window spans nearly the whole day. HR requests outside 07:00–20:00 UTC require approval, so the scripted baseline may pause and report policy blocks.

## Verify the audit chain

The broker image includes `/usr/local/bin/zt-verify` and `/usr/local/bin/zt-policy`, and `zt-witness` cosigns every checkpoint. Verify the whole chain, the witness cosignature and the anchor:

```sh
docker compose -f deploy/docker-compose.yml exec broker /usr/local/bin/zt-verify check \
  --log /var/lib/zt/audit/audit.jsonl \
  --pubkey /var/lib/zt/public/audit.pub \
  --checkpoints /var/lib/zt/audit/checkpoints \
  --witness-pubkey /var/lib/zt/public/witness.pub \
  --anchor /var/lib/zt/witness/anchor
```

Without the last two flags it checks the local chain and checkpoints only, and a broker key that had been stolen could have rewritten history. With them, the witness state on the `zt_witness` volume contradicts any rewrite.

## Attack theatre

`sh scripts/demo.sh --compose` runs the scripted scenario (baseline calls, injection quarantine, pre-execution blocks, 4-eyes step-up) against this stack. Rug-pull re-approval is `TestSignedPinReapprovalWithoutRestart` (TM-25). The five tamper classes are `TestTamperSuiteD9`, and `scripts/demo.sh --local` or `--tailscale` also asks `zt-verify` to name a one-byte edit. The stack loads a real signed bundle from the `zt_policy` volume with a trust anchor; the demo signing key lives in the key volume only because the stack is self-contained.

## Stop

```sh
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.approver.yml down -v    # -v also deletes the keys, audit log and quarantine volumes
```

## Build single images

```sh
docker build -f deploy/Dockerfile.broker -t zt-broker:dev .
docker build -f deploy/Dockerfile.soc -t zt-soc:dev .
```

`Dockerfile.broker` downloads and checksums every model and the ONNX Runtime library listed in `models.lock` at build time (`fetch-models.sh`); the running container never downloads anything. A file of the same name in `deploy/cache/` (gitignored) is used instead of the download, for offline builds.
