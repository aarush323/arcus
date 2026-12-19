# Arcus on AWS (`ap-southeast-2`) — Deployment playbook

This guide describes the live AWS deployment of Arcus (Zero-Trust MCP broker, multi-MCP routing, SOC console) and how an operator starts, checks, and tears it down. Instance ids, addresses, security-group ids, and the IAM role ARN stay in the operator environment and in GitHub environment secrets. They are not recorded here.

---

## 1. Architecture

Arcus is the policy enforcement point between AI agents and internal MCP tool servers.

```text
[AI agents]
       │  TLS 1.3 + client certificate (mTLS) + RFC 8705 cert-bound JWT (cnf.x5t#S256)
       ▼
┌────────────────────────────────────────────────────────────────────────────┐
│  AWS EC2 — c7i.2xlarge (8 vCPU, 16 GiB RAM, ap-southeast-2)                │
│  Encrypted gp3 root volume · IMDSv2 hop limit 1                            │
│                                                                            │
│  caddy — Let's Encrypt TLS on :80/:443 for the operator's SOC hostname     │
│    └── :443  ──► https://soc:8090 (internal CA)                            │
│  edge — Nginx L4 TCP passthrough (does not terminate TLS)                  │
│    ├── :8080 (public)     ──► broker:8080 (mTLS + JWT + Host allowlist)    │
│    ├── :8090 (loopback)   ──► soc:8090                                     │
│    └── :9090 (loopback)   ──► broker:9090                                  │
│                                                                            │
│  broker (distroless, read-only, cap_drop: ALL, ONNX bge-small + potion-8M) │
│    ├── zt_upstream  ──► acmesim      (/mcp/core, requires CN=broker)       │
│    ├── zt_upstream  ──► acmesim-hr   (/mcp/hr,   requires CN=broker)       │
│    ├── zt_approval  ──► approver     (signed step-up receipts)             │
│    └── Unix socket  ──► zt-witness   (Ed25519 log cosigner, no network)    │
│                                                                            │
│  soc — distroless read-only UI, tails the signed audit log                 │
└────────────────────────────────────────────────────────────────────────────┘
```

1. **No direct MCP reachability.** `acmesim` (`/mcp/core`) and `acmesim-hr` (`/mcp/hr`) publish no host ports, live on an `internal: true` network, and reject a TLS connection that is not the broker client certificate (`CN=broker`).
2. **mTLS and sender-constrained tokens.** `edge` forwards ciphertext. The broker terminates TLS 1.3, requires a client certificate, and checks `cnf.x5t#S256` against that certificate.
3. **One broker, two MCP servers.** `/mcp/core` and `/mcp/hr` share agent-wide taint memory. Reading confidential payroll on `/mcp/hr` blocks a later copy out through `/mcp/core`.
4. **Offline models and a signed audit log.** `bge-small` and `potion-base-8M` are checksum-verified at build time and run on CPU. `zt-witness` (`network_mode: none`) cosigns checkpoints.
5. **Host hardening.** IMDSv2 with hop limit 1, encrypted `gp3`, distroless images, `read_only: true`, `cap_drop: [ALL]`, pid limits, and rotated json-file logs.

---

## 2. What the operator keeps outside git

| Setting | Where it lives |
|---|---|
| Selected Region | `ap-southeast-2` (Sydney). Regional resources stay in this Region. |
| EC2 instance id | `ZT_EC2_INSTANCE_ID` in `deploy/demo.local.env`, and GitHub environment secret `AWS_INSTANCE_ID` |
| Elastic IP and SOC hostname | `ZT_PUBLIC_IP`, `ZT_SOC_DOMAIN`, `ZT_SOC_ORIGIN`, `ZT_PUBLIC_URL` in the VM's `.env.aws` |
| Deploy role | GitHub environment secret `AWS_DEPLOY_ROLE_ARN` (OIDC, no static keys) |
| SSH key and demo client certs | `ZT_SSH_KEY` (default `$HOME/.ssh/arcus-demo.pem`) and `$HOME/.arcus-aws-demo/` (`chmod 700`). Never commit them. |
| AWS CLI profile | `ZT_AWS_PROFILE`, when the operator uses a named profile |

Copy [`demo.local.env.example`](demo.local.env.example) to `deploy/demo.local.env` for the remote demo script.

A running `c7i.2xlarge` is the expensive part of this stack. Stop the instance between demos, and release the Elastic IP when the demo is finished, so idle addresses are not billed.

---

## 3. Compose stack

On the EC2 host, with `.env.aws` loaded:

```bash
set -a
. ./.env.aws
set +a
docker compose \
  -f deploy/docker-compose.yml \
  -f deploy/docker-compose.scale.yml \
  -f deploy/docker-compose.multimcp.yml \
  -f deploy/docker-compose.approver.yml \
  -f deploy/docker-compose.observability.yml \
  -f deploy/docker-compose.aws.yml \
  up -d --build
```

| File | Role |
|---|---|
| `deploy/docker-compose.yml` | Core stack: offline `issuer-init`, `acmesim`, `approver`, `broker`, `zt-witness`, `soc`, `edge`, segmented networks, split key volumes |
| `deploy/docker-compose.scale.yml` | Larger host tuning: Nginx L4 passthrough, ONNX worker settings, group commit |
| `deploy/docker-compose.multimcp.yml` | Second MCP server (`acmesim-hr`) and `/mcp/core` + `/mcp/hr` routing |
| `deploy/docker-compose.approver.yml` | Live 4-eyes approval path |
| `deploy/docker-compose.observability.yml` | Prometheus and Grafana |
| `deploy/docker-compose.aws.yml` + `deploy/Caddyfile` | Public override: SAN re-issue for `ZT_PUBLIC_IP`, host allowlist, Caddy on `:443` |

`.env.aws` must define `ZT_PUBLIC_IP` before this override is useful. The compose file still contains a fallback address so an existing VM keeps its current allowlist if that variable is absent. Treat the fallback as deployment-specific and prefer the env file. See the pull-request note if you are about to publish the repository.

### Verified live results (c7i.2xlarge, ap-southeast-2)

These figures are the measurements already recorded for that host. They are not a new run.

- Perimeter checks on the deployment: mTLS rejection without a client certificate, invalid `Host` rejected (`403`), missing or invalid JWT rejected (`401`), admin `:9090` unreachable from outside the host, IMDSv2 hop limit 1, encrypted `gp3`, SOC authentication (`401` unauthenticated / `200` authenticated).
- Cross-MCP HR→email taint block (`exfil.tainted_copy`, `exfil.tainted_value`, `exfil.tainted_paraphrase`) and a prompt-injection block (`injection.structural_tripwire`).
- 50-agent multi-MCP burst (250 mixed requests, `WORKERS=4`, `INTRA_OP=2`, `BUDGET=3500ms`): detector timeouts on confidential reads `0/100`; policy-blocked external writes `50/50`; `zt-verify check` reported `893/893` records and `19` witness checkpoints.
- Later saturation and concurrency numbers are in the root [`README.md`](../README.md) (same host class, loopback mTLS).

---

## 4. Operator commands

Replace the placeholders from your own environment. Do not commit the filled-in values.

### Stop and start the instance

```bash
aws ec2 stop-instances --instance-ids "$ZT_EC2_INSTANCE_ID" --region "$ZT_AWS_REGION" ${ZT_AWS_PROFILE:+--profile "$ZT_AWS_PROFILE"}
aws ec2 start-instances --instance-ids "$ZT_EC2_INSTANCE_ID" --region "$ZT_AWS_REGION" ${ZT_AWS_PROFILE:+--profile "$ZT_AWS_PROFILE"}
aws ec2 wait instance-running --instance-ids "$ZT_EC2_INSTANCE_ID" --region "$ZT_AWS_REGION" ${ZT_AWS_PROFILE:+--profile "$ZT_AWS_PROFILE"}
```

Containers use `restart: unless-stopped`, so a start brings the stack back.

### Open the SOC console

The console is the hostname in `ZT_SOC_DOMAIN` (Let's Encrypt via Caddy). The password is the contents of `$HOME/.arcus-aws-demo/soc.token`. Username: `soc`.

### Verify the audit chain on the host

```bash
ssh -i "$ZT_SSH_KEY" "ubuntu@$ZT_PUBLIC_IP" '
  docker exec deploy-broker-1 /usr/local/bin/zt-verify check \
    --log /var/lib/zt/audit/audit.jsonl \
    --pubkey /var/lib/zt/public/audit.pub \
    --checkpoints /var/lib/zt/audit/checkpoints \
    --witness-pubkey /var/lib/zt/public/witness.pub \
    --anchor /var/lib/zt/witness/anchor
'
```

### CI deploy

`.github/workflows/deploy-vm.yml` is a manual (`workflow_dispatch`) workflow that runs only on `main` for `aarush323/arcus`, and only when environment `aws-production` has both `AWS_DEPLOY_ROLE_ARN` and `AWS_INSTANCE_ID`. Keeping it separate from `.github/workflows/ci.yml` lets CI stay green when the EC2 instance is stopped. The job assumes the role with GitHub OIDC and sends an SSM command. It does not use a static access key or an inbound SSH session from the runner.

On the instance, `~/arcus/.env.aws` supplies `ZT_PUBLIC_IP` and the SOC origin. The post-deploy probe uses that origin when it is set, and otherwise `https://127.0.0.1:8090`.

### Tear down

When the demo is over, terminate the instance, release the Elastic IP, delete the security group and key pair, and delete the CI IAM role, instance profile, and GitHub OIDC provider from the same Region. Use the ids from your AWS console or CLI history. Idle Elastic IPs are billed after the instance is gone.
