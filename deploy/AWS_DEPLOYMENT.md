# Arcus on AWS (`ap-southeast-2`) — Deployment & Demo Playbook

This guide documents the live AWS EC2 deployment of **Arcus** (Zero-Trust MCP Security Broker + Multi-MCP Routing + Live SOC Dashboard), every security control enforced, how to explain the architecture to judges, and exact commands to start, stop, verify, and tear down all resources.

---

## 1. Architecture Overview (How to Explain It to Judges)

In Zero Trust, **you never trust an AI agent’s machine to police itself**. Arcus deploys as a centralized **Policy Enforcement Point (PEP)** sitting strictly between AI agents and internal MCP tool servers:

```text
[AI Agents on Laptop / Cloud / 50-Agent Fleet]
       │  Public Internet
       │  TLS 1.3 + Client Cert (mTLS) + RFC 8705 Cert-Bound JWT (cnf.x5t#S256)
       ▼
┌────────────────────────────────────────────────────────────────────────────┐
│  AWS EC2 — c7i.2xlarge (8 vCPU Intel AVX-512, 16 GiB RAM, ap-southeast-2) │
│  Elastic IP: 15.134.76.101  |  50 GiB Encrypted gp3  |  IMDSv2 hop=1      │
│                                                                            │
│  caddy (Caddy 2.9.1 — Auto Let's Encrypt TLS on :80/:443 for sslip.io)     │
│    └── :443 (public 🔒)  ──► https://soc:8090 (strict internal ca.crt TLS) │
│  edge (Nginx 1.27.5 L4 TCP stream passthrough — NEVER decrypts TLS)        │
│    ├── :8080 (public)    ──► broker:8080 (mTLS + JWT + Host allowlist)     │
│    ├── :8090 (127.0.0.1) ──► soc:8090    (CLOSED in AWS Security Group)    │
│    └── :9090 (127.0.0.1) ──► broker:9090 (CLOSED in AWS Security Group)    │
│                                                                            │
│  broker (Distroless, read-only, cap_drop: ALL, ONNX bge-small + potion-8M) │
│    ├── zt_upstream (internal) ──► acmesim     (/mcp/core, requires CN=broker)
│    ├── zt_upstream (internal) ──► acmesim-hr  (/mcp/hr,   requires CN=broker)
│    ├── zt_approval (internal) ──► approver    (signed step-up receipts)    │
│    └── Unix socket (no net)   ──► zt-witness  (Ed25519 log cosigner)       │
│                                                                            │
│  soc (Distroless read-only web UI, tails signed audit log + broker metrics)│
└────────────────────────────────────────────────────────────────────────────┘
```

### Key Zero-Trust Points for Judges
1. **No direct MCP reachability (P1/P4):** `acmesim` (`/mcp/core`) and `acmesim-hr` (`/mcp/hr`) have **zero host ports**, live on an `internal: true` Docker network (`zt_upstream`), and reject any TLS connection without the broker’s `CN=broker` client cert.
2. **End-to-end mTLS + Sender-Constrained Tokens (P2/P4):** Nginx `edge` runs Layer-4 raw TCP passthrough with no TLS private keys. `broker` terminates TLS 1.3 directly, enforces `ZT_TLS_REQUIRE_CLIENT_CERT=true`, and verifies `cnf.x5t#S256` matches the presented client cert — a stolen JWT is useless without the matching private key.
3. **Single-Broker Multi-MCP Cross-Taint (P3/P6):** One broker serves `/mcp/core` and `/mcp/hr` with ~410 MiB RAM total, signed per-server tool pins (`policy/acme.multimcp.yaml`, 52 SHA-256 pins), and shared agent-wide taint memory — reading confidential payroll from `/mcp/hr` automatically blocks exfiltrating or paraphrasing it out via `/mcp/core` (`exfil.tainted_copy`, `exfil.tainted_value`, `exfil.tainted_paraphrase`).
4. **Offline AI & Cryptographic Audit (P5):** `bge-small` (prompt-injection classifier) and `potion-base-8M` (semantic taint embedder) are SHA-256-verified at build time and run 100% locally on CPU. Every decision is hash-chained and cosigned every 100 records / 5s by the `network_mode: none` `zt-witness` container.
5. **Cloud Host Hardening:** IMDSv2 required with `HttpPutResponseHopLimit=1` (Docker containers cannot even reach `169.254.169.254`), encrypted `gp3` EBS volume, least-privilege Security Group, distroless runtime images, `read_only: true`, `cap_drop: [ALL]`, `pids_limit`, and `json-file` log rotation (`10m × 3`).

---

## 2. Provisioned AWS Resources (`ap-southeast-2`, Profile `prathameshk421`)

| Resource | Identifier / Value | Notes |
|---|---|---|
| **Selected Region** | `ap-southeast-2` (Sydney) | All Regional resources reside here |
| **EC2 Instance** | `i-056565e2d23fc024a` | `c7i.2xlarge` (8 vCPU, 16 GiB RAM), Ubuntu 24.04 LTS (`ami-086edc449e231b99d`) |
| **Root Volume** | 50 GiB `gp3`, `Encrypted: true` | `DeleteOnTermination: true` |
| **IMDSv2** | `HttpTokens=required`, `HopLimit=1` | Blocks SSRF & prevents container IMDS access |
| **Static Elastic IP** | `15.134.76.101` (`eipalloc-0e21435a84ff32497`) | Survives instance stop/start so TLS SAN stays valid |
| **SOC Dashboard URL** | `https://15-134-76-101.sslip.io` | Browser-trusted **Let's Encrypt** TLS via Caddy (`:443`), zero warnings |
| **Security Group** | `sg-0efa7edb25f5ee88d` (`arcus-demo-sg`) | `22` → `152.58.0.0/16` (owner ISP); `80`/`443` → `0.0.0.0/0` (Caddy Let's Encrypt SOC); `8080` → `0.0.0.0/0` (mTLS broker); **`8090` & `9090` CLOSED** |
| **SSH Key Pair** | `arcus-demo-ap-southeast-2` | Local private key: `~/.ssh/arcus-demo.pem` (`chmod 400`) |
| **Local Demo Creds** | `~/.arcus-aws-demo/` (`chmod 700`) | `ca.crt`, `client.crt`, `client.key`, `finance.token`, `hr.token`, `soc.token` (never committed to Git) |

### Cost Control (Paid Plan w/ $120 Credits)
- **Running `c7i.2xlarge`:** ~$0.42/hr (~$10/day if left running 24/7).
- **Stopped `c7i.2xlarge`:** ~$0.00/hr compute + ~$0.12/day Elastic IP + ~$0.15/day for 50 GiB EBS.
- **Best practice:** Stop the EC2 instance overnight between testing and Friday’s demo; terminate and release the Elastic IP after Friday.

---

## 3. Four-Layer Compose Stack & Speed Optimizations

The EC2 host runs four layered Compose files:

```bash
export ZT_PUBLIC_IP=15.134.76.101
export ZT_SOC_DOMAIN=15-134-76-101.sslip.io
docker compose \
  -f deploy/docker-compose.yml \
  -f deploy/docker-compose.scale.yml \
  -f deploy/docker-compose.multimcp.yml \
  -f deploy/docker-compose.aws.yml \
  up -d --build
```

| File | Role |
|---|---|
| `deploy/docker-compose.yml` | Core Zero-Trust stack: offline `issuer-init`, `acmesim`, `approver`, `broker`, `zt-witness`, `soc`, `edge`, 4 segmented networks, split key volumes, healthchecks, log rotation |
| `deploy/docker-compose.scale.yml` | 50-agent tuning: Nginx L4 `stream` passthrough (`nginx-stream.conf`), 8 vCPU (`ZT_CLASSIFIER_WORKERS=4`, `INTRA_OP=2`, `BUDGET=3500ms` — 1 ONNX session per physical Intel Sapphire Rapids core), `nofile: 65536`, group commit (`FlushRecords=64`) |
| `deploy/docker-compose.multimcp.yml` | Second MCP server (`acmesim-hr` + offline `issuer-init-hr` DNS SAN cert), offline `policy-init` signing `policy/acme.multimcp.yaml` (52 pins), `/mcp/core` & `/mcp/hr` routing |
| `deploy/docker-compose.aws.yml` + `deploy/Caddyfile` | Public Option B override + automated Let's Encrypt HTTPS: offline `issuer-init-aws` adds `IP:${ZT_PUBLIC_IP}` SAN to `broker.crt`/`soc.crt`; `ZT_ALLOWED_HOSTS` allowlists `${ZT_PUBLIC_IP}`; `edge` exposes only `:8080` (raw L4 mTLS) while keeping `:8090` & `:9090` on `127.0.0.1`; hardened `caddy` (`read_only: true`, `cap_drop: [ALL]`, `NET_BIND_SERVICE`) obtains a free Let's Encrypt cert for `https://15-134-76-101.sslip.io` and proxies to `https://soc:8090` verifying `soc.crt` against `/var/lib/zt/public/ca.crt` with `flush_interval -1` for live SSE |

### Docker Build & Runtime Optimizations Applied
- **Parallel ONNX stage + BuildKit cache mounts** (`Dockerfile.broker`): `fetch-models.sh` + `models.lock` run in an isolated stage with `--mount=type=cache,id=arcus-models`, so Compose/Go edits never re-download ONNX models.
- **Single shared simulator build** (`image: arcus-sim:local`, `pull_policy: never`): built once by `issuer-init` and reused by the other 6 sim/init services.
- **Go BuildKit caches + slim `.dockerignore`**: `/go/pkg/mod` and `/root/.cache/go-build` cache mounts across all 4 Dockerfiles; `.dockerignore` shrinks build context from ~145 MB to ~5 MB.
- **Reliability & hygiene**: `json-file` log rotation (`10m × 3`), `init: true`, `stop_grace_period`, `pids_limit`, hardened init containers (`read_only: true`, `cap_drop: [ALL]`), and TCP `healthcheck` + `condition: service_healthy` on `acmesim`, `acmesim-hr`, and `approver`.

### Verified Live Results (`15.134.76.101`, Mac → Sydney EC2)
- **Perimeter & AWS Audit (GPT-6.3 Astra):** 100% PASS — mTLS rejection without client cert, invalid `Host` rejected (`403`), missing/invalid JWT rejected (`401`), admin `:9090` unreachable externally + loopback-only, IMDSv2 `HopLimit=1`, encrypted 50 GiB `gp3`, SOC ECDSA P-256 TLS (`401` unauth / `200` auth), live cross-MCP HR→email taint block (`exfil.tainted_copy`, `exfil.tainted_value`, `exfil.tainted_paraphrase`), live prompt-injection block (`injection.structural_tripwire`).
- **Heavy 50-Agent Multi-MCP Burst (250 mixed requests across `/mcp/core` & `/mcp/hr` with `WORKERS=4, INTRA_OP=2, BUDGET=3500ms`):**
  - **Detector timeouts on Confidential reads:** **`0 / 100`** (improved from `42/100` at `1500ms`)
  - **Policy-blocked external writes:** **`50 / 50`**
  - **Container footprint:** `broker` ~408 MiB RAM, `soc` ~20 MiB, `edge` ~13 MiB, `acmesim`/`acmesim-hr` ~8.5 MiB each, `zt-witness` ~3.1 MiB
  - **Audit & Witness Integrity (`zt-verify check`):** **893 / 893 records verified**, **19 witness checkpoints verified**, witness anchor matched (0 breaks).

---

## 4. Operational Commands (Save Credits & Friday Demo)

### Stop EC2 Overnight (Saves ~$10/day; Elastic IP `15.134.76.101` Stays Reserved)
```bash
aws ec2 stop-instances --instance-ids i-056565e2d23fc024a --region ap-southeast-2 --profile prathameshk421
```

### Start EC2 Before Friday’s Demo (Containers Auto-Restart via `restart: unless-stopped`)
```bash
aws ec2 start-instances --instance-ids i-056565e2d23fc024a --region ap-southeast-2 --profile prathameshk421
aws ec2 wait instance-running --instance-ids i-056565e2d23fc024a --region ap-southeast-2 --profile prathameshk421
```

### Open the Live SOC Dashboard in Brave / Chrome / Safari (Real Green Padlock 🔒)
1. Copy your SOC password straight to your Mac clipboard:
   ```bash
   tr -d '\r\n' < ~/.arcus-aws-demo/soc.token | pbcopy
   ```
2. Open **`https://15-134-76-101.sslip.io`** — zero browser warnings (trusted Let's Encrypt TLS certificate, auto-renewed by Caddy).
3. Sign in with:
   - **Username:** `soc`
   - **Password:** `Cmd + V` (contents of `~/.arcus-aws-demo/soc.token`)

### Update SSH Access if Your Venue Wi-Fi IP Changes
```bash
NEW_IP=$(curl -4 -fsSL https://checkip.amazonaws.com)
aws ec2 authorize-security-group-ingress \
  --group-id sg-0efa7edb25f5ee88d \
  --ip-permissions "IpProtocol=tcp,FromPort=22,ToPort=22,IpRanges=[{CidrIp=${NEW_IP}/32,Description='Venue WiFi SSH'}]" \
  --region ap-southeast-2 --profile prathameshk421
```

### Verify Live Audit Chain & Witness Cosignatures on EC2
```bash
ssh -i ~/.ssh/arcus-demo.pem ubuntu@15.134.76.101 '
  docker exec deploy-broker-1 /usr/local/bin/zt-verify check \
    --log /var/lib/zt/audit/audit.jsonl \
    --pubkey /var/lib/zt/public/audit.pub \
    --checkpoints /var/lib/zt/audit/checkpoints \
    --witness-pubkey /var/lib/zt/public/witness.pub \
    --anchor /var/lib/zt/witness/anchor
'
```

### Zero-Trust CI/CD Auto-Deploy (GitHub OIDC + AWS SSM + Owner Approval)
`.github/workflows/ci.yml` includes a `deploy-vm` job (`needs: [go, policy, lint, docker]`) gated by GitHub Environment **`aws-production`** — zero SSH keys, zero static AWS credentials, and port `22` stays closed to GitHub runners:
- **EC2 Instance Profile:** `arcus-ec2-ssm-profile` (`arcus-ec2-ssm-role` + `AmazonSSMManagedInstanceCore`) attached to `i-056565e2d23fc024a`.
- **GitHub OIDC Role:** `arn:aws:iam::935071557571:role/arcus-github-ssm-deploy-role` — trust policy strictly requires `token.actions.githubusercontent.com:sub == repo:aarush323/arcus:environment:aws-production` and inline policy `ArcusSSMDeployOnly` restricts `ssm:SendCommand` to `i-056565e2d23fc024a` in `ap-southeast-2`.
- **One-time repo admin setup (`aarush323`):**
  1. Open **Settings → Environments → New environment** → name it **`aws-production`**.
  2. Enable **Required reviewers** and add **`prathameshk421`** (so every `main` deploy waits for explicit owner approval).
  3. Add Environment secret **`AWS_DEPLOY_ROLE_ARN`** = `arn:aws:iam::935071557571:role/arcus-github-ssm-deploy-role`.
- **Stopped-VM safe:** If `i-056565e2d23fc024a` is stopped overnight to save credits, `deploy-vm` exits cleanly without failing CI.

### Full Post-Hackathon Cleanup ($0 Ongoing Cost)
```bash
# 1. Terminate EC2 instance (root EBS volume deletes automatically)
aws ec2 terminate-instances --instance-ids i-056565e2d23fc024a --region ap-southeast-2 --profile prathameshk421
aws ec2 wait instance-terminated --instance-ids i-056565e2d23fc024a --region ap-southeast-2 --profile prathameshk421

# 2. Release Elastic IP (important: idle EIPs are billed if not released!)
aws ec2 release-address --allocation-id eipalloc-0e21435a84ff32497 --region ap-southeast-2 --profile prathameshk421

# 3. Delete Security Group & Key Pair
aws ec2 delete-security-group --group-id sg-0efa7edb25f5ee88d --region ap-southeast-2 --profile prathameshk421
aws ec2 delete-key-pair --key-name arcus-demo-ap-southeast-2 --region ap-southeast-2 --profile prathameshk421

# 4. Delete CI/CD IAM roles, instance profile, and GitHub OIDC provider
aws iam remove-role-from-instance-profile --instance-profile-name arcus-ec2-ssm-profile --role-name arcus-ec2-ssm-role --profile prathameshk421
aws iam delete-instance-profile --instance-profile-name arcus-ec2-ssm-profile --profile prathameshk421
aws iam detach-role-policy --role-name arcus-ec2-ssm-role --policy-arn arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore --profile prathameshk421
aws iam delete-role --role-name arcus-ec2-ssm-role --profile prathameshk421
aws iam delete-role-policy --role-name arcus-github-ssm-deploy-role --policy-name ArcusSSMDeployOnly --profile prathameshk421
aws iam delete-role --role-name arcus-github-ssm-deploy-role --profile prathameshk421
aws iam delete-open-id-connect-provider --open-id-connect-provider-arn arn:aws:iam::935071557571:oidc-provider/token.actions.githubusercontent.com --profile prathameshk421
```
