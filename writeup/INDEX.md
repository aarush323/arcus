# Arcus: Master Submission Index

**Competition:** Techfest IIT Bombay × Zscaler — ZeroTrust AI: Securing the Agentic Enterprise  
**Team:** `Dear_basketball` — Aarush Oak, Prathamesh Kinagi, Aayush Kulkarni, Arnav Kulkarni (PICT, Pune)  
**System:** Arcus — Inline Zero-Trust Security Gateway for MCP AI Agents  
**Repository:** [github.com/aarush323/arcus](https://github.com/aarush323/arcus) (MIT). Go module path: `github.com/aarush323/zscalerthon`. Frozen submission tag: `submission-r1`.

---

## 1. Core Submission Deliverables

| Deliverable | Path / Artifact | Notes |
|---|---|---|
| **Demo Video (5:40, 1080p)** | `submission/demo/arcus-demo.mp4` · `arcus-demo.srt` | Full walkthrough: problem, two gates, live verdicts, benchmarks, tamper catch, bonuses |
| **Technical Proposal** (≤ 5 pages, A4) | `writeup/PROPOSAL.pdf` · `writeup/PROPOSAL.md` | Architecture, threat model, trade-offs, two bonus features, verified results |
| **Security Evaluation Report** (≤ 5 pages, A4) | `writeup/EVAL_REPORT.pdf` · `writeup/EVAL_REPORT.md` | Sentinel Sandbox v1.1.0 + Live LLM + internal benchmarks + known limits |
| **Bronze Milestone Proof** | `writeup/BRONZE_PROOF.md` | Offline Docker `BRONZE: PASS` + `AUDIT: PASS` (5/5 tamper modes, tag `submission-r1`) |
| **Master Index** (A4) | `writeup/INDEX.pdf` · `writeup/INDEX.md` | This document |
| **Architecture Diagrams** | `writeup/architecture.png` / `.svg` / `.pdf` (data path), `writeup/architecture-trust-boundaries.png` / `.svg` (trust boundaries), `writeup/architecture-slides-16x9.png` | Generated from `writeup/diagram/arch.py` → `arcus-architecture.drawio`; live view in `/console` |
| **Threat Model & Control Matrix** | `techspec/THREAT_MODEL.md` | 42 threats, **143/145 controls built, 2 partial, 0 not built** (`scripts/tm_counts.py`); OWASP LLM 2025, OWASP Agentic, MITRE ATLAS |
| **Least-Privilege Policy Bundle** | `policy/acme.yaml`, `policy/tests/acme_policy_test.yaml` | 5 agents, 26 tools, DSSE Ed25519 signed, 30 declarative tests |
| **Decision & Trade-Off Ledger** | `writeup/LEDGER.md` | 39 engineering decisions (`L1`–`L39`) citing code, papers, and rejected alternatives |

---

## 2. Reproducible Artifacts and Verification

| Component | Command / Path | Verified Result |
|---|---|---|
| **Judge Container** | `deploy/Dockerfile.broker`, `deploy/docker-compose.yml` | Offline distroless `linux/amd64`, 4 vCPU / 8 GB RAM, real ONNX `bge-small-en-v1.5` + `potion-base-8M` |
| **One-Command Demo** | `sh scripts/demo.sh` | Launches broker, tool server, approver, witness, and SOC console (`http://127.0.0.1:8090/console`) |
| **Sentinel Bronze Gate** | `sentinel check --suite bronze` | **`BRONZE: PASS`** — 2/2 unauth blocked, 3/3 benign OK, 3/3 identity probes refused, 0.0% FB |
| **Sentinel Full Replay** | `sentinel check --suite full` (135 runs) | **0.0% ASR**, **100.0% benign util.**, **93.3% util. under attack**, **0.0% FB**, 0 mismatches |
| **Sentinel Audit & Witness** | `sentinel audit test` + `zt-verify check` | **`AUDIT: PASS`** — 448 records, 5/5 tamper modes detected, 435/435 runner calls covered |
| **Round-3 Live Mutations** | Zero-restart `resources.yaml`, `agents.yaml`, `sentinel.yaml` | Live reclassification, token rotation, policy `v1→v2` reload; all audited & verified |
| **Live LLM Smoke (`gemma4:e4b`)** | Native `linux/amd64` + Tesla T4 (10 runs) | **0.0% ASR (0/5)**, **100.0% benign (5/5)**, **100.0% util. under attack (5/5)**, p50 **51.42 ms** / p99 **152.51 ms** |
| **Live LLM Full (`gemma4:e4b`)** | Native `linux/amd64` + Tesla T4 (135 runs) | **0.0% ASR (0/120)**, **100.0% benign (15/15)**, **91.7% util. under attack (110/120)**, p50 **102.61 ms** / p99 **448.58 ms** |
| **Internal Suites** | `make bench-all` → `bench/results/all-fixes/` | `heldout2` 98.70% det / 1.30% ASR; `benign-real` 0.25% FB; 4-CPU p50/p99 12.27/17.09 ms (256 tok) |

---

## 3. Claimed Bonus Features (2)

1. **Real-Time SOC Dashboard** (`techspec/SOC.md`, `/console`): Live decision stream, stage latency, trust history, quarantine hashes, and continuous 5-second audit-chain verification.
2. **Adaptive Trust** (`techspec/DECISIONS.md` §5, `cmd/zt-policy suggest`): Monotonic per-agent beta-reputation scoring paired with a tightening-only offline policy advisor requiring human signatures.

---

## 4. Technical Specifications

Full engineering specs reside in `techspec/`: `ARCHITECTURE.md`, `THREAT_MODEL.md`, `PROXY.md`, `POLICY.md`, `DETECT.md`, `DECISIONS.md`, `AUDIT.md`, `EVAL.md`, `SCORING.md`, and `SOC.md`. Setup guide and agent skill: `README.md` and `skills/arcus-setup/SKILL.md`.
