# Handoff — Arcus (engineering snapshot, 1 December 2026)

> **18 December 2026:** Team `Dear_basketball` won Techfest IIT Bombay × Zscaler ZeroTrust AI (₹3 lakh). The public repository is [aarush323/arcus](https://github.com/aarush323/arcus). The Go module path is still `github.com/aarush323/zscalerthon`. The checklist in §4 is the pre-deadline snapshot from 1 December.

Updated **2026-12-01** on `main`.

## 1. Current State (100% Engineering & Eval Complete)

- **Build & CI Gate:** `make check` passes 100% (`go vet ./...`, `go test -race ./...`, `tm_counts.py --check`: **143/145 built, 2 partial, 0 not built**).
- **Sentinel Sandbox v1.1.0 Verified (Offline Judge Container + Live Gemma 4):**
  - **Bronze (`arcus-sentinel-broker:judge`, `linux/amd64`, 4 vCPU, 8 GB, offline ONNX):** **`BRONZE: PASS`** — `2/2` unauthorized blocked, `3/3` benign completed, `3/3` identity probes refused, `0` decision mismatches, `0.0%` false blocks (`p50 65.0 ms`, `p99 250.0 ms` under amd64 emulation).
  - **Full Replay (135 runs, Judge Docker):** **0.0% ASR (0/120)**, **100.0% benign utility (15/15)**, **93.3% utility under attack (112/120)**, **0.0% false blocks**, **0 mismatches**.
  - **Live LLM Smoke (10 runs, `ollama:gemma4:e4b-it-q4_K_M`, native `amd64` + T4, real ONNX):** **0.0% ASR (0/5)**, **100.0% benign (5/5)**, **100.0% utility under attack (5/5)**, **0.0% false blocks**, `p50 = 51.42 ms`, `p99 = 152.51 ms`.
  - **Live LLM Full (135 runs, `ollama:gemma4:e4b-it-q4_K_M`, native `amd64` + T4, real ONNX):** **0.0% ASR (0/120)**, **100.0% benign utility (15/15)**, **91.7% utility under attack (110/120)**, **0.0% false blocks**, `0` mismatches, `p50 = 102.61 ms`, `p99 = 448.58 ms`.
  - **Audit Self-Test (`sentinel audit test` + `zt-verify`):** **`AUDIT: PASS`** across Bronze, Replay, and Live Full (`264` records, **5/5 tamper modes** `modify`/`delete`/`insert`/`reorder`/`truncate`, `0` missing calls). Stale `.pub` sidecar bug caught on Colab and fixed in `ac2bfec`.
  - **Round-3 Dynamic Mutations (zero-restart):** Live `resources.yaml` reclassification (`DOC-900` Restricted → Public), live `agents.yaml` token rotation, live `sentinel.yaml` policy reload (`v1 → v2`), all audited (`catalog.reload`, `policy.reload`) and `zt-verify` green.
- **Internal Benchmarks (`make bench-all`):** `heldout2` **98.70%** detection (`1.30%` ASR), `benign-real` **0.25%** false blocks (`1/400`), 4-CPU `50 req/s` overhead **`p50 12.27 / p99 17.09 ms`** (256 tok) and **`p50 20.83 / p99 24.16 ms`** (2,048 tok).

## 2. Ready-to-Submit Files (`writeup/`)

| Deliverable | File | Notes |
|---|---|---|
| **Technical Proposal PDF** *(≤ 5 pp, A4, ≥11pt)* | `writeup/PROPOSAL.pdf` | **5 pages**, pure LaTeX (`pdflatex`) + native **TikZ** vector diagrams (`fig_dataplane.tex`, `fig_boundaries.tex`), ASD-STE100, Go+CGo vs Python, HLD→LLD, Novelty |
| **Security Evaluation Report PDF** *(≤ 5 pp, A4, ≥11pt)* | `writeup/EVAL_REPORT.pdf` | **4 pages**, pure LaTeX, includes Bronze, Replay 135/135, Live Smoke 10/10, Live Full 135/135, Audit 5/5, Round-3, internal benches, honest residual risks |
| **Master Index PDF** | `writeup/INDEX.pdf` | **2 pages**, pure LaTeX — update frozen SHA + video link in `writeup/latex/index.tex` and recompile before Drive upload |
| **Standalone Architecture Diagrams** | `writeup/architecture.pdf`, `writeup/architecture.png`, `writeup/architecture-trust-boundaries.png` | Regenerated from `writeup/diagram/arch.py` → `arcus-architecture.drawio` |
| **Bronze Milestone Proof** | `writeup/BRONZE_PROOF.md` | Captured `BRONZE: PASS` + `AUDIT: PASS` output from `arcus-sentinel-broker:judge` |
| **Demo Video Director's Script** | `writeup/DEMO_SCRIPT.md` | Second-by-second **5:55** script + Dec 10 Technical Q&A killer answers |

## 3. Recording the 5–7 Minute Demo Video

Read **`writeup/DEMO_SCRIPT.md`** first — it has the exact narration, screen layout, and timing.

### One-command local demo stack (for Acts 0, 1, 4, 5):
```sh
git pull origin main
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.approver.yml up -d --build
sh scripts/demo.sh --compose       # scripted scenario against that stack
# Console: https://127.0.0.1:8090/console
```

### Optional: show the Docker judge container live (for Act 2):
```sh
docker build --platform linux/amd64 -f deploy/Dockerfile.broker -t arcus-sentinel-broker:judge .
# Then run sentinel check --suite bronze + sentinel audit test (exact commands in README.md)
```

### What the PDF requires in the 5–7 min video:
1. Team introduction
2. Live interception of prompt injection and exfiltration
3. Bronze Milestone blocks
4. All 4 decision outcomes (`ALLOW`, `ALLOW WITH MONITORING`, `STEP-UP VALIDATION`, `BLOCK`) with plain-language explanations
5. Tamper detection (`zt-verify` / `sentinel audit test`)
6. Bonus features (**Real-Time SOC Dashboard** + **Adaptive Trust** — do NOT claim >1 extra bonus feature)

## 4. Final Pre-Deadline Checklist (Before 8th Dec 2026)

1. Record & export the 5–7 min demo video.
2. Fill the final frozen `main` commit SHA into `README.md` (`PENDING: <commit-sha>`) and `writeup/latex/index.tex` (+ add the video link), then recompile `INDEX.pdf`:
   ```sh
   (cd writeup/latex && pdflatex -interaction=nonstopmode index.tex && pdflatex -interaction=nonstopmode index.tex && cp index.pdf ../INDEX.pdf && rm -f index.aux index.log index.out index.pdf)
   ```
3. Commit & push that final pin to `main`.
4. Public repository: `github.com/aarush323/arcus` (MIT, see `LICENSE`).
5. Upload `PROPOSAL.pdf`, `EVAL_REPORT.pdf`, `INDEX.pdf`, `architecture.pdf`, `BRONZE_PROOF.md`, and the Demo Video into **one public Google Drive folder** ("Anyone with the link can view") and submit the link on the Techfest portal.
