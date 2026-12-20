# TODO — everything left, in priority order

> **18 December 2026:** The competition is over (ZeroTrust AI finals, ₹3 lakh). Open items below are engineering follow-ups. The December submission checklist (public repo, video, pinned SHA) is historical. Public entry point: [`README.md`](../../README.md).

Companion to [`HANDOFF.md`](HANDOFF.md). Work top-down; each item says where to start and how to prove it is done.
The rule from `ideas/TRACKER.md` still applies: **a change ships only if it does not make detection, false blocks or
latency worse on the report-only sets** (`heldout2`, `benign-real`, `public`), measured once after building on
train-split data.

**Definition of done for any code item:** `gofmt`, `go vet ./...`, `go test ./...`, the new focused tests, and a
threat-model/doc update if a control moved. For detection changes also run `make bench-all` and paste the summary
into `writeup/EVAL_REPORT.md`.

Legend: **P0** = submission blocker, **P1** = correctness/security or demo blocker, **P2** = polish, **ML** = model
work, **★** = “goated” / high-demo-value but optional.

---

## P0 — submission blockers (do these first)

- [ ] **Make the repository public** before the deadline (`github.com/aarush323/zscalerthon`). A fresh clone cannot
      fetch the classifier release asset anonymously while it is private, so the container/demo build fails.
- [x] **Get Sentinel Sandbox access and run Bronze.** Done 2026-12-01 (Sentinel Sandbox v1.1.0 integrated in
      `internal/sandbox/`, `internal/audit/sandbox.go`, `policy/sentinel.yaml`, `deploy/Dockerfile.broker`).
      `BRONZE: PASS` + `AUDIT: PASS` (5/5 tamper modes) + `FULL` (135 runs, 0% ASR, 100% benign utility, 0 mismatches).
      Capture final judge-container Docker run output + commit SHA in `writeup/INDEX.md` before submission.
- [x] **Run Sentinel Sandbox Live LLM mode (`--model ollama:gemma4:e4b-it-q4_K_M`)** — Done 2026-12-01 on Colab Tesla T4
      against our `linux/amd64` real-ONNX broker (`bge-small-en-v1.5-ft-fp32` + `potion-base-8M`).
      **Live Full (135/135 runs):** **0.0% ASR (0/120)**, **100.0% benign utility (15/15)**, **91.7% utility under attack
      (110/120)**, **0.0% false blocks**, **0 decision mismatches**, `p50=102.61 ms`, `p99=448.58 ms`; **`AUDIT: PASS`**
      (264 records, 5/5 tamper modes, 262/262 calls covered, 0 missing). Stale `.pub` sidecar bug caught and fixed in `ac2bfec`.
- [x] **Verify Round-3 dynamic catalog mutations** — Done 2026-12-01 against a live broker: zero-restart
      `resources.yaml` reclassification (`DOC-900` Restricted→Public), live `agents.yaml` token rotation, live
      `sentinel.yaml` policy reload (`v1→v2`), all audited (`catalog.reload`, `policy.reload`) and `zt-verify` green.
- [x] **Regenerate `writeup/EVAL_REPORT.md`** — Updated 2026-12-01 with Docker Judge Replay (135/135), Bronze, Audit
      (5/5 tamper), Round-3 dynamic mutations, and Colab Live LLM numbers; compiled to A4 11pt `writeup/EVAL_REPORT.pdf` (3 pages).
- [x] **Export the 5-page technical proposal PDF** — `writeup/PROPOSAL.pdf` compiled from `writeup/typst/proposal.typ`
      (4 pages, A4, 11pt Inter, ASD-STE100, 143/145 controls, updated draw.io diagrams).
- [x] **Export a master index PDF** — `writeup/INDEX.pdf` compiled from `writeup/typst/index.typ` (2 pages, A4, 11pt;
      update frozen SHA + video link before final Drive upload).
- [ ] **Record the 5–7 minute video**: one command → four outcomes → live policy reload → tamper detection →
      SOC console. The first four are scripted in `sh scripts/demo-theatre.sh` (★ Demo theatre, done); record
      against that script.
- [ ] **README pinned SHA + quickstart**: quickstart, one-command demo, verify command and the results table are in
      place. The pinned SHA is still the `PENDING: <commit-sha>` placeholder and is filled at submission, after the
      final commit.

## P1 — close the 2 partial controls

All are enumerated in `techspec/THREAT_MODEL.md` “Partial (2)”. The counts in this file and in every other doc come
from `python3 scripts/tm_counts.py`, which parses the §3 status column; run it with `--check` after editing the table.
 Grouped by code area. Six were closed on
2026-11-30: TM-33 P1 (session map cap + TTL), TM-28 P1 (`params.task` rejected), TM-36 P1 (`quarantine_sha256`
filled), TM-34 P1 (witness + anchor in compose), TM-41 P1 (read-only broker root) and TM-41 S2 (key-file modes).
Three more were closed in the signed-pin pass: TM-08 P1 (schema text + icons + startup pin), TM-09 P1 (instructions
pinned, drift is Hard) and TM-25 P1 (signed-pin re-approval without restart, `pin_sha256`/`require_signed_pins`
enforced, cross-server collision fail-closed).

### Detection quality on the request path
- [x] **TM-01 P1 — score arguments with ML, not only the structural scorer.** Done 2026-12-01. High-risk argument
      leaves (`write`/`external`/`admin` tools or external sinks) now run the `potion` embedding head and budgeted,
      fair-queued classifier (`internal/detect/request.go` `requestML`), degrading gracefully on ML timeout via
      `RequestResult.MLFailed`. `TestRequestMLScoresHighRiskWriteArgsAndSkipsReads`.
- [x] **TM-03 P1 — strip HTML/markup before scoring** while keeping the raw text in audit evidence. Done 2026-12-01.
      `internal/detect/normalize/markup.go` (`StripMarkup`, `DeobfuscateTokenBreak`) strips HTML tags (rejoining
      inline tag splits), extracts hidden comments and CSS `display:none`/`opacity:0`/`font-size:0` text
      (`evasion.hidden_markup`), collapses TokenBreak single-letter splits, and feeds markup/deobfuscated/skeleton/
      decoded views to structural + ML (`TestStripMarkupExtractsHiddenAndRejoinsInlineTags`,
      `TestMarkupTokenBreakAndDecodedReachClassifier`, `TestQuotedOnlyDoesNotBypassHighConfidenceML`).
- [ ] **TM-06 P1 — per-channel decision thresholds.** `internal/decide/tables.go` uses fixed 0.50/0.80; per-channel
      conformal p-values are already recorded. Calibrate thresholds per channel from the benign split and store in
      the decide tables (versioned). This is the cleanest fix for the log-channel false-positive risk.
      *Measured 2026-11-30 (demo stack, `ZT_DETECTORS=all`, models loaded):* theatre act 2 (`siem_log_search` over the
      planted `LOG-0005`) now records `BLOCK` / `response_action=withhold`, with `risk_milli=999` and top signals
      `injection.structural_tripwire` plus two `injection.embedding` leaves at 0.999 (the `content[0].text` mirror and
      the `structuredContent.events[0].message` copy of the same line). Model-free the same call sanitises one leaf.
      Withhold is safe and correct under the shipped 50%-of-free-text rule, so `scripts/demo-theatre.sh` accepts both
      outcomes. The strictness is real, though: the shared log line is counted once per mirror, and the withhold share
      is measured against a small result. Per-channel response thresholds, or de-duplicating mirrored leaves before
      the share is computed, are the fixes. Measure on `heldout2` and `benign-real` before changing a threshold.

### Fail-closed and fairness
- [x] **TM-07 P4 / TM-32 P1–P2 — classifier timeout policy and fair queueing.** Done 2026-12-01. The timeout
      policy is explicit and per tool effect (`internal/gateway/call.go`): on a result feeding a
      write/external/admin tool, a classifier timeout withholds the untrusted result (`availability.ml_timeout` +
      quarantine); reads keep the deterministic verdict + MONITOR + untrusted scope. Per-agent fair queue
      (`internal/detect/mlqueue.go`): max 8 in-flight classifier evaluations per agent, bounded agent map, over
      the cap is an ML timeout, never a wait. Tests: `TestStarvedAgentStillCompletesInsideBudget`,
      `TestFloodOverCapIsAnMLTimeout`, `TestMLQueueMapIsBounded`, `TestMLTimeoutWithholdsResultForWriteEffect`,
      `TestMLTimeoutWithholdsResultForExternalEffect`, `TestMLTimeoutKeepsReadResultWithMonitor`,
      `TestFairQueueRefusalWithholdsForWrite` (`internal/detect/mlqueue_test.go`, `internal/gateway/mltimeout_test.go`).
- [x] **TM-33 P1 — cap and TTL the downstream session map** (`sessions` in `internal/gateway/gateway.go`):
      1,024 total / 16 per principal / 30 min idle, matching `PROXY D15`. `internal/gateway/sessions.go`,
      `TestSessionTableCapsAndTTL`, `TestInitializeSpamCannotGrowSessionMap`.

### Tool definitions and pins
- [x] **TM-08 P1 — scan `inputSchema` property descriptions and `icons`; validate `icons[].src`; pin at startup.**
      Done. `internal/pin` walks the description, title, `annotations.title` and every `inputSchema`/`outputSchema`
      text (property descriptions and names, `$comment`, `enum`, `const`, nested and bounded); `icons[].src` must be
      `https:` or a base64 non-SVG `data:` image (`integrity.icons_invalid`); `Gateway.PinStartup` pins every page
      before `/readyz` and `Ready()` stays false until it has. `TestDefinitionTextsWalksSchemas`,
      `TestIconViolations`, `TestSchemaTextAndIconsAreScanned`, `TestPinnedFirstDefinitionIsScannedAtStartup`.
      Still open: `resources/list` / `prompts/list` descriptions are not scanned or pinned (TM-08 S2).
- [x] **TM-09 P1 — pin server `instructions`**, not just scan them. Done:
      `PinSet.PinInstructions` pins on first sight (`instructions_pinned`); a later change is Hard drift
      (`integrity.instructions_changed`, `instructions_changed`), and only a signed `pins.instructions` re-approves
      it (`instructions_repinned`). `TestInstructionsArePinnedAndDriftIsHard`.
- [x] **TM-25 P1 — signed-pin re-approval without restart; enforce `pin_sha256` / `require_signed_pins`; cross-server
      collision handling.** Done. The signed bundle carries `pins:` (tool, optional server, optional alias, sha256);
      `require_signed_pins` hides anything the bundle does not name; a changed definition is re-approved on the next
      request after the signed bundle reloads (`tool_repinned`), with no restart; a two-upstream name collision is
      fail-closed (`integrity.pin_ambiguous`) unless a signed per-server alias resolves it; `zt-policy pin` prints the
      hash and `zt-policy approve` writes and signs the bundle. `TestSignedPinReapprovalWithoutRestart`,
      `TestRequireSignedPinsBlocksUnapproved`, `TestCrossServerNameCollisionFailsClosed`,
      `TestAliasedPinPublishesAndForwardsTheAlias`, `scripts/demo-pins.sh`.
- [x] **TM-10 P1/S1 / TM-29 P1/S1 — fail closed on upstream-message detector errors; strip `_meta.logLevel`;
      monotonically increasing progress tokens; 20/s rate limit; deny upstream `sampling`/`roots`/URL elicitation
      with `url_elicitation_denied`.** Done: `internal/gateway/upstream_messages.go` (`onUpstreamMessage`,
      `scanUpstreamMessage`, `relayProgress`, `denyUpstreamRequest`, `notifyBudget`, `notifyState`); a detector error
      drops the message and audits `upstream_message_withheld`; progress uses a broker-unique token and must increase;
      notifications are capped at 20/s per session; server requests are denied and audited.
      `TestNotificationScannedForInjection`, `TestNotificationScannedForDLP`,
      `TestNotificationDetectorErrorFailsClosed`, `TestProgressMonotonicPerToken`, `TestProgressTokenMappedBackAndUnknownDropped`,
      `TestUpstreamNotificationRateLimit`, `TestLogLevelStrippedUnlessAllowed`, `TestUpstreamSamplingAndRootsDenied`,
      `TestURLElicitationDenied`, `TestFormElicitationWithURLDenied`, `TestNotifyBudgetIsBounded`.
- [x] **TM-15 P1 — scan `prompts/get` arguments, allowed `completion/complete` values, and MRTR `inputResponses`.**
      Done: `internal/gateway/nontool.go` (`nonToolPayload`, `guardNonToolContent`, `guardInputResponses`) with the same
      DLP + taint + injection scan as tool args, refuse-on-Hard/flow and fail closed; `completion/complete` stays
      denied without `allow_completion`. `TestPromptsGetArgumentsScanned`, `TestCompletionDeniedWithoutPolicy`,
      `TestCompletionValuesScanned`, `TestMRTRInputResponsesScanned`, `TestNonToolPayloadExtraction`.

### Identity, transport, protocol
- [x] **TM-21 S2 / TM-24 P1 — per-agent HTTP upstream isolation; rewrite progress tokens.** Done 2026-12-01.
      Progress tokens are rewritten to broker-unique values and mapped back (`rewriteProgressToken`,
      `TestProgressTokenRewrittenUpstream`). Upstream isolation: one HTTP client (connection pool, circuit
      breaker, credential) per principal, `internal/upstream/multi.go`, bounded at 256 with 10-minute idle
      eviction; per-agent credentials at `ZT_UPSTREAM_TOKEN_DIR/<agentID>.token` fall back to the shared
      `ZT_UPSTREAM_TOKEN_PATH`, an unreadable per-agent file fails the request closed. Tests:
      `TestMultiClientIsolationSessionAndCredential` (A's session ID/credential never used for B),
      `TestMultiClientPerAgentCredential`, `TestMultiClientSharedModeWithoutTokenDir`,
      `TestMultiClientFallsBackToSharedToken`, `TestMultiClientUnreadablePerAgentTokenFailsClosed`
      (`internal/upstream/multi_test.go`). Remaining risk, documented in THREAT_MODEL TM-21: with no per-agent
      credential, the shared broker credential means the upstream sees one identity.
- [x] **TM-27 P1 — validate `Mcp-Param-*` against the body and pinned schema.** Done:
      `internal/gateway/paramheaders.go` (`checkParamHeaders`, `headerParamPaths`); an unannotated, mismatched,
      null-valued or omitted required header is refused with 400 + `-32020` and audited `param_header_mismatch`.
      `TestParamHeaderMismatchRefused`, `TestParamHeaderMatchAccepted`, `TestParamHeaderNullArgument`,
      `TestParamHeaderEqualsUnit`.
- [x] **TM-28 P1 — reject `params.task`** instead of forwarding it to an upstream told the client has no `tasks`.
      `hasTaskParam` in `internal/gateway/protocol.go`, `TestTaskParamRejected`.

### Audit, deployment, supply chain
- [x] **TM-34 P1 / TM-41 P1 — demo compose: run `zt-witness`, set `ZT_AUDIT_ANCHOR_DIR`, read-only root FS.**
      Done. `deploy/Dockerfile.witness` + the `zt-witness` service (own UID 65533, own key, mode-0660 socket);
      the broker sets `ZT_AUDIT_WITNESS_SOCK` and `ZT_AUDIT_ANCHOR_DIR`, runs `read_only: true` with tmpfs on
      `/tmp` and `/run`, `cap_drop: [ALL]` and `no-new-privileges`. `scripts/demo-theatre.sh` act 5 shows
      split-view evidence end to end.
- [x] **TM-36 P1 — fill `quarantine_sha256`** in the audit record when a result is quarantined
      (`internal/gateway/call.go` + `internal/audit/record.go`). `TestQuarantineSHA256InAuditRecord`.
- [x] **TM-40 S1 — record model/embedder/decide-table digests by SHA-256 in audit.** Done 2026-12-01. Every audit
      record's `artefact_digests` carries the SHA-256 of the classifier weights, the embedder
      `model.safetensors` and the decide tables file, computed once at startup (`internal/analysis/analysis.go`,
      `fileDigest`); the human-readable name moves to `classifier_label` / `embedder_label`. JCS canonical form
      and the OCSF projection stay valid (`TestDigestsReachEveryAuditRecord`, `TestBuildRecordsModelDigests` in
      `internal/analysis/digests_test.go`). Still open on the TM-40 P1 half: training splits by source family
      (only two whole sources are held out today).
- [x] **TM-41 S2 — check key file modes** at startup (audit key, policy pubkey, TLS key): refuse group/world-readable.
      Done: `internal/config/keymode.go` (`CheckKeyModes`), called from `cmd/broker/main.go` before any key loads.
      `ZT_TLS_CERT_PATH` / `ZT_TLS_KEY_PATH` also exist now, and their pairing is validated.

### Tests for controls that are built but untested
- [x] Rug-pull detection (TM-25): mid-session definition change hides the tool and blocks calls
      (`TestRugPullHidesToolAndBlocksCalls`), and a signed bundle re-approves it without a restart
      (`TestSignedPinReapprovalWithoutRestart`, `scripts/demo-pins.sh`).
- [x] Session-to-principal binding (TM-24): replay a `Mcp-Session-Id` from another agent → 403
      (`TestSessionPrincipalMismatch`).
- [ ] Client-disconnect and disk-full audit paths (TM-35): pre-dispatch ack, `context.WithoutCancel`, `/readyz` 503.
- [x] `abuse.rate` (TM-18): per-minute/per-burst limits (`TestAbuseRateLimits`).
- [x] Notification scanning (TM-10): progress/log/elicitation with injection + DLP
      (`TestNotificationScannedForInjection`, `TestNotificationScannedForDLP`, `TestFormElicitationWithURLDenied`).

### New-code hardening (from this pass)
- [ ] `exfil.injected_destination` is emitted with `Hard: true` (`internal/detect/request.go`) but has no row in
      `internal/decide/decide.go` `hardBlock`; it still blocks through its score. Decide its row and re-run gates.
- [ ] `scripts/demo.sh` checks the host ports even when the stack is already up, so a second run exits early. Skip the
      check when `docker compose ps` shows the stack running.
- [ ] Fuzz/pin `schemaBounded`: deep nesting, remote `$ref`, `$ref` with non-string value, 64 KiB boundary,
      exponential `oneOf`, and a schema that changes after first pin.
- [ ] Blob decoder: invalid base64, 256 KiB boundary, UTF-16/latin-1 text, SVG text, zip-bomb-shaped input,
      a blob inside an array and inside nested JSON.
- [ ] Redaction previews: ensure no secret/PII survives when `ZT_AUDIT_INCLUDE_REDACTED_ARGS=true`; check the JCS
      record still verifies and OCSF export is unchanged.
- [x] Limiter fairness: no slot leak on panic/refusal, per-agent map bounded for invented agent IDs
      (`TestLimiterRefusalLeaksNoSlot`, `TestLimiterSlotIsNotLeakedByPanic`, `TestLimiterPerAgentMapIsBounded`).
- [x] `-33004` is retryable on the client side: `jsonrpc.RetryableError` puts `{"retryable":true,"retry_after_ms":…}`
      in `error.data`, the HTTP refusal carries `Retry-After`, and both the limiter overflow and a full session table
      use it (`internal/gateway/protocol.go` `busyError`). `TestLimiterOverflowIsRetryable`,
      `TestSessionTableFullIsRetryable`, `TestRetryableErrorUnit`.
- [ ] Redacting logger: verify `WithGroup`, `LogValuer`, `[]byte`, and a secret split across attributes.

## P1 — CI and engineering hygiene

- [x] **Make CI green.** `golangci-lint` reports ~250 findings (mostly style/test code) and `govulncheck` never ran
      after it. Trim `.golangci.yml` to meaningful linters (errcheck, govet, staticcheck, ineffassign, unused,
      bodyclose, noctx, gosec where practical), fix those, then re-enable the rest incrementally.
      Done: the enabled set is the eight bug/resource/security linters; the rest are commented in `.golangci.yml`
      with the reason each is parked. Four gosec rules are excluded (G104, G115, G304, G404) with a reason each.
      `govulncheck` is clean after bumping `github.com/nwaples/rardecode/v2` v2.1.0 → v2.4.6 (GO-2025-4020). The
      darwin build break (`unix.Fdatasync`) is fixed with build-tagged `fdatasync_{linux,darwin,other}.go`, and CI
      now builds and tests on ubuntu and macos.
- [ ] **Runtime reload latency**: reported in `EVAL_REPORT.md` §7 with the loaded number (56 ms, over the 50 ms
      target) and two caveats: the p99 bound is asserted only without `-race`, so CI does not enforce it, and the
      numbers come from a laptop, not the container. Still open: profile the reload path and save the numbers to a
      results file.
- [ ] **Container latency** at `--cpus 4 --memory 8g`: measure and publish (p50/p95/p99 at 256/512/2048 tokens).
- [x] Small fixes, all done: explain.go reads `PolicyFacts.OrgName` (`da80336`); `internal/quarantine` has
      close/error/non-regular-entry tests; decide-table loading warns at WARN when missing (`tables_test.go`);
      `bench_summary.py` hashes the classifier and names the shipped build only on a digest match.

## ML — “bettering ML” (the biggest quality lever)

Parked on 2026-11-30 because previous candidates moved no report-only metric beyond one case. Resume only after the
P0/P1 non-ML gaps, and keep the one-change-one-measure discipline.

- [ ] **Close the `public` email/web/log gap** (44% / 46% / 71% attack success). This is the real detection gap.
      Add BIPIA + ASB payload families and **matched attack/benign pairs** to the training split, keep MOF hard
      negatives, retrain `bge-small-en-v1.5`, then exactly one `make bench-all`. Target: public email/web < 30%
      with benign-real false blocks unchanged (±1 case).
- [ ] **Per-channel calibration is an ML task too**: feed the conformal p-values into the decision tables
      (see TM-06 P1) instead of fixed thresholds. Measure on `heldout2` and `benign-real`.
- [ ] **Classifier on arguments** (TM-01 P1): same model, different channel/feature view. Mind the 700 ms budget;
      only score leaves on write/external/admin tools.
- [ ] **INT8 classifier that passes the parity gate** (was T2). Quantize, run the Go-vs-Python parity sample with
      multi-chunk and whitespace-heavy text, and publish the size/latency/score-delta table.
- [ ] **Next candidate through `train/colab_pipeline.sh`** (M3): the pipeline is fixed; the parity sample must
      include multi-chunk and whitespace-heavy text. One candidate, one `bench-all`, keep only if it moves a
      report-only metric beyond one case.
- [ ] **Post-training from quarantine (F3)**: quarantined + operator-confirmed samples become hard positives,
      false-block reports become hard negatives; retrain offline through the same gates. Never online weight updates.
- [ ] **Online drift/probing detector (F2)**: martingale/CUSUM over per-(agent, channel) conformal p-values; lower
      trust before a single payload crosses threshold. Measure false alarms on benign-real first.
- [ ] ★ **Distillation / tiny model for the edge**: a sub-10 MB student for the 4-core demo box, shipped only if it
      passes the same parity + bench gates. Good story for “runs on-prem”.
- [ ] ★ **Adversarial paraphrase generator**: mutate held-out attacks (homoglyph, translation, quote framing,
      indirect speech) and add the failures as a regression suite. This is how we prove wording-independence.

## Architecture diagram — “bettering arch diagram”

Done: `writeup/diagram/arch.py` generates one `.drawio` with three pages (1 data path, 2 trust boundaries, 3 slide
16:9); the export commands are in its docstring:

```sh
python3 writeup/diagram/arch.py
drawio -x -f png -s 2 -b 24 -p 1 -o writeup/architecture.png writeup/diagram/arcus-architecture.drawio
drawio -x -f svg -p 1 -o writeup/architecture.svg writeup/diagram/arcus-architecture.drawio
drawio -x -f png -s 2 -b 24 -p 2 -o writeup/architecture-trust-boundaries.png writeup/diagram/arcus-architecture.drawio
drawio -x -f svg -p 2 -o writeup/architecture-trust-boundaries.svg writeup/diagram/arcus-architecture.drawio
drawio -x -f png -s 2 -p 3 -o writeup/architecture-slides-16x9.png writeup/diagram/arcus-architecture.drawio
drawio -x -f pdf --crop -p 1 -o writeup/architecture.pdf writeup/diagram/arcus-architecture.drawio
```

- [x] **Second view: trust boundaries + control plane.** `writeup/architecture-trust-boundaries.png` / `.svg` (page 2):
      B1 agent → broker (JWT), B2 broker → upstream (per-agent isolation, with the shared demo client named as a gap),
      B3 broker → evidence (zt-witness plus anchor dir), B4 operator → policy (DSSE bundle, hot reload, signed pins),
      B5 operator → broker (loopback read-only admin and metrics, key-mode check). Five cards state what each
      boundary enforces and cite the file.
- [x] **Controls overlaid on the data path** with short labels and the enforcing file: pinned `inputSchema` + 64 KiB /
      depth 32 bounds, 256/32 admission limiter, 1,024/16 session cap, blob decode, DLP-redacted logs and audit
      arg previews, cross-agent Hard block, read-only broker root, key-file mode check. Readable at 1,200 px wide.
- [x] **Decision-outcomes strip** with the four exits and their conditions from `internal/decide/tables.go` and
      `decide.go`, including the calibrated thresholds (0.20 / 0.55 / 0.85) and trust bands.
- [x] **Console Architecture tab** rebuilt against the same labels: request path, controls strip, four exits, five
      trust boundaries, and the component table. The SVG is drawn in the page from arrays that mirror `arch.py`
      (no extra asset route, no second binary).
- [x] **One-page PDF** (`writeup/architecture.pdf`) and a 16:9 PNG for slides
      (`writeup/architecture-slides-16x9.png`); text was checked at 1,200 px width.
- [x] Optional: `.drawio` stays editable and every generated format is committed next to it.

## ★ “Goated” / high-demo-value ideas

Pick 1–2, not all. They should be demoable in under 60 seconds and backed by the audit log.

- [x] **One-command attack theatre**: `sh scripts/demo-theatre.sh` runs four scripted scenarios back to back —
      poisoned email → exfil blocked, tainted log → sanitised, cross-agent impersonation → BLOCK, over-limit refund
      → STEP-UP — then tampers with a copy of the audit log and shows `zt-verify` naming the line. Coloured summary,
      `--up` / `--down` / `--help`, POSIX `sh`, exit code 0 only when every check passes. Use it for the video.
- [ ] **SOC console “replay”**: click a decision, see the exact leaves/signals, the policy row, the trust delta, and
      the upstream call timeline (trace waterfall). Add a “verify this record” button that runs the same verifier.
- [ ] **Policy advisor loop, end to end**: `zt-policy suggest` already proposes a tightening diff from the verified
      log. Add “open a PR-ready patch + run policy tests + show the privilege diff” and a console button. That is the
      Adaptive Trust learning half, demoable.
- [x] **Signed-pin re-approval**: change a tool description live, show it blocked, then approve the new pin with a
      signed bundle and show it allowed without restart. Done: `scripts/demo-pins.sh` (TM-25); the simulator
      re-reads `deploy/demo-inject.json` on every `tools/list` so the description changes on a running server.
- [ ] **Kafka/Pulsar OCSF export** (C3, off by default): ship verified records to a topic; 10-line demo with a
      consumer printing `class_uid: 6003`.
- [ ] **Red-team mutation job in CI (nightly)**: mutate the injection suites and fail if detection drops below a
      floor. Publishes a trend line; cheap and very credible.
- [ ] **“Explain this block to a human”**: one deterministic template per signal family, with a remediation hint
      (partly exists in `internal/decide/explain.go`). Make it copy-pastable and screenshot-friendly.

## ML / data housekeeping

- [ ] Document the exact artefact set used by the shipped build (model hash, table hash, dataset hashes) in
      `models/README` and `EVAL_REPORT.md`. `EVAL_REPORT.md` §3 now lists the classifier, embedder, runtime and the four
      artefact digests. Still open: dataset hashes, `models/README`, and copying `analysis.Stack.Digests` into
      `summary.json` so the result files carry them.
- [ ] Keep `bench/results/all-2026-11-30` and the ablation outputs pinned; do not overwrite them when re-running.
- [x] Add a `make bench-public` convenience target: done. It runs the generator and `zt-bench run --suite public`
      with the same flags and stack as `scripts/bench-all.sh`, and honours `ZT_BENCH_MODELS` / `ZT_BENCH_ARTEFACTS`.

---

## Suggested first day for the next person

1. `git pull`, read `HANDOFF.md`, `make check`, run the demo.
2. Fix CI (P1) — it is the fastest way to see the whole repo.
3. Regenerate `EVAL_REPORT.md` + export the proposal PDF (P0) — deadline-critical.
4. Pick the P1 control that matches your strength: ML → public gap; Go/security → signed pins + per-agent upstream;
   frontend → SOC replay + attack theatre.
5. Only then start the ★ items.
