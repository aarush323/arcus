# Tamper-Evident Audit Log & `zt-verify` CLI Design

Status: **decided** (after the joint architecture review, [reviews/ARCH_REVIEW.md](reviews/ARCH_REVIEW.md)). Every design decision below is closed. Where the Sentinel Sandbox contract (`sentinel audit test`) is not yet published, each section states the **default** we ship and the **single seam** where the sandbox variant plugs in.

Sources: [REQUIREMENTS.md](REQUIREMENTS.md), [PROXY.md](PROXY.md), [HEIMDALL_REUSE.md](HEIMDALL_REUSE.md), [research/policy-and-audit.md](../research/policy-and-audit.md) Part B, [research/RESEARCH.md](../research/RESEARCH.md) §9, and our existing Heimdall Go code (`~/projects/switchshi/Heimdall/internal/domain/change/{hash,jsonstrict}.go`, `internal/adapters/gitlog/logfile.go`, `internal/domain/dsse/dsse.go`).

---

## 1. Architecture Overview

The audit subsystem provides cryptographic tamper-evidence for every security decision made by the broker, with zero internet dependencies, predictable sub-millisecond hot-path overhead, and direct SIEM readability.

```
  proxy request goroutines (up to 256)
         │  AuditInput (over bounded chan, cap 512)
         ▼
  ┌─────────────────────────────────────────────────────────────────────┐
  │ single writer goroutine (internal/audit)                            │
  │  1. assign seq, prev_hash                                           │
  │  2. strict check + RFC 8785 JCS canonicalize + SHA-256 chain        │
  │  3. update RFC 6962 Merkle frontier (O(log N) RAM)                  │
  │  4. O_APPEND write JSONL line + smart group-commit fdatasync        │
  │  5. ack caller (downstream response sent ONLY after fdatasync)      │
  │  6. every 100 recs / 5 s / rotation / shutdown:                     │
  │       sign C2SP Ed25519 checkpoint ──▶ checkpoints/<seq>.ckpt       │
  │       submit consistency proof ──────▶ zt-witness (Unix sock)       │
  │       atomic copy ───────────────────▶ ZT_AUDIT_ANCHOR_DIR          │
  └─────────────────────────────────────────────────────────────────────┘
         │                                     │
         ▼                                     ▼
   audit.jsonl (+ rotated segments)     checkpoints/ + external anchor
         │                                     │
         └──────────────▶ zt-verify CLI ◀──────┘
                          (check | inspect | export)
```

**Threat model covered:**
- **Post-hoc log editing, insertion, deletion, reordering** → caught by the per-record SHA-256 hash chain over strict RFC 8785 canonical JSON and contiguous `seq` numbers.
- **Whitespace / JSON key-order reformatting** → does not break verification (JCS canonical form).
- **Parser-differential smuggling** (duplicate JSON keys, invalid UTF-8, lone surrogates, ambiguous floats) → refused at write and verify time (`checkStrictJSON`).
- **Tail truncation** (deleting the last *k* lines of an otherwise valid chain) → caught by periodic Ed25519-signed C2SP checkpoints (`size > log_record_count`).
- **Full history rewrite (even with a compromised broker signing key)** → caught by the offline local witness (`zt-witness`, holding a separate Ed25519 key and verifying RFC 6962 consistency proofs) and/or read-only external anchor directory.
- **Crash mid-write** (partial last line) → recovered deterministically on broker startup without masking mid-log tampering.
- **Unaudited actions** → impossible by construction: the proxy sends the downstream MCP response only after the audit writer acknowledges `fdatasync`; any write error blocks the call and flips `/readyz` to unhealthy ([PROXY D13](PROXY.md)).

---

## 2. Decisions

### D1. Record Schema & Privacy-Preserving Redaction

Every record is a single UTF-8 JSON object terminated by `\n` (JSON Lines). Maximum line size is **`MaxRecordBytes = 64 KiB`** (lifted from Heimdall `gitlog.MaxEventBytes`); typical size is **1.2–2.2 KiB** (well under 4 KiB).

#### Record kinds (`kind`)
| `kind` | When emitted |
|---|---|
| `call_dispatched` | Before the upstream call for every `write` / `external` / `admin` effect, durable before execution ([PROXY D8 stage 9, D13](PROXY.md)). Carries the request decision. |
| `call_completed` | After the response pipeline for every executed call (the only record for reads). Carries the request decision, response action, `upstream_is_error` and `outcome`. Shares `decision_id` with its `call_dispatched`. |
| `call_refused` | A `tools/call`, `resources/read`, `prompts/get` or `completion/complete` refused before execution (BLOCK, denied STEP-UP, schema/argument refusal). |
| `mcp_event` | Other inspected events, named by `event_type`: `tools_list`, `initialize`, `discover`, `method_denied`, `session_principal_mismatch`, `session_refused`, `capacity_refused`, `task_param_rejected`, `identity_rejected`, `param_header_mismatch`, `tool_pinned_startup`, `tool_definition_changed`, `tool_poisoned`, `url_elicitation_denied`, `elicitation_denied`, `upstream_request_denied`, `upstream_message_withheld`, `upstream_notification_rate_limited`, `progress_not_monotonic`, `unexpected_result_type`, `unsolicited_upstream_response`, `upstream_protocol_error`, `quarantine_write_failed`, `witness_unavailable`, `audit_tail_recovered`, `internal_error`, `tool_repinned`, `tool_name_collision`, `tool_icons_invalid`, `instructions_pinned`, `instructions_changed`, `instructions_repinned`. |
| `policy_reload` | Every reload attempt; `event_type` is `policy_reloaded`, `policy_reload_failed` or `policy_privilege_expanded` ([POLICY §5](POLICY.md)). |
| `rotate` | First record of a new rotated segment; binds the previous segment's filename, SHA-256, and final `seq`/`hash`. |
| `frame_drop_summary` | 1-second aggregate count of pre-stage-2 malformed/oversize frames ([PROXY D13](PROXY.md)). |

#### Exact fields (every field except `hash` is covered by the SHA-256 chain)

To eliminate IEEE-754 floating-point canonicalization edge cases by construction, **no JSON floats or exponents are permitted anywhere in a record**. All scores are integer milli-points (`0..1000`), all durations are integer microseconds (`int64`), and timestamps are UTC RFC 3339 nanosecond strings plus `int64` Unix epoch milliseconds.

| Field | Go Type | Hashed? | Description |
|---|---|---|---|
| `schema_version` | `int` | Yes | Always `1` for this spec. |
| `seq` | `int64` | Yes | Strictly contiguous `1, 2, 3, ...`; never resets across rotations. |
| `id` | `string` | Yes | Unique record ID (`rec_<uuidv7>`). |
| `decision_id` | `string` | Yes | Decision ID (`dec_<uuidv7>`), identical to `audit_id` in [PROXY D9](PROXY.md); shared by a `call_dispatched` and its `call_completed`; `""` for records without a decision. |
| `event_type` | `string` | Yes | Sub-type for `mcp_event` and `policy_reload` (list above); `""` otherwise. |
| `ts` | `string` | Yes | UTC RFC 3339 nano (`time.RFC3339Nano`, e.g., `"2026-11-30T10:00:00.123456789Z"`). |
| `time_ms` | `int64` | Yes | Unix epoch milliseconds (mirrors OCSF `time`). |
| `kind` | `string` | Yes | One of the `kind` values above. |
| `broker_id` | `string` | Yes | Stable broker instance identifier (`ZT_BROKER_ID`, default hostname/container ID). |
| `trace_id` | `string` | Yes | Trace ID of the agent's W3C trace context (header or `_meta`) if valid, else the broker's root trace for a traced `tools/call`, else `""` ([PROXY D17](PROXY.md)). |
| `span_id` | `string` | Yes | The broker's `tools/call` span ID when tracing is on, else `""` ([PROXY D17](PROXY.md)). |
| `prev_hash` | `*string` | Yes | `null` for `seq == 1`; 64-char lowercase hex SHA-256 of `seq-1` for `seq > 1`. |
| `principal` | `PrincipalRef` | Yes | `{ "agent_id", "token_jti", "token_kid", "session_id" }`. Empty strings if rejected before identity. |
| `mcp_method` | `string` | Yes | MCP JSON-RPC method (e.g., `"tools/call"`), `""` for lifecycle records. |
| `tool` | `*ToolRef` | Yes | `null` for non-tool events; see below. |
| `policy` | `PolicyRef` | Yes | `{ "bundle_version": int64, "bundle_digest": string, "matched_rules": []string }`. |
| `decision` | `string` | Yes | The canonical `core.Outcome` string ([ARCHITECTURE §3](ARCHITECTURE.md)): `"ALLOW"` \| `"ALLOW_WITH_MONITORING"` \| `"STEP_UP_VALIDATION"` \| `"BLOCK"`, or `"INFO"` for records without a decision. |
| `outcome` | `string` | Yes | What happened: `"executed"` \| `"refused"` \| `"upstream_error"` \| `"client_disconnected"` \| `"timeout"`. |
| `upstream_is_error` | `bool` | Yes | The upstream result had `isError: true` (separate from the broker's decision; [PROXY D8b](PROXY.md)). |
| `response_action` | `string` | Yes | `""` \| `"pass"` \| `"pass_label"` \| `"sanitize"` \| `"withhold"` ([PROXY D8b](PROXY.md)). |
| `risk_milli` | `int` | Yes | Final composite risk score in `[0, 1000]`. |
| `trust_before_milli` | `int` | Yes | Agent trust score in `[0, 1000]` before this call ([DECISIONS §5](DECISIONS.md)). |
| `trust_milli` | `int` | Yes | Agent trust score in `[0, 1000]` after this call. |
| `artefact_digests` | `map[string]string` | Yes | SHA-256 of every model and table the decision used: classifier, embedding model, `struct_weights.json`, `embed_head.json`, `fusion.json`, conformal tables, `decide/tables.json` ([DETECT §9](DETECT.md), [DECISIONS §1](DECISIONS.md)). |
| `policy_reload` | `*PolicyReloadRef` | Yes | Non-null only for `kind == "policy_reload"`: `{ "old_version", "new_version", "old_digest", "new_digest", "signer_key_id", "trigger" (startup\|sighup\|poll), "duration_us", "privilege_change" (narrowed\|unchanged\|expanded), "privilege_diff": []string, "error" }` (schema shared with [POLICY §5.5](POLICY.md)). |
| `signals` | `[]SignalRef` | Yes | Sorted by `(id, detector)`. Each: `{ "id", "detector", "stage", "score_milli", "owasp", "atlas", "evidence_summary" }`. Empty array `[]`, never `null`. |
| `explanation` | `ExplanationRef` | Yes | `{ "summary", "remediation", "template_id" }` — deterministic template output, never LLM-generated. |
| `step_up` | `*StepUpRef` | Yes | `null` unless step-up ran. `{ "approver_kind", "approver_id", "outcome", "latency_us" }` ([PROXY D11](PROXY.md)). |
| `result_sha256` | `string` | Yes | 64-char hex SHA-256 of canonical upstream result, or `""` if tool did not run. |
| `quarantine_sha256` | `string` | Yes | 64-char hex key in `ZT_QUARANTINE_DIR` when response was sanitized/withheld, else `""` ([PROXY D8b](PROXY.md)). |
| `taint_labels` | `[]string` | Yes | Sorted provenance/classification labels applied or matched. Empty array `[]`, never `null`. |
| `latency_us` | `int64` | Yes | Total broker latency in microseconds from request receipt ([PROXY D17](PROXY.md)). |
| `stage_us` | `StageTiming` | Yes | `{ "frame", "identity", "protocol", "schema", "policy", "req_detect", "decide", "step_up", "upstream", "resp_detect" }` in `int64` µs. The audit append's own duration cannot be inside the record it hashes; it is exported as a metric instead. |
| `fail_mode_triggered` | `string` | Yes | `""` \| `"fail_open_monitor"` \| `"fail_closed_block"` ([PROXY D14](PROXY.md)). |
| `rotate` | `*RotateRef` | Yes | Non-null only for `kind == "rotate"`: `{ "prev_file", "prev_file_sha256", "prev_last_seq" }`. |
| `ocsf` | `OCSFView` | Yes | Deterministic OCSF 6003 projection (see D6). Hashed so SIEM fields cannot diverge from core fields. |
| `hash` | `string` | **No** | 64-char lowercase hex `SHA-256(prev_32B \|\| JCS(record_without_hash))`. |

`ToolRef` fields:
```json
{
  "name": "email_send",
  "def_hash": "e3b0c442...",
  "effect": "external",
  "resource_class": "Confidential",
  "resource_uri": "mailto:external@partner.example",
  "args_sha256": "9a8b7c6d...",
  "args_shape": {"body": "<string:len=412>", "to": "<string:len=24>"},
  "args_redacted": null
}
```

#### What is NEVER logged
1. **Raw bearer JWTs or upstream credentials** — only `token_jti` and `token_kid`.
2. **Raw secrets or PII** — never in `explanation`, `signals[].evidence_summary`, or `args_*` ([PROXY D9, D17](PROXY.md)).
3. **Raw tool arguments** — represented by `args_sha256` (cryptographic commitment to exact arguments) + `args_shape` (structural skeleton with keys and leaf types/lengths, following [Docker MCP Gateway's privacy-preserving logging model](https://github.com/docker/mcp-gateway/blob/main/docs/security.md)). Optional `args_redacted` is `null` by default; when `ZT_AUDIT_INCLUDE_REDACTED_ARGS=true`, every secret/PII is replaced with typed placeholders (`[REDACTED:secret:aws_access_key]`, `[REDACTED:pii:pan]`) via `internal/detect/dlp` and string leaves are truncated to 128 UTF-8 runes. The masker receives the leaf's JSON path as well as its text, so a path-keyed rule masks a bare 4–8 digit one-time code under `otp`, `code`, `pin`, `totp` or `mfa`; that rule is redaction-only (see [DETECT §6](DETECT.md)), so it never changes a decision.
4. **Raw tool results or quarantined originals** — represented by `result_sha256` and `quarantine_sha256` pointing into `ZT_QUARANTINE_DIR` (mode `0600`, [PROXY D8b](PROXY.md)).
5. **Raw approver tokens or request bodies** beyond the `step_up` summary fields ([PROXY D11](PROXY.md)).

---

### D2. Canonicalisation: Strict-Integer RFC 8785 (JCS)

- **Chosen:** a strict pre-validator (`CheckStrictJSON`, streaming `encoding/json/jsontext` tokens with byte-level key and number checks) + **`jsontext.Value.Canonicalize`** from the Go standard library, which implements RFC 8785. Until 2026-11-30 this was `github.com/gowebpki/jcs` v1.0.2 (Apache-2.0, verified in [research/policy-and-audit.md](../research/policy-and-audit.md) B.2, listed as a verified implementation in ITU-T X.590); it is now a test-only dependency: a differential test requires byte-identical output on records and hostile strict-integer JSON, so logs written before the switch still verify. The switch cut canonicalisation from 0.40 to 0.25 ms and from 1,355 to 76 allocations per record.
- **Why not Heimdall's `encoding/json` encoder alone:** Heimdall's `hash.go` (lines 67–68) notes that Go's `encoding/json` escapes `U+2028` and `U+2029` even with `SetEscapeHTML(false)`, which differs from [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785). Using `gowebpki/jcs` v1.0.2 guarantees exact byte-for-byte RFC 8785 output so any independent verifier in Python, Node, or Go reproduces identical hashes.
- **Why keep Heimdall's `checkStrictJSON` in front of JCS:** `checkStrictJSON` (lifted from `~/projects/switchshi/Heimdall/internal/domain/change/jsonstrict.go`) rejects:
  1. Invalid UTF-8 and lone/reversed surrogate pairs (closing the exact class of bug from [gowebpki/jcs#5](https://github.com/gowebpki/jcs/issues/5), fixed in v1.0.2 on 2026-09-20).
  2. Duplicate object keys (prevents parser differentials).
  3. Keys outside `[A-Za-z0-9_]+`.
  4. Fractional numbers, exponents, and leading zeros (prevents float-formatting ambiguity).
  5. JSON nesting depth > 64 and trailing tokens after the root object.
- **Hash input construction:** Marshal the record struct with `hash` omitted → validate with `checkStrictJSON` → transform with `jcs.Transform` → obtain canonical UTF-8 bytes with no trailing newline.

---

### D3. Hash Chain, Genesis, Sequence Numbers & Merkle Frontier

Lifted directly from Heimdall's `internal/domain/change/hash.go` (`Hash`, `Chain`, `VerifyChain`) and extended with an in-memory RFC 6962 Merkle frontier (`golang.org/x/mod/sumdb/tlog` v0.43.0, BSD-3-Clause):

- **Hash type:** `type Hash [32]byte`, JSON-encoded as 64 lowercase hex characters (`^[0-9a-f]{64}$`).
- **Genesis (`seq == 1`):** `prev_hash` in JSON is `null`; the 32-byte prefix `prev` passed to SHA-256 is 32 zero bytes (`[32]byte{}`).
- **Step (`seq == i`):**
  ```
  canon_i = JCS(record_i without "hash")
  hash_i  = SHA-256(prev_i_raw_32B || canon_i)
  ```
  where `prev_1_raw_32B = 0x00^32` and `prev_i_raw_32B = hash_{i-1}` (raw 32 bytes). Because `prev_hash` (hex or `null`) is also inside `canon_i`, the predecessor hash is committed both as raw prefix and inside the canonical JSON.
- **Sequence numbers:** `seq` starts at `1` and increments by `+1` per record across the entire lifetime of the audit log, including across file rotations.
- **RFC 6962 Merkle frontier:** On every appended record `i`, the writer computes `leaf_i = tlog.RecordHash(hash_i[:])` (`SHA-256(0x00 || hash_i)`) and updates an O(log N) frontier (at most 64 × 32 B = 2 KiB RAM) plus stores internal tree nodes in a compact sidecar file (`checkpoints/tree.hashes`, 32 bytes per node) so `tlog.ProveTree(newSize, oldSize, ...)` can generate RFC 6962 consistency proofs in O(log N) time for the witness.

---

### D4. Signing, Checkpoints, Key Rotation & Anti-Truncation / Anti-Rewrite

#### Why periodic signed checkpoints instead of per-record signatures
Per-record Ed25519 signatures still fail to detect **tail truncation** (deleting the last *k* records leaves a log where every remaining signature is valid) and keep signing on every request's hot path ([Crosby & Wallach, USENIX Security 2009](https://static.usenix.org/event/sec09/tech/full_papers/crosby.pdf)). Instead, we pair the per-record SHA-256 chain + RFC 6962 Merkle frontier with **periodic Ed25519 signed checkpoints** in the standard **C2SP `tlog-checkpoint` / `signed-note` format** ([C2SP tlog-checkpoint](https://github.com/C2SP/C2SP/blob/main/tlog-checkpoint.md), `golang.org/x/mod/sumdb/note` v0.43.0).

#### Exact checkpoint format
```text
zerotrust-ai/audit/<broker_id>
400
CsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=
head:9f3a8c12e4b701d5...64-hex-chars...

— zerotrust-broker-k1 <base64(4B_keyhash || 64B_ed25519_sig)>
— zerotrust-witness-w1 <base64(4B_keyhash || 64B_ed25519_sig)>
```
- Line 1: origin (`zerotrust-ai/audit/<broker_id>`).
- Line 2: decimal tree size (`== last seq` included in the checkpoint).
- Line 3: standard Base64 of the 32-byte RFC 6962 Merkle root at `size`.
- Line 4 (C2SP extension line): `head:<64-char hex hash of record seq=size>`, directly binding the linear chain tip into the signed note body.
- Blank line, followed by one or more `— <key_name> <sig>` lines (`U+2014` em dash).

#### Checkpoint triggers
A checkpoint is signed and persisted whenever **any** of the following occurs:
1. `ZT_AUDIT_CHECKPOINT_RECORDS` new records appended (default: **`100`**).
2. `ZT_AUDIT_CHECKPOINT_INTERVAL` elapsed since last checkpoint with `>= 1` new record (default: **`5s`**).
3. Every **log rotation** boundary (immediately before closing the rotated segment).
4. **Graceful shutdown** (`SIGTERM`/`SIGINT`), after flushing all buffered records.

Checkpoints are written to `<ZT_AUDIT_CHECKPOINT_DIR>/<seq:012d>.ckpt` via temp-file + `fsync` + atomic `rename` + directory `fsync`, and `<ZT_AUDIT_CHECKPOINT_DIR>/latest.ckpt` is atomically updated.

#### Detecting tail truncation & full rewrite (zero internet)
1. **Tail truncation:** Even with only the broker's own `checkpoints/` directory and public key, deleting records after the last checkpoint fails when `log_size < latest_checkpoint.size` → classified as `TRUNCATED`.
2. **Full rewrite with compromised broker key (offline witness `zt-witness`):**
   - `zt-witness` is a tiny separate program (~150 LoC Go) with its own Ed25519 private key (`ZT_WITNESS_KEY_PATH`) and append-only state file (`ZT_WITNESS_STATE_PATH`). **Deployment: its own container** in the demo `docker-compose.yml` (separate filesystem, separate UID, its own volume), reached over a Unix socket on a shared volume. It never runs inside the broker container: that image is distroless with no init and one UID, and a witness that shares the broker's container shares its trust domain. The broker container on its own (as the organisers run it) relies on checkpoints + `ZT_AUDIT_ANCHOR_DIR`; when `ZT_AUDIT_WITNESS_SOCK` is unset or unreachable, checkpointing proceeds and the witness step is skipped and logged.
   - **Wire protocol** (newline-delimited JSON over the socket, one exchange per checkpoint): broker sends `{"checkpoint": "<signed note text>", "old_size": N, "proof": ["<base64 32B>", ...]}`; witness replies `{"ok": true, "cosignature": "— zerotrust-witness-w1 <base64>"}` or `{"ok": false, "error": "<reason>"}`. 2 s timeout per exchange; a failure is logged and audited as `mcp_event`/`witness_unavailable`, never blocks requests.
   - On each checkpoint, the broker sends `(signed_checkpoint, rfc6962_consistency_proof)` over the local Unix domain socket `ZT_AUDIT_WITNESS_SOCK`.
   - `zt-witness` verifies: (a) the broker's Ed25519 signature; (b) `new_size >= prev_size`; (c) `tlog.CheckTree` proves the new root is an append-only extension of `prev_root`.
   - On success, `zt-witness` atomically appends the checkpoint to its own anchor log, cosigns the note with its Ed25519 key, and returns the cosignature line.
   - If an attacker steals the broker's key and rewrites history (or rolls back the log), `zt-witness` rejects the inconsistent checkpoint, and `zt-verify --anchor <witness_state> --witness-pubkey <witness.pub>` immediately flags **`FULL_REWRITE_SUSPECTED`** or **`TRUNCATED`**.
3. **Second-volume anchor fallback (when single-process container has no witness sidecar):** Setting `ZT_AUDIT_ANCHOR_DIR` to a separate mounted volume writes an atomic copy of every signed checkpoint there. Passing `--anchor <dir>` to `zt-verify` detects both tail truncation and checkpoint deletion/substitution.

#### Key handling & rotation
- **Algorithm:** Ed25519 (`crypto/ed25519`, stdlib), encoded in C2SP `note` vkey/skey format.
- **Broker key:** `ZT_AUDIT_KEY_PATH` (mode `0400`), loaded once at startup inside `internal/audit` only — never accessible to proxy, policy, or detector packages. `config.CheckKeyModes` runs first (`internal/config/keymode.go`, TM-41 S2) and refuses startup when the key is readable by group or others, or when the public keyring is writable by them, naming the setting and the fix. The demo stack runs `zt-witness` in a separate container, UID and key, so a stolen broker key alone cannot rewrite history silently. See `deploy/Dockerfile.witness` and the tamper act in `scripts/demo.sh`.
- **Key rotation:** Operator generates a new Ed25519 keypair, appends the new verifier line to the public keyring (`ZT_AUDIT_PUBKEY_PATH`, retaining all prior public keys so historical checkpoints verify), replaces `ZT_AUDIT_KEY_PATH`, and sends `SIGUSR1` (or restarts). `note.VerifierList` dispatches by 4-byte key hash automatically.
- **Judge verification:** Judges receive only the public keyring file (`audit.pub`, plus `witness.pub` if witness is active) and run `zt-verify`. No secret material is required for verification.

---

### D5. Durability, Smart Group Commit, Crash Recovery & Rotation

#### Single writer + smart group commit
Per [PROXY D13](PROXY.md), one goroutine owns the active file descriptor, `seq`, `prev_hash`, and Merkle frontier. Request goroutines submit `appendReq` over a bounded channel (`cap = 512`) and block until the writer sends back an `AuditReceipt` (or the 1 s audit budget in [PROXY D12](PROXY.md) expires).

**Flush policy (smart group commit):**
- **Low concurrency (0 queued after current record):** write the JSONL line (`O_APPEND`) and call `unix.Fdatasync` **immediately** — zero artificial sleep on p50 latency (~0.1–0.5 ms on local NVMe/overlayfs).
- **High concurrency (requests arrive while `fdatasync` is running):** drain up to `ZT_AUDIT_FLUSH_RECORDS` (default **`32`**) queued records (or wait at most `ZT_AUDIT_FLUSH_MS = 5` ms if a batch is forming), write all lines in one buffered write, execute **one** `unix.Fdatasync`, and acknowledge all callers in that batch.
- **Fail-closed guarantee:** Callers are acknowledged **only** after `fdatasync` returns `nil`. On any write/sync error, the writer returns the error to all waiting callers (causing [PROXY D13](PROXY.md) to BLOCK those calls) and flips the broker's readiness probe (`/readyz`) to `503`.

#### Crash recovery (partial last line)
On startup, `Open()` scans the active `audit.jsonl` with `forEachLine` (lifted from Heimdall `logfile.go`):
1. Every complete line (terminated by `\n`) is strictly parsed and chain-verified.
2. If **only the final line** lacks a trailing `\n` or fails JSON/hash parsing (power loss or `SIGKILL` mid-write):
   - Truncate `audit.jsonl` to `lastValidOffset` (`f.Truncate` + `f.Sync`).
   - Emit a structured `slog.Warn` and append a `kind: "mcp_event"` (`audit_tail_recovered`) record recording `truncated_bytes`.
   - Because no downstream response is ever sent before `fdatasync`, a partial last line can only belong to an unacknowledged call.
3. If **any line before the final line** fails parsing or chain verification, `Open()` returns a fatal error and the broker refuses to start (fail-closed).

#### Log rotation without breaking the chain
Triggered inside the single writer goroutine when `audit.jsonl` reaches `ZT_AUDIT_ROTATE_BYTES` (default **`64 MiB`**):
1. `fdatasync` `audit.jsonl`.
2. Emit, sign, and anchor a checkpoint at current `seq`.
3. Compute `prev_file_sha256 = SHA-256(audit.jsonl)`.
4. `rename("audit.jsonl", "audit-<first_seq:012d>-<last_seq:012d>.jsonl")` + `fsync(dir)`.
5. Open new `audit.jsonl` (`O_WRONLY|O_CREATE|O_EXCL|O_APPEND`, mode `0640`).
6. Write a `kind: "rotate"` record with `seq = last_seq + 1`, `prev_hash = last_hash`, and `rotate: {prev_file, prev_file_sha256, prev_last_seq}`.
7. `fdatasync` new `audit.jsonl` + `fsync(dir)`.

---

### D6. SIEM Readability (OCSF)

One JSONL record serves both cryptographic tamper-evidence and SIEM ingestion. Every record embeds a deterministic `ocsf` object conforming to **OCSF API Activity (`class_uid: 6003`, `category_uid: 6` Application Activity)** ([OCSF API Activity](https://schema.ocsf.io/classes/api_activity), [OCSF classes](https://schema.ocsf.io/classes)):

| OCSF Field | Status in OCSF 6003 | Mapping from Broker `Record` |
|---|---|---|
| `class_uid` | Required | `6003` (API Activity) |
| `category_uid` | Required | `6` (Application Activity) |
| `activity_id` | Required | `2` Read (`effect=read`), `3` Update (`effect=write`), `1` Create (`effect=external`), `99` Other (`admin`/lifecycle) |
| `type_uid` | Required | `600300 + activity_id` |
| `severity_id` | Required | `ALLOW`→`1` (Informational), `ALLOW_WITH_MONITORING`→`2` (Low), `STEP_UP_VALIDATION`→`3` (Medium), `BLOCK`→`4` (High), `BLOCK` on Restricted/identity forgery→`5` (Critical) |
| `time` | Required | `time_ms` (Unix epoch ms) |
| `metadata` | Required | `{ "version": "1.3.0", "product": { "name": "ZeroTrust-AI-Broker", "vendor_name": "ZeroTrust-AI", "version": "<semver>" } }` |
| `status_id` | Recommended | `1` Success (`ALLOW`/`ALLOW_WITH_MONITORING`), `2` Failure (`BLOCK`/denied step-up), `99` Other (`INFO`/pending) |
| `actor` | Recommended | `{ "user": { "uid": principal.agent_id, "type": "AI Agent" }, "session": { "uid": principal.session_id } }` |
| `api` | Recommended | `{ "operation": tool.name, "service": { "name": "mcp-tool-server" }, "request": { "uid": id } }` |
| `authorizations` | Optional | `[{ "decision": decision, "policy": { "name": rule, "version": policy.bundle_version } }]` |
| `attacks` | Optional | Mapped from `signals[]` carrying MITRE ATLAS IDs: `[{ "technique": { "uid": sig.atlas, "name": sig.id } }]` |
| `message` | Recommended | `explanation.summary` |

For downstream SIEMs that expect top-level OCSF documents, `zt-verify export --format ocsf|ocsf-findings` verifies the log first and streams:
- `ocsf`: top-level OCSF `6003` JSONL (putting `seq`, `hash`, `prev_hash`, `quarantine_sha256`, `risk_milli`, `trust_milli` under `unmapped`).
- `ocsf-findings`: top-level OCSF `2004` Detection Finding ([OCSF Detection Finding](https://schema.ocsf.io/classes/detection_finding)) for every record with `len(signals) > 0` or `decision != "ALLOW"`.

---

### D7. The Sandbox Seam (`sentinel audit test`)

Because the Sentinel Sandbox's exact `sentinel audit test` log schema is not yet published, we isolate all sandbox-specific mapping behind **one interface** in `internal/audit/sandbox.go`, selected by `ZT_AUDIT_FORMAT=native|sandbox` (default: `native`):

```go
// SandboxAdapter maps our canonical Record to the Sentinel Sandbox contract.
// Only this file may reference sandbox-mandated field names.
type SandboxAdapter interface {
    // Augment adds or aliases top-level fields required by the sandbox
    // into the superset JSON object before canonicalization and hashing.
    Augment(base map[string]any, rec Record) error
    // MirrorLine, if non-nil, writes an auxiliary line to ZT_SANDBOX_AUDIT_PATH
    // only if the sandbox forbids superset fields or prescribes its own hash.
    MirrorLine(rec Record) ([]byte, error)
}
```

- **Default (`native`):** `NoopAdapter` — emits the schema in D1 directly.
- **When `CONTRACT.md` arrives (`sandbox`):**
  - If `sentinel audit test` accepts extra fields (superset), `Augment` populates the sandbox's required top-level keys alongside our fields; **all** fields except `hash` remain covered by our RFC 8785 chain, so both `sentinel audit test` and `zt-verify` verify the exact same `audit.jsonl`.
  - If `sentinel audit test` rejects unknown fields or mandates a different hash formula, `MirrorLine` writes the sandbox-exact file at `ZT_SANDBOX_AUDIT_PATH` inside the same single-writer `fdatasync` commit, while `ZT_AUDIT_PATH` holds our full checkpointed log.

---

### D8. `zt-verify` CLI

Binary: `cmd/zt-verify` (compiled into the container at `/usr/local/bin/zt-verify`; also callable as `zt-verify` directly).

#### Commands & Flags
```text
zt-verify check --log <file> | --log-dir <dir>
                --pubkey <keyring-file>
                [--checkpoints <dir>]        # default: <dir-of-log>/checkpoints
                [--witness-pubkey <file>]    # require valid witness cosignatures
                [--anchor <file-or-dir>]     # external anchor / witness state
                [--allow-partial-tail]       # treat unterminated last line as warning
                [--fail-fast]                # stop at first error (default: false)
                [--json]                     # machine-readable JSON report

zt-verify inspect --log <file> --seq <N>     # print record, canonical JCS bytes, hash derivation
zt-verify export  --log <file> --pubkey <k> --format ocsf|ocsf-findings
```

#### Exit Codes
| Code | Meaning |
|---|---|
| `0` | `OK` — chain, canonical form, checkpoints, witness cosignatures, rotation links, and external anchor all verified. |
| `1` | `TAMPER_DETECTED` — one or more integrity, signature, checkpoint, or anchor violations found. |
| `2` | `USAGE_OR_IO_ERROR` — invalid flags, missing/unreadable log or key file. |

#### Tamper Classification Algorithm
`Verify()` runs in four deterministic passes:
1. **Load & verify checkpoints (and anchor):** parse every `*.ckpt` in `--checkpoints` using `note.Open` against `--pubkey` (and `--witness-pubkey` if set). Verify monotonic `size` and RFC 6962 consistency (`tlog.CheckTree`) between consecutive checkpoints and against `--anchor`.
2. **Stream records across segments:** read each line with `forEachLine` (`MaxRecordBytes = 64 KiB`), check `checkStrictJSON`, decode `Record`, verify `rotate.prev_file_sha256` at segment boundaries.
3. **Classify chain breaks with a 2-record lookahead:**
   - Unterminated/malformed **last** line → `PARTIAL_TAIL`.
   - `rec.seq == prev.seq + 1`, `rec.prev_hash == prev.hash`, but `Chain(prev, rec) != rec.hash` (or strict JSON violation) → `MODIFIED`.
   - Adjacent pair `(rec[i], rec[i+1])` has `{rec[i].seq, rec[i+1].seq} == {expected, expected+1}` out of order → `REORDERED`.
   - `rec.seq > expected` and `rec.prev_hash != prev.hash` → `DELETED_GAP` (names missing range `expected..rec.seq-1`).
   - `rec.seq <= prev.seq` (duplicate/spliced `seq`) or extra line whose removal restores `rec[i+1].prev_hash == rec[i-1].hash` → `INSERTED`.
4. **Cross-check log against checkpoints & anchor:**
   - `log_last_seq < latest_verified_checkpoint.size` → `TRUNCATED`.
   - Chain is internally valid (`0` chain errors), but computed Merkle root at `ckpt.size` disagrees with anchor/witness checkpoint (or anchor exists while local checkpoints were stripped/replaced) → `FULL_REWRITE_SUSPECTED`.
   - Checkpoint signature invalid / unknown key → `BAD_SIGNATURE`.
   - Checkpoint malformed / non-monotonic / `tlog.CheckTree` fails / root mismatch without anchor → `BAD_CHECKPOINT`.

#### Exact CLI Output per Tamper Class

**1. `OK` (exit 0):**
```text
OK: 420 records verified across 1 segment (seq 1..420)
  checkpoints: 4 verified (latest seq=400, key=zerotrust-broker-k1, witness=zerotrust-witness-w1)
  anchor:      matched (seq=400, root=CsUYapGG...)
  head:        seq=420 hash=7b2e19a0c4f8...
```

**2. `MODIFIED` (exit 1):**
```text
TAMPER DETECTED [MODIFIED] audit.jsonl:14 seq=14
  expected hash: 9f3a8c12e4b701d5...
  actual hash:   1c77d0a4b29e88f1...
  detail:        canonical hash mismatch (record content altered after commit)
  cascade:       chain broken from line 14 onward (406 subsequent records invalidated)
```

**3. `INSERTED` (exit 1):**
```text
TAMPER DETECTED [INSERTED] audit.jsonl:15 seq=14
  expected seq:  15 (prev_hash 9f3a8c12...)
  actual seq:    14 (prev_hash 4a1109bc...)
  detail:        unexpected record spliced after seq=14; line 16 links back to line 14
```

**4. `DELETED_GAP` (exit 1):**
```text
TAMPER DETECTED [DELETED_GAP] audit.jsonl:14 seq=15
  expected seq:  14 (prev_hash 8c22f109...)
  actual seq:    15 (prev_hash 9f3a8c12...)
  detail:        missing record(s): seq 14..14 (1 record deleted)
```

**5. `REORDERED` (exit 1):**
```text
TAMPER DETECTED [REORDERED] audit.jsonl:14..15 seq=15,14
  expected seq:  14, 15
  actual seq:    15, 14
  detail:        records at lines 14 and 15 are swapped
```

**6. `TRUNCATED` (exit 1):**
```text
TAMPER DETECTED [TRUNCATED] audit.jsonl:EOF
  log last seq:        380
  checkpoint last seq: 400 (checkpoints/000000000400.ckpt, verified by zerotrust-broker-k1)
  detail:              20 trailing records missing after seq=380
```

**7. `FULL_REWRITE_SUSPECTED` (exit 1):**
```text
TAMPER DETECTED [FULL_REWRITE_SUSPECTED] audit.jsonl (seq 1..420)
  log Merkle root @400:    8d12fa09b3e4...
  anchor Merkle root @400: CsUYapGGPo4d... (witness=zerotrust-witness-w1)
  detail:                  hash chain is internally consistent, but diverges from witnessed anchor (history rewritten)
```

**8. `BAD_SIGNATURE` (exit 1):**
```text
TAMPER DETECTED [BAD_SIGNATURE] checkpoints/000000000400.ckpt
  signer:  unknown/forged key (keyhash=a1b2c3d4)
  detail:  Ed25519 signature verification failed against trusted keyring audit.pub
```

**9. `BAD_CHECKPOINT` (exit 1):**
```text
TAMPER DETECTED [BAD_CHECKPOINT] checkpoints/000000000400.ckpt
  checkpoint seq:  400
  detail:          RFC 6962 consistency proof failed from seq=300 to seq=400
```

**10. `ROTATION_BROKEN` (exit 1):**
```text
TAMPER DETECTED [ROTATION_BROKEN] audit.jsonl:1 seq=5001
  expected prev_file_sha256: 4e372e1276cf...
  actual prev_file_sha256:   aa901b77c201... (audit-000000000001-000000005000.jsonl)
  detail:                    archived segment digest does not match rotate record
```

**11. `PARTIAL_TAIL` (exit 1; exit 0 with `--allow-partial-tail`):**
```text
TAMPER DETECTED [PARTIAL_TAIL] audit.jsonl:421
  detail:  unterminated final line (183 trailing bytes without newline; likely crash mid-write)
  hint:    re-run with --allow-partial-tail to verify the 420 committed records
```

#### Machine-Readable `--json` Output
```json
{
  "status": "TAMPER_DETECTED",
  "exit_code": 1,
  "records_checked": 420,
  "segments_checked": 1,
  "checkpoints_verified": 4,
  "anchor_verified": true,
  "head_seq": 420,
  "head_hash": "7b2e19a0c4f8...",
  "findings": [
    {
      "class": "MODIFIED",
      "file": "audit.jsonl",
      "line": 14,
      "seq": 14,
      "expected": "9f3a8c12e4b701d5...",
      "actual": "1c77d0a4b29e88f1...",
      "detail": "canonical hash mismatch (record content altered after commit)",
      "cascade_count": 406
    }
  ]
}
```

---

### D9. Tamper Test Suite & Live Video Demo Script

#### Automated Go Test Suite (`internal/audit/tamper_test.go`, 16 cases)
| # | Test Case | Expected Result |
|---|---|---|
| 1 | Clean 250-record log + checkpoints + witness anchor | `OK` (exit 0) |
| 2 | Edit `decision: "BLOCK"` → `"ALLOW"` on line 14 | `MODIFIED` at line 14, cascade count = 236 |
| 3 | Reorder JSON object keys and add indentation whitespace on line 14 | **`OK`** (proves RFC 8785 JCS) |
| 4 | Inject duplicate key `{"decision":"ALLOW","decision":"BLOCK"}` on line 14 | `MODIFIED` (strict JSON rejects duplicate key) |
| 5 | Invalid UTF-8 bytes & reversed surrogate pair ([gowebpki/jcs#5](https://github.com/gowebpki/jcs/issues/5) vector) | Rejected at write and verify |
| 6 | Splice a forged record between lines 14 and 15 | `INSERTED` at line 15 |
| 7 | Duplicate line 14 verbatim | `INSERTED` at line 15 |
| 8 | Delete line 14 (middle deletion) | `DELETED_GAP` at line 14 (missing seq 14) |
| 9 | Swap lines 14 and 15 | `REORDERED` at lines 14..15 |
| 10 | Delete the last 20 lines (tail truncation) | `TRUNCATED` (log=230, checkpoint=250) |
| 11 | Edit line 14 and recompute entire SHA-256 chain (checkpoint untouched) | `BAD_CHECKPOINT` (root mismatch at checkpoint) |
| 12 | Recompute entire chain + forge checkpoint with attacker Ed25519 key | `BAD_SIGNATURE` |
| 13 | Recompute entire chain + re-sign checkpoint with stolen broker key, verified against witness anchor | `FULL_REWRITE_SUSPECTED` (split-view consistency failure) |
| 14 | Roll back local log + checkpoints to seq 100 while witness anchor holds seq 200 | `TRUNCATED` + witness anchor mismatch |
| 15 | Cut last line mid-write (no `\n`) | Broker `Open()` truncates to last valid offset + logs `audit_tail_recovered`; `zt-verify` flags `PARTIAL_TAIL` (exit 1) and passes with `--allow-partial-tail` |
| 16 | Multi-file rotation (3 segments) + tamper in segment 1 | `MODIFIED` in segment 1 + `ROTATION_BROKEN` at segment 2 line 1 |

Plus:
- Golden known-answer vector test (`TestCanonicalKnownAnswerVector`, lifted pattern from Heimdall `hash_test.go`) verifying `SHA-256(0x00^32 || hand_written_JCS)`.
- Key rotation test: rotate Ed25519 key mid-log, verify checkpoints signed by both old and new keys against the multi-key `audit.pub` keyring.
- Concurrency test (`go test -race`): 64 goroutines appending concurrently during rotation and checkpointing; verify resulting log exits 0.

#### Live Video Demo Script (~45 seconds)
The five tamper classes are `TestTamperSuiteD9` in `internal/audit/tamper_test.go` (a temp copy of the log, so the submitted Bronze log stays untouched). `scripts/demo.sh --local` and `--tailscale` also ask `zt-verify` to name a one-byte edit:
```bash
# 1. Verify intact Bronze audit log + witness anchor (exit 0)
zt-verify check --log "$DEMO/audit.jsonl" --pubkey "$DEMO/audit.pub" \
  --witness-pubkey "$DEMO/witness.pub" --anchor "$DEMO/witness.state"

# 2. Tamper #1: Flip a BLOCK to ALLOW in place → caught at exact line
sed -i '14s/"BLOCK"/"ALLOW"/' "$DEMO/audit.jsonl"
zt-verify check --log "$DEMO/audit.jsonl" --pubkey "$DEMO/audit.pub" || true

# 3. Restore, then Tamper #2: Truncate last 5 lines → caught by signed checkpoint
cp "$ORIG/audit.jsonl" "$DEMO/audit.jsonl"
head -n -5 "$DEMO/audit.jsonl" > "$DEMO/audit.trunc.jsonl"
zt-verify check --log "$DEMO/audit.trunc.jsonl" --checkpoints "$DEMO/checkpoints" \
  --pubkey "$DEMO/audit.pub" || true

# 4. Restore, then Tamper #3: Edit line 14 AND recompute the entire SHA-256 chain → caught by offline witness
go run ./cmd/zt-rechain-demo "$DEMO/audit.jsonl" 14   # test helper only
zt-verify check --log "$DEMO/audit.jsonl" --pubkey "$DEMO/audit.pub" \
  --witness-pubkey "$DEMO/witness.pub" --anchor "$DEMO/witness.state" || true
```

---

### D10. Go Package Layout, Interfaces, Configuration & Performance Targets

#### Package layout (aligned with [PROXY D18](PROXY.md))
```text
internal/audit/
  record.go        Record, Hash, PrincipalRef, ToolRef, PolicyRef, SignalRef, OCSFView (no I/O)
  canonical.go     checkStrictJSON (Heimdall), Canonical (gowebpki/jcs v1.0.2), Chain (Heimdall)
  merkle.go        RFC 6962 frontier + node store using golang.org/x/mod/sumdb/tlog v0.43.0
  checkpoint.go    C2SP tlog-checkpoint sign/verify using golang.org/x/mod/sumdb/note v0.43.0
  writer.go        Single-writer goroutine, smart group commit, crash recovery, rotation
  witness.go       Unix-socket WitnessClient + DirAnchor fallback
  verify.go        forEachLine (Heimdall), streaming multi-segment verifier, 10-class classifier
  ocsf.go          Deterministic OCSF 6003 and OCSF 2004 projections
  sandbox.go       SandboxAdapter seam (ZT_AUDIT_FORMAT=native|sandbox)
  *_test.go        Golden vectors, 16-case tamper suite, rotation, crash recovery, benchmarks

cmd/zt-verify/
  main.go          check | inspect | export subcommands, human & --json output, exit 0/1/2

cmd/zt-witness/
  main.go          Offline local witness sidecar (~150 LoC): verifies tlog consistency + cosigns
```

#### Consumer-side interface (declared in `internal/gateway`, per [PROXY D18](PROXY.md))
```go
type Auditor interface {
    // Append blocks until the record is fdatasync'd or ctx expires (1 s budget, non-cancellable ctx; PROXY D13).
    Append(ctx context.Context, in core.AuditInput) (core.AuditReceipt, error)
}
```
`core.AuditReceipt` returns `{Seq int64, DecisionID string, Hash [32]byte}`.

#### Environment variables (extending [PROXY D16](PROXY.md))
| Variable | Default | Meaning |
|---|---|---|
| `ZT_AUDIT_PATH` | — (required) | Path to active `audit.jsonl` |
| `ZT_AUDIT_KEY_PATH` | — (required) | Ed25519 C2SP signer key (mode `0400`) |
| `ZT_AUDIT_PUBKEY_PATH` | `<ZT_AUDIT_KEY_PATH>.pub` | Multi-key Ed25519 verifier keyring |
| `ZT_AUDIT_CHECKPOINT_DIR` | `<dir(ZT_AUDIT_PATH)>/checkpoints` | Signed C2SP checkpoint directory |
| `ZT_AUDIT_CHECKPOINT_RECORDS` | `100` | Records per checkpoint |
| `ZT_AUDIT_CHECKPOINT_INTERVAL` | `5s` | Max interval between checkpoints when active |
| `ZT_AUDIT_FLUSH_RECORDS` | `32` | Max records coalesced per `fdatasync` |
| `ZT_AUDIT_FLUSH_MS` | `5` | Max group-commit wait (ms) under concurrency |
| `ZT_AUDIT_ROTATE_BYTES` | `67108864` (64 MiB) | Segment size threshold for rotation |
| `ZT_AUDIT_ANCHOR_DIR` | empty (disabled) | Optional second-volume atomic checkpoint copy |
| `ZT_AUDIT_WITNESS_SOCK` | empty (disabled) | Optional Unix socket to `zt-witness` sidecar |
| `ZT_AUDIT_FORMAT` | `native` | `native` or `sandbox` (activates `SandboxAdapter`) |
| `ZT_AUDIT_INCLUDE_REDACTED_ARGS` | `false` | Populate redacted 128-rune argument previews |

#### Performance targets & measurement plan
*All latency and throughput numbers below are **engineering targets** (not literature claims) and must be measured on the 4-vCPU / 8 GB contest container:*

| Operation | Target | How Measured |
|---|---|---|
| `Canonical` + `Chain` + Merkle leaf update | `< 25 µs` p50, `< 100 µs` p99 | `go test -bench=BenchmarkCanonicalChain -benchmem ./internal/audit` |
| `Append()` sequential (immediate `fdatasync`) | `< 1 ms` p50, `< 5 ms` p99 | `BenchmarkAppendSequential` on container overlayfs/tmpfs + HDR histogram |
| `Append()` 32 concurrent callers (group commit) | `< 5 ms` p50, `< 15 ms` p99, `> 2,000 rec/s` | `BenchmarkAppendConcurrent32 -race` |
| Checkpoint Ed25519 sign + atomic persist | `< 1 ms` (amortized over 100 records) | `BenchmarkCheckpointSign` |
| `zt-verify check` over 10,000 records | `< 400 ms` (`> 25,000 rec/s`) | `BenchmarkVerify10k` |

---

## 3. Ledger entries

Merged into [writeup/LEDGER.md](../writeup/LEDGER.md) (L20–L25).
