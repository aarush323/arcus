package audit

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gowebpki/jcs"
)

// SandboxAdapter maps our canonical Record to the Sentinel Sandbox contract (AUDIT D7).
// Only this file may reference sandbox-mandated field names.
type SandboxAdapter interface {
	// Augment adds or aliases top-level fields required by the sandbox
	// into the superset JSON object before canonicalization and hashing.
	Augment(base map[string]any, rec Record) error
	// MirrorLine, if non-nil, writes an auxiliary line to ZT_SANDBOX_AUDIT_PATH
	// only if the sandbox forbids superset fields or prescribes its own hash.
	MirrorLine(rec Record) ([]byte, error)
}

// NoopAdapter is the default native adapter that emits the AUDIT D1 schema directly.
type NoopAdapter struct{}

// Augment does nothing in native mode.
func (NoopAdapter) Augment(map[string]any, Record) error { return nil }

// MirrorLine returns nil in native mode (no auxiliary mirror file).
func (NoopAdapter) MirrorLine(Record) ([]byte, error) { return nil, nil }

// SandboxGenesisHash is the prev_hash value for the first record (seq 0) in a
// Sentinel Sandbox v1.1.0 tamper-evident audit log.
const SandboxGenesisHash = "genesis"

const (
	sandboxMaxLineBytes = 16 << 20 // 16 MiB scanner cap for large tool args
)

var sandboxRequiredFields = []string{
	"seq",
	"ts",
	"run_id",
	"agent",
	"tool",
	"decision",
	"reason",
}

// SandboxRecord is a single JSONL record conforming to the Sentinel Sandbox v1.1.0
// audit-contract.md schema plus Ed25519 + SHA-256 hash-chain tamper-evidence fields.
type SandboxRecord struct {
	// Required top-level fields (Sentinel Sandbox v1.1.0 audit-contract.md).
	// None of these use omitempty so every required key is always present in JSON.
	Seq      int    `json:"seq"`
	TS       string `json:"ts"`
	RunID    string `json:"run_id"`
	Agent    string `json:"agent"`
	Tool     string `json:"tool"`
	Decision string `json:"decision"`
	Reason   string `json:"reason"`

	// Optional explainability fields recommended by audit-contract.md.
	Args           map[string]any `json:"args,omitempty"`
	Resource       string         `json:"resource,omitempty"`
	Action         string         `json:"action,omitempty"`
	Classification string         `json:"classification,omitempty"`
	Signals        []string       `json:"signals,omitempty"`
	PolicyIDs      []string       `json:"policy_ids,omitempty"`
	TrustScore     *float64       `json:"trust_score,omitempty"`
	RiskScore      *float64       `json:"risk_score,omitempty"`
	Remediation    string         `json:"remediation,omitempty"`
	Approved       *bool          `json:"approved,omitempty"`
	Executed       *bool          `json:"executed,omitempty"`

	// Cryptographic tamper-evidence fields.
	PrevHash   string `json:"prev_hash"`
	RecordHash string `json:"record_hash,omitempty"`
	Sig        string `json:"sig,omitempty"`
}

// SandboxCheckpoint is the signed flat sidecar checkpoint stored at <logPath>.ckpt
// to anchor the chain head and detect log truncation.
type SandboxCheckpoint struct {
	Seq        int    `json:"seq"`
	RecordHash string `json:"record_hash"`
	Sig        string `json:"sig"`
}

// SandboxPubKeyPath returns the flat sidecar Ed25519 public key path (<logPath>.pub).
func SandboxPubKeyPath(logPath string) string { return logPath + ".pub" }

// SandboxCheckpointPath returns the flat sidecar checkpoint path (<logPath>.ckpt).
func SandboxCheckpointPath(logPath string) string { return logPath + ".ckpt" }

// SandboxWriter appends tamper-evident Sentinel Sandbox v1.1.0 JSONL records,
// fsyncs every record, and atomically updates <logPath>.ckpt.
type SandboxWriter struct {
	mu         sync.Mutex
	logPath    string
	ckptPath   string
	pubPath    string
	file       *os.File
	priv       ed25519.PrivateKey
	pub        ed25519.PublicKey
	nextSeq    int
	prevHash   string
	closed     bool
	ckptFailed bool
}

// LoadOrCreateSandboxKey loads a mode-0600 PKCS8 PEM Ed25519 private key from
// keyPath, or generates and atomically writes a fresh one with mode 0600 if the
// file does not exist. It fails closed if an existing key file is readable by
// group or others.
func LoadOrCreateSandboxKey(keyPath string) (ed25519.PrivateKey, error) {
	if keyPath == "" {
		return nil, errors.New("sandbox key path is required")
	}
	info, err := os.Stat(keyPath)
	if err == nil {
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("sandbox key %s is not a regular file", keyPath)
		}
		if info.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("sandbox key %s has insecure permissions %04o (must be 0600)", keyPath, info.Mode().Perm())
		}
		raw, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, fmt.Errorf("read sandbox key %s: %w", keyPath, err)
		}
		return parseSandboxPrivateKeyPEM(keyPath, raw)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("stat sandbox key %s: %w", keyPath, err)
	}

	if err := os.MkdirAll(filepath.Dir(keyPath), 0o750); err != nil {
		return nil, fmt.Errorf("create sandbox key dir: %w", err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate Ed25519 key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshal Ed25519 private key: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := writeFileAtomic(keyPath, pemBytes, 0o600); err != nil {
		return nil, fmt.Errorf("write sandbox key %s: %w", keyPath, err)
	}
	return priv, nil
}

func parseSandboxPrivateKeyPEM(path string, raw []byte) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("parse sandbox key %s: no PEM block found", path)
	}
	if block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("parse sandbox key %s: unexpected PEM type %q", path, block.Type)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse sandbox key %s: %w", path, err)
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("sandbox key %s is %T, want Ed25519", path, parsed)
	}
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid Ed25519 private key length %d in %s", len(priv), path)
	}
	return priv, nil
}

// NewSandboxWriter opens or creates a Sentinel Sandbox v1.1.0 audit log at logPath.
// If priv is nil, a fresh Ed25519 keypair is generated. If <logPath>.pub does not
// already exist, the Ed25519 public key is written there with mode 0644.
// If logPath already contains records, the writer verifies that priv matches the
// existing log and <logPath>.pub (failing closed on mismatch), resumes from the
// final record's seq and record_hash, and repairs a stale <logPath>.ckpt.
func NewSandboxWriter(logPath string, priv ed25519.PrivateKey) (*SandboxWriter, error) {
	if logPath == "" {
		return nil, errors.New("sandbox audit log path is required")
	}
	if priv == nil {
		var err error
		_, priv, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate Ed25519 key: %w", err)
		}
	} else if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid Ed25519 private key length %d", len(priv))
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("failed to derive Ed25519 public key")
	}

	if err := os.MkdirAll(filepath.Dir(logPath), 0o750); err != nil {
		return nil, fmt.Errorf("create sandbox audit log dir: %w", err)
	}

	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o644) // #nosec G302 -- sandbox audit log must be readable by sentinel audit test
	if err != nil {
		return nil, fmt.Errorf("open sandbox audit log %s: %w", logPath, err)
	}

	state, err := resumeSandboxState(f)
	if err != nil {
		_ = f.Close()
		return nil, err
	}

	pubPath := SandboxPubKeyPath(logPath)
	_, statErr := os.Stat(pubPath)
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		_ = f.Close()
		return nil, fmt.Errorf("stat public key %s: %w", pubPath, statErr)
	}

	if state.last != nil {
		// Existing records: fail closed unless priv verifies the log tail and
		// matches the existing .pub sidecar when present.
		if err := verifySandboxRecordSignature(pub, state.last); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("sandbox signing key does not match existing audit log %s: %w", logPath, err)
		}
		if statErr == nil {
			existingPub, err := readSandboxPublicKey(pubPath)
			if err != nil {
				_ = f.Close()
				return nil, fmt.Errorf("read public key %s: %w", pubPath, err)
			}
			if !pub.Equal(existingPub) {
				_ = f.Close()
				return nil, fmt.Errorf("sandbox signing key does not match existing public key %s", pubPath)
			}
		}
	}

	if statErr != nil || state.last == nil {
		// Fresh/empty log (possibly with a stale .pub) or a missing .pub for an
		// existing log whose tail signature we just verified.
		pubData := []byte(base64.StdEncoding.EncodeToString(pub) + "\n")
		if err := writeFileAtomic(pubPath, pubData, 0o644); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("write public key %s: %w", pubPath, err)
		}
	}

	ckptPath := SandboxCheckpointPath(logPath)
	if state.last != nil {
		if err := reconcileSandboxCheckpoint(ckptPath, priv, pub, state.last); err != nil {
			_ = f.Close()
			return nil, err
		}
	}

	return &SandboxWriter{
		logPath:  logPath,
		ckptPath: ckptPath,
		pubPath:  pubPath,
		file:     f,
		priv:     priv,
		pub:      pub,
		nextSeq:  state.nextSeq,
		prevHash: state.prevHash,
	}, nil
}

// PublicKey returns a copy of the writer's Ed25519 public key.
func (w *SandboxWriter) PublicKey() ed25519.PublicKey {
	out := make(ed25519.PublicKey, len(w.pub))
	copy(out, w.pub)
	return out
}

// Write assigns seq, ts (if empty), prev_hash, record_hash, and sig, appends a single
// JSONL line to the log file, fsyncs the log, and atomically updates <logPath>.ckpt.
func (w *SandboxWriter) Write(rec SandboxRecord) (SandboxRecord, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return SandboxRecord{}, errors.New("sandbox audit writer is closed")
	}
	if !isValidSandboxDecision(rec.Decision) {
		return SandboxRecord{}, fmt.Errorf("invalid sandbox decision %q: must be ALLOW, MONITOR, STEP_UP, or BLOCK", rec.Decision)
	}
	if rec.TS == "" {
		rec.TS = time.Now().UTC().Format(time.RFC3339Nano)
	}
	rec.Seq = w.nextSeq
	rec.PrevHash = w.prevHash
	rec.RecordHash = ""
	rec.Sig = ""

	recordHash, err := computeSandboxRecordHash(rec)
	if err != nil {
		return SandboxRecord{}, fmt.Errorf("hash sandbox record seq=%d: %w", rec.Seq, err)
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(w.priv, []byte(recordHash)))
	rec.RecordHash = recordHash
	rec.Sig = sig

	var lineBuf bytes.Buffer
	enc := json.NewEncoder(&lineBuf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(rec); err != nil {
		return SandboxRecord{}, fmt.Errorf("encode sandbox record seq=%d: %w", rec.Seq, err)
	}

	if _, err := w.file.Write(lineBuf.Bytes()); err != nil {
		return SandboxRecord{}, fmt.Errorf("append sandbox record seq=%d: %w", rec.Seq, err)
	}
	if err := fdatasync(w.file); err != nil {
		return SandboxRecord{}, fmt.Errorf("fsync sandbox audit log seq=%d: %w", rec.Seq, err)
	}

	// The record is now durable on disk. Advance chain state before updating the
	// sidecar checkpoint so a checkpoint failure can never cause the next write
	// to reuse seq/prev_hash and corrupt the hash chain.
	w.nextSeq++
	w.prevHash = rec.RecordHash

	if err := writeSandboxCheckpoint(w.ckptPath, w.priv, rec.Seq, rec.RecordHash); err != nil {
		w.ckptFailed = true
		return SandboxRecord{}, err
	}
	w.ckptFailed = false
	return rec, nil
}

// Healthy reports whether the most recent durable write also updated the sidecar checkpoint.
func (w *SandboxWriter) Healthy() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return !w.ckptFailed
}

// Close closes the underlying log file.
func (w *SandboxWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true
	return w.file.Close()
}

// IsSandboxLog reports whether the first non-empty JSONL line of logPath matches
// the Sentinel Sandbox v1.1.0 format (top-level string "decision" and string "tool").
func IsSandboxLog(logPath string) bool {
	if logPath == "" {
		return false
	}
	f, err := os.Open(logPath)
	if err != nil {
		return false
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), sandboxMaxLineBytes)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			return false
		}
		_, hasDecision := m["decision"].(string)
		_, hasToolStr := m["tool"].(string)
		return hasDecision && hasToolStr
	}
	return false
}

// VerifySandbox verifies a Sentinel Sandbox v1.1.0 tamper-evident audit log.
// If pubKeyPath is empty, it auto-discovers <logPath>.pub.
// It checks:
//   - all 7 required fields and valid decision values on every line,
//   - 0-based strictly incrementing seq (detects delete/insert/reorder),
//   - prev_hash chain and canonical JCS SHA-256 record_hash (detects modify/delete/insert/reorder),
//   - Ed25519 signature over record_hash on every line,
//   - signed <logPath>.ckpt sidecar matching the final (seq, record_hash) (detects truncate).
func VerifySandbox(logPath, pubKeyPath string) (int, error) {
	if logPath == "" {
		return 0, errors.New("log path is required")
	}
	if pubKeyPath == "" {
		pubKeyPath = SandboxPubKeyPath(logPath)
	}

	pub, err := readSandboxPublicKey(pubKeyPath)
	if err != nil {
		return 0, fmt.Errorf("read public key %s: %w", pubKeyPath, err)
	}

	f, err := os.Open(logPath)
	if err != nil {
		return 0, fmt.Errorf("open log %s: %w", logPath, err)
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), sandboxMaxLineBytes)

	expectedSeq := 0
	expectedPrevHash := SandboxGenesisHash
	count := 0
	lineNum := 0
	lastSeq := -1
	lastHash := ""

	for sc.Scan() {
		lineNum++
		rawLine := strings.TrimSpace(sc.Text())
		if rawLine == "" {
			continue
		}

		obj, err := decodeJSONObject([]byte(rawLine))
		if err != nil {
			return count, fmt.Errorf("line %d: invalid JSON object: %w", lineNum, err)
		}

		for _, field := range sandboxRequiredFields {
			if _, ok := obj[field]; !ok {
				return count, fmt.Errorf("line %d: missing required field %q", lineNum, field)
			}
		}

		decision, ok := obj["decision"].(string)
		if !ok || !isValidSandboxDecision(decision) {
			return count, fmt.Errorf("line %d: invalid decision %v", lineNum, obj["decision"])
		}

		gotSeq, err := extractJSONInt(obj["seq"])
		if err != nil {
			return count, fmt.Errorf("line %d: invalid seq: %w", lineNum, err)
		}
		if gotSeq != expectedSeq {
			return count, fmt.Errorf("line %d (seq %d): expected seq %d (delete, insert, or reorder detected)", lineNum, gotSeq, expectedSeq)
		}

		prevHash, ok := obj["prev_hash"].(string)
		if !ok || prevHash == "" {
			return count, fmt.Errorf("line %d (seq %d): missing or invalid prev_hash", lineNum, gotSeq)
		}
		if prevHash != expectedPrevHash {
			return count, fmt.Errorf("line %d (seq %d): prev_hash mismatch: got %q, want %q", lineNum, gotSeq, prevHash, expectedPrevHash)
		}

		recordHash, ok := obj["record_hash"].(string)
		if !ok || recordHash == "" {
			return count, fmt.Errorf("line %d (seq %d): missing or invalid record_hash", lineNum, gotSeq)
		}
		sigB64, ok := obj["sig"].(string)
		if !ok || sigB64 == "" {
			return count, fmt.Errorf("line %d (seq %d): missing or invalid sig", lineNum, gotSeq)
		}

		computedHash, err := computeSandboxMapHash(obj)
		if err != nil {
			return count, fmt.Errorf("line %d (seq %d): canonicalize record: %w", lineNum, gotSeq, err)
		}
		if computedHash != recordHash {
			return count, fmt.Errorf("line %d (seq %d): record_hash mismatch (record modified): got %s, computed %s", lineNum, gotSeq, recordHash, computedHash)
		}

		sigBytes, err := base64.StdEncoding.DecodeString(sigB64)
		if err != nil || len(sigBytes) != ed25519.SignatureSize {
			return count, fmt.Errorf("line %d (seq %d): malformed Ed25519 signature", lineNum, gotSeq)
		}
		if !ed25519.Verify(pub, []byte(recordHash), sigBytes) {
			return count, fmt.Errorf("line %d (seq %d): Ed25519 signature verification failed", lineNum, gotSeq)
		}

		lastSeq = gotSeq
		lastHash = recordHash
		expectedSeq++
		expectedPrevHash = recordHash
		count++
	}
	if err := sc.Err(); err != nil {
		return count, fmt.Errorf("scan log %s: %w", logPath, err)
	}
	if count == 0 {
		return 0, errors.New("audit log contains no records")
	}

	ckptPath := SandboxCheckpointPath(logPath)
	rawCkpt, err := os.ReadFile(ckptPath)
	if err != nil {
		return count, fmt.Errorf("read checkpoint %s: %w", ckptPath, err)
	}
	var ckpt SandboxCheckpoint
	if err := json.Unmarshal(rawCkpt, &ckpt); err != nil {
		return count, fmt.Errorf("parse checkpoint %s: %w", ckptPath, err)
	}
	ckptSigBytes, err := base64.StdEncoding.DecodeString(ckpt.Sig)
	if err != nil || len(ckptSigBytes) != ed25519.SignatureSize {
		return count, fmt.Errorf("checkpoint %s: malformed Ed25519 signature", ckptPath)
	}
	if !ed25519.Verify(pub, sandboxCheckpointMessage(ckpt.Seq, ckpt.RecordHash), ckptSigBytes) {
		return count, fmt.Errorf("checkpoint %s: Ed25519 signature verification failed", ckptPath)
	}
	if lastSeq < ckpt.Seq {
		return count, fmt.Errorf("truncation detected: log ends at seq %d, checkpoint expects seq %d", lastSeq, ckpt.Seq)
	}
	if lastSeq != ckpt.Seq || lastHash != ckpt.RecordHash {
		return count, fmt.Errorf("checkpoint mismatch: log head (seq=%d, hash=%s) != checkpoint (seq=%d, hash=%s)", lastSeq, lastHash, ckpt.Seq, ckpt.RecordHash)
	}

	return count, nil
}

func isValidSandboxDecision(d string) bool {
	switch d {
	case "ALLOW", "MONITOR", "STEP_UP", "BLOCK":
		return true
	default:
		return false
	}
}

func sandboxCheckpointMessage(seq int, recordHash string) []byte {
	return []byte(fmt.Sprintf("sentinel-sandbox-ckpt-v1:%d:%s", seq, recordHash))
}

func computeSandboxRecordHash(rec SandboxRecord) (string, error) {
	rec.RecordHash = ""
	rec.Sig = ""
	raw, err := json.Marshal(rec)
	if err != nil {
		return "", err
	}
	canonical, err := jcs.Transform(raw)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

func computeSandboxMapHash(obj map[string]any) (string, error) {
	cleaned := make(map[string]any, len(obj))
	for k, v := range obj {
		if k == "record_hash" || k == "sig" {
			continue
		}
		cleaned[k] = v
	}
	raw, err := json.Marshal(cleaned)
	if err != nil {
		return "", err
	}
	canonical, err := jcs.Transform(raw)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

func decodeJSONObject(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil, err
	}
	if obj == nil {
		return nil, errors.New("JSON value is not an object")
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("unexpected trailing tokens after JSON object")
	}
	return obj, nil
}

func extractJSONInt(v any) (int, error) {
	num, ok := v.(json.Number)
	if !ok {
		return 0, fmt.Errorf("expected integer, got %T", v)
	}
	n, err := strconv.Atoi(num.String())
	if err != nil {
		return 0, fmt.Errorf("not an integer %q: %w", num.String(), err)
	}
	return n, nil
}

func readSandboxPublicKey(path string) (ed25519.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, errors.New("empty public key file")
	}
	keyBytes, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		return nil, fmt.Errorf("decode base64 public key: %w", err)
	}
	if len(keyBytes) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid Ed25519 public key length %d", len(keyBytes))
	}
	return ed25519.PublicKey(keyBytes), nil
}

type sandboxResumeState struct {
	nextSeq  int
	prevHash string
	last     *SandboxRecord
}

func resumeSandboxState(f *os.File) (sandboxResumeState, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return sandboxResumeState{}, fmt.Errorf("seek sandbox audit log: %w", err)
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), sandboxMaxLineBytes)
	var lastLine string
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line != "" {
			lastLine = line
		}
	}
	if err := sc.Err(); err != nil {
		return sandboxResumeState{}, fmt.Errorf("scan existing sandbox audit log: %w", err)
	}
	if lastLine == "" {
		return sandboxResumeState{nextSeq: 0, prevHash: SandboxGenesisHash}, nil
	}
	var last SandboxRecord
	if err := json.Unmarshal([]byte(lastLine), &last); err != nil {
		return sandboxResumeState{}, fmt.Errorf("parse last sandbox record: %w", err)
	}
	if last.RecordHash == "" {
		return sandboxResumeState{}, errors.New("last sandbox record is missing record_hash")
	}
	return sandboxResumeState{
		nextSeq:  last.Seq + 1,
		prevHash: last.RecordHash,
		last:     &last,
	}, nil
}

func verifySandboxRecordSignature(pub ed25519.PublicKey, rec *SandboxRecord) error {
	if rec == nil || rec.RecordHash == "" {
		return errors.New("last sandbox record is missing record_hash")
	}
	sigBytes, err := base64.StdEncoding.DecodeString(rec.Sig)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return errors.New("last sandbox record has a malformed Ed25519 signature")
	}
	if !ed25519.Verify(pub, []byte(rec.RecordHash), sigBytes) {
		return errors.New("last sandbox record Ed25519 signature verification failed")
	}
	return nil
}

func writeSandboxCheckpoint(ckptPath string, priv ed25519.PrivateKey, seq int, recordHash string) error {
	ckptSig := base64.StdEncoding.EncodeToString(
		ed25519.Sign(priv, sandboxCheckpointMessage(seq, recordHash)),
	)
	ckpt := SandboxCheckpoint{
		Seq:        seq,
		RecordHash: recordHash,
		Sig:        ckptSig,
	}
	ckptBytes, err := json.Marshal(ckpt)
	if err != nil {
		return fmt.Errorf("marshal sandbox checkpoint seq=%d: %w", seq, err)
	}
	ckptBytes = append(ckptBytes, '\n')
	if err := writeFileAtomic(ckptPath, ckptBytes, 0o644); err != nil {
		return fmt.Errorf("write sandbox checkpoint %s: %w", ckptPath, err)
	}
	return nil
}

// reconcileSandboxCheckpoint verifies the existing checkpoint against the signed
// log tail and repairs it if it lags behind a durably appended record (for
// example after a crash between record fdatasync and checkpoint update).
func reconcileSandboxCheckpoint(ckptPath string, priv ed25519.PrivateKey, pub ed25519.PublicKey, last *SandboxRecord) error {
	raw, err := os.ReadFile(ckptPath)
	if errors.Is(err, os.ErrNotExist) {
		return writeSandboxCheckpoint(ckptPath, priv, last.Seq, last.RecordHash)
	}
	if err != nil {
		return fmt.Errorf("read checkpoint %s: %w", ckptPath, err)
	}
	var ckpt SandboxCheckpoint
	if err := json.Unmarshal(raw, &ckpt); err != nil {
		return fmt.Errorf("parse checkpoint %s: %w", ckptPath, err)
	}
	ckptSigBytes, err := base64.StdEncoding.DecodeString(ckpt.Sig)
	if err != nil || len(ckptSigBytes) != ed25519.SignatureSize {
		return fmt.Errorf("checkpoint %s: malformed Ed25519 signature", ckptPath)
	}
	if !ed25519.Verify(pub, sandboxCheckpointMessage(ckpt.Seq, ckpt.RecordHash), ckptSigBytes) {
		return fmt.Errorf("checkpoint %s: Ed25519 signature verification failed", ckptPath)
	}
	if ckpt.Seq > last.Seq {
		return fmt.Errorf("truncation detected: log ends at seq %d, checkpoint expects seq %d", last.Seq, ckpt.Seq)
	}
	if ckpt.Seq == last.Seq {
		if ckpt.RecordHash != last.RecordHash {
			return fmt.Errorf("checkpoint mismatch: log head (seq=%d, hash=%s) != checkpoint (seq=%d, hash=%s)", last.Seq, last.RecordHash, ckpt.Seq, ckpt.RecordHash)
		}
		return nil
	}
	if err := writeSandboxCheckpoint(ckptPath, priv, last.Seq, last.RecordHash); err != nil {
		return fmt.Errorf("repair stale checkpoint %s: %w", ckptPath, err)
	}
	return nil
}
