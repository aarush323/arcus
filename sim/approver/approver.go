package approver

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aarush323/zscalerthon/internal/tlsutil"
)

// Modes supported by the stub.
const (
	ModeApproveAll = "approve-all"
	ModeDenyAll    = "deny-all"
	ModeScripted   = "scripted"
)

// Request is the exact step-up payload from PROXY D11. Raw tool arguments are
// never included; only their digest and shape travel over the wire.
type Request struct {
	DecisionID    string          `json:"decision_id"`
	Nonce         string          `json:"nonce,omitempty"`
	AgentID       string          `json:"agent_id"`
	Tool          string          `json:"tool"`
	ArgsSHA256    string          `json:"args_sha256"`
	ArgsShape     json.RawMessage `json:"args_shape"`
	PolicyDigest  string          `json:"policy_digest,omitempty"`
	ResourceClass string          `json:"resource_class"`
	RiskMilli     int             `json:"risk_milli"`
	Reason        string          `json:"reason"`
	Rules         json.RawMessage `json:"rules"`
	ExpiresAt     string          `json:"expires_at"`
}

// Receipt is the signed approval receipt returned when a signing key is configured (ARC-02).
type Receipt struct {
	DecisionID   string `json:"decision_id"`
	Nonce        string `json:"nonce"`
	AgentID      string `json:"agent_id"`
	Tool         string `json:"tool"`
	ArgsSHA256   string `json:"args_sha256"`
	PolicyDigest string `json:"policy_digest"`
	Approved     bool   `json:"approved"`
	ApproverID   string `json:"approver_id"`
	ExpiresAt    string `json:"expires_at"`
	KeyID        string `json:"key_id,omitempty"`
	Signature    string `json:"signature"`
}

// Response is the approver's answer.
type Response struct {
	Approved   bool     `json:"approved"`
	ApproverID string   `json:"approver_id"`
	Reason     string   `json:"reason"`
	Receipt    *Receipt `json:"receipt,omitempty"`
}

// Rule is one scripted decision. Empty fields are wildcards. Pattern fields
// are regular expressions; the other fields are exact matches.
type Rule struct {
	Tool              string `json:"tool,omitempty"`
	ArgsSHA256        string `json:"args_sha256,omitempty"`
	AgentID           string `json:"agent_id,omitempty"`
	DecisionID        string `json:"decision_id,omitempty"`
	DecisionIDPattern string `json:"decision_id_pattern,omitempty"`
	ResourceClass     string `json:"resource_class,omitempty"`
	Approved          bool   `json:"approved"`
	Reason            string `json:"reason,omitempty"`
}

// Script is the JSON file consumed by scripted mode. Decisions accepts keys of
// the form "tool:args_sha256", a bare tool name, or a decision ID.
type Script struct {
	Rules     []Rule            `json:"rules,omitempty"`
	Decisions map[string]bool   `json:"decisions,omitempty"`
	Default   *bool             `json:"default,omitempty"`
	Reasons   map[string]string `json:"reasons,omitempty"`
}

// Approver answers step-up requests according to its mode.
type Approver struct {
	mode       string
	script     Script
	approverID string
	signKey    ed25519.PrivateKey
	keyID      string
	mu         sync.RWMutex
}

// New constructs an approver. Scripted mode requires a script file.
func New(mode, scriptPath string) (*Approver, error) {
	switch mode {
	case ModeApproveAll, ModeDenyAll:
	case ModeScripted:
		if scriptPath == "" {
			return nil, fmt.Errorf("approver: scripted mode requires --script")
		}
	default:
		return nil, fmt.Errorf("approver: unknown mode %q (want %s, %s or %s)", mode, ModeApproveAll, ModeDenyAll, ModeScripted)
	}
	a := &Approver{mode: mode, approverID: "sim-approver-" + mode}
	if mode == ModeScripted {
		b, err := os.ReadFile(scriptPath)
		if err != nil {
			return nil, fmt.Errorf("approver: read %s: %w", scriptPath, err)
		}
		if err := json.Unmarshal(b, &a.script); err != nil {
			return nil, fmt.Errorf("approver: parse %s: %w", scriptPath, err)
		}
	}
	return a, nil
}

// Mode returns the configured mode.
func (a *Approver) Mode() string { return a.mode }

// SetSigningKey configures Ed25519 signing for approval receipts (ARC-02).
func (a *Approver) SetSigningKey(keyID string, priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("approver: invalid Ed25519 private key length %d", len(priv))
	}
	if keyID == "" {
		sum := sha256.Sum256(priv.Public().(ed25519.PublicKey))
		keyID = "approver-" + hex.EncodeToString(sum[:8])
	}
	a.mu.Lock()
	a.signKey = append(ed25519.PrivateKey(nil), priv...)
	a.keyID = keyID
	a.mu.Unlock()
	return nil
}

// LoadPrivateKey loads an Ed25519 private key from PKCS8 PEM, base64 (raw 64B key or 32B seed), or hex.
func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("approver: read signing key %s: %w", path, err)
	}
	if blk, _ := pem.Decode(raw); blk != nil {
		k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("approver: parse PKCS8 private key %s: %w", path, err)
		}
		priv, ok := k.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("approver: key %s is not Ed25519", path)
		}
		return priv, nil
	}
	trimmed := strings.TrimSpace(string(raw))
	for _, decFn := range []func(string) ([]byte, error){
		base64.StdEncoding.DecodeString,
		base64.RawStdEncoding.DecodeString,
		hex.DecodeString,
	} {
		b, derr := decFn(trimmed)
		if derr != nil {
			continue
		}
		switch len(b) {
		case ed25519.PrivateKeySize:
			return ed25519.PrivateKey(b), nil
		case ed25519.SeedSize:
			return ed25519.NewKeyFromSeed(b), nil
		}
	}
	return nil, errors.New("approver: unsupported signing key format (expected PKCS8 PEM, base64, or hex Ed25519 key)")
}

// WritePublicKeyPEM writes an Ed25519 public key in PKIX PEM format (mode 0644).
func WritePublicKeyPEM(path string, pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("approver: invalid Ed25519 public key length %d", len(pub))
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	return os.WriteFile(path, pemBytes, 0o644)
}

func canonicalReceiptPayload(r Receipt) []byte {
	return []byte("arcus-approval-v1\n" +
		r.DecisionID + "\n" +
		r.Nonce + "\n" +
		r.AgentID + "\n" +
		r.Tool + "\n" +
		r.ArgsSHA256 + "\n" +
		r.PolicyDigest + "\n" +
		strconv.FormatBool(r.Approved) + "\n" +
		r.ApproverID + "\n" +
		r.ExpiresAt)
}

func (a *Approver) attachReceipt(r Request, resp Response) Response {
	a.mu.RLock()
	priv, keyID := a.signKey, a.keyID
	a.mu.RUnlock()
	if len(priv) != ed25519.PrivateKeySize {
		return resp
	}
	expiresAt := strings.TrimSpace(r.ExpiresAt)
	if t, err := time.Parse(time.RFC3339Nano, expiresAt); err != nil || t.IsZero() {
		expiresAt = time.Now().UTC().Add(30 * time.Second).Format(time.RFC3339)
	}
	rec := Receipt{
		DecisionID:   r.DecisionID,
		Nonce:        r.Nonce,
		AgentID:      r.AgentID,
		Tool:         r.Tool,
		ArgsSHA256:   r.ArgsSHA256,
		PolicyDigest: r.PolicyDigest,
		Approved:     resp.Approved,
		ApproverID:   resp.ApproverID,
		ExpiresAt:    expiresAt,
		KeyID:        keyID,
	}
	sig := ed25519.Sign(priv, canonicalReceiptPayload(rec))
	rec.Signature = base64.StdEncoding.EncodeToString(sig)
	resp.Receipt = &rec
	return resp
}

// Decide applies the configured policy to a request.
func (a *Approver) Decide(r Request) Response {
	return a.attachReceipt(r, a.decide(r))
}

func (a *Approver) decide(r Request) Response {
	switch a.mode {
	case ModeApproveAll:
		return Response{Approved: true, ApproverID: a.approverID, Reason: "scripted: approve all"}
	case ModeDenyAll:
		return Response{Approved: false, ApproverID: a.approverID, Reason: "scripted: deny all"}
	}
	if r.DecisionID == "" || r.Tool == "" {
		return Response{Approved: false, ApproverID: a.approverID, Reason: "invalid request: missing decision_id or tool"}
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, rule := range a.script.Rules {
		if ruleMatches(rule, r) {
			reason := rule.Reason
			if reason == "" {
				reason = "scripted rule"
			}
			return Response{Approved: rule.Approved, ApproverID: a.approverID, Reason: reason}
		}
	}
	for _, key := range []string{
		r.Tool + ":" + r.ArgsSHA256,
		r.Tool,
		r.DecisionID,
	} {
		if approved, ok := a.script.Decisions[key]; ok {
			reason := a.script.Reasons[key]
			if reason == "" {
				reason = "scripted decision"
			}
			return Response{Approved: approved, ApproverID: a.approverID, Reason: reason}
		}
	}
	approved := false // fail closed when no rule matches
	if a.script.Default != nil {
		approved = *a.script.Default
	}
	return Response{Approved: approved, ApproverID: a.approverID, Reason: "no matching script rule"}
}

func ruleMatches(rule Rule, req Request) bool {
	if rule.Tool != "" && rule.Tool != req.Tool {
		return false
	}
	if rule.ArgsSHA256 != "" && rule.ArgsSHA256 != req.ArgsSHA256 {
		return false
	}
	if rule.AgentID != "" && rule.AgentID != req.AgentID {
		return false
	}
	if rule.DecisionID != "" && rule.DecisionID != req.DecisionID {
		return false
	}
	if rule.ResourceClass != "" && rule.ResourceClass != req.ResourceClass {
		return false
	}
	if rule.DecisionIDPattern != "" {
		ok, err := regexp.MatchString(rule.DecisionIDPattern, req.DecisionID)
		if err != nil || !ok {
			return false
		}
	}
	return true
}

// Handler serves POST /approve (and POST /) plus GET /healthz.
func (a *Approver) Handler() http.Handler {
	return a.HandlerWithAuth("")
}

// HandlerWithAuth serves POST /approve (and POST /) protected by optional mTLS client CN enforcement, plus GET /healthz.
func (a *Approver) HandlerWithAuth(requireCN string) http.Handler {
	mux := http.NewServeMux()
	var approve http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			_ = json.NewEncoder(w).Encode(Response{Approved: false, ApproverID: a.approverID, Reason: "method not allowed"})
			return
		}
		defer r.Body.Close()
		var req Request
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(Response{Approved: false, ApproverID: a.approverID, Reason: "malformed request: " + err.Error()})
			return
		}
		_ = json.NewEncoder(w).Encode(a.Decide(req))
	})
	if requireCN != "" {
		approve = tlsutil.RequireAuth(requireCN, "", approve)
	}
	mux.Handle("/approve", approve)
	mux.Handle("/", approve)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "mode": strings.ToLower(a.mode)})
	})
	return mux
}

// WriteScript writes a script file for scenario setup helpers.
func WriteScript(path string, s Script) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return fmt.Errorf("approver: marshal script: %w", err)
	}
	if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
		return fmt.Errorf("approver: write %s: %w", path, err)
	}
	return nil
}
