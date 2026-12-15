// Package approve implements the STEP-UP approver seam (PROXY D11): an HTTP approver (the organisers' step-up
// approver once its contract is known; sim/approver in tests) and a deny-all approver.
package approve

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aarush323/zscalerthon/internal/gateway"
	"github.com/aarush323/zscalerthon/internal/tlsutil"
)

const maxUsedReceipts = 65536

// Deny refuses every step-up (the default when no approver URL is configured).
type Deny struct{}

// Kind names the approver in audit records.
func (Deny) Kind() string { return "deny" }

// Approve always denies.
func (Deny) Approve(context.Context, gateway.ApprovalRequest) (gateway.ApprovalAnswer, error) {
	return gateway.ApprovalAnswer{Approved: false, ApproverID: "deny", Reason: "no approver configured"}, nil
}

// HTTPConfig configures the HTTP step-up approver client, optional mTLS transport,
// and cryptographic receipt verification (ARC-02).
type HTTPConfig struct {
	URL           string
	PubkeyPath    string
	CAPath        string
	CertPath      string
	KeyPath       string
	RequireSigned bool
}

type usedReceiptKey struct {
	decisionID string
	nonce      string
}

// HTTP posts approval requests to an approver URL. It never follows redirects and bounds the answer size.
type HTTP struct {
	url           string
	client        *http.Client
	requireSigned bool
	pubKey        ed25519.PublicKey
	keyring       map[string]ed25519.PublicKey
	now           func() time.Time

	usedMu sync.Mutex
	used   map[usedReceiptKey]time.Time
}

// NewHTTP returns an HTTP approver for url (http or https, validated by config).
func NewHTTP(url string) *HTTP {
	return &HTTP{
		url: url,
		client: &http.Client{
			Timeout:       25 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		now:  time.Now,
		used: make(map[usedReceiptKey]time.Time),
	}
}

// NewHTTPWithConfig builds an HTTP approver with optional TLS/mTLS client config and
// Ed25519 signed receipt verification + single-use replay protection (ARC-02).
func NewHTTPWithConfig(cfg HTTPConfig) (*HTTP, error) {
	if strings.TrimSpace(cfg.URL) == "" {
		return nil, errors.New("approver: URL is required")
	}
	h := NewHTTP(cfg.URL)
	if cfg.CAPath != "" || cfg.CertPath != "" || cfg.KeyPath != "" {
		tlsCfg, err := tlsutil.ClientConfig(cfg.CAPath, cfg.CertPath, cfg.KeyPath, "")
		if err != nil {
			return nil, fmt.Errorf("approver tls: %w", err)
		}
		h.client.Transport = &http.Transport{
			TLSClientConfig: tlsCfg,
		}
	}
	if cfg.PubkeyPath != "" {
		pub, keyring, err := loadPublicKeys(cfg.PubkeyPath)
		if err != nil {
			return nil, err
		}
		h.pubKey = pub
		h.keyring = keyring
		h.requireSigned = true
	} else if cfg.RequireSigned {
		return nil, errors.New("approver: RequireSigned is set but PubkeyPath is empty")
	}
	return h, nil
}

// Kind names the approver in audit records.
func (*HTTP) Kind() string { return "sandbox" }

// Approve sends the request and decodes {"approved","approver_id","reason","receipt"}. Any error is a denial by the caller.
func (h *HTTP) Approve(ctx context.Context, req gateway.ApprovalRequest) (gateway.ApprovalAnswer, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return gateway.ApprovalAnswer{}, err
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, h.url, bytes.NewReader(body))
	if err != nil {
		return gateway.ApprovalAnswer{}, err
	}
	r.Header.Set("Content-Type", "application/json")
	resp, err := h.client.Do(r)
	if err != nil {
		return gateway.ApprovalAnswer{}, fmt.Errorf("approver: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return gateway.ApprovalAnswer{}, fmt.Errorf("approver: status %d", resp.StatusCode)
	}
	var ans gateway.ApprovalAnswer
	dec := json.NewDecoder(io.LimitReader(resp.Body, 64<<10))
	if err := dec.Decode(&ans); err != nil {
		return gateway.ApprovalAnswer{}, errors.New("approver: malformed answer")
	}
	if h.requireSigned {
		if err := h.verifyReceipt(req, ans); err != nil {
			return gateway.ApprovalAnswer{}, err
		}
	}
	return ans, nil
}

func canonicalApprovalPayload(r gateway.ApprovalReceipt) []byte {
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

func (h *HTTP) verifyReceipt(req gateway.ApprovalRequest, ans gateway.ApprovalAnswer) error {
	if ans.Receipt == nil {
		return errors.New("approver: missing signed receipt")
	}
	rec := *ans.Receipt
	if req.DecisionID == "" || req.Nonce == "" {
		return errors.New("approver: request missing decision_id or nonce for signed verification")
	}
	if rec.DecisionID != req.DecisionID {
		return errors.New("approver: receipt decision_id mismatch")
	}
	if rec.Nonce != req.Nonce {
		return errors.New("approver: receipt nonce mismatch")
	}
	if rec.AgentID != req.AgentID {
		return errors.New("approver: receipt agent_id mismatch")
	}
	if rec.Tool != req.Tool {
		return errors.New("approver: receipt tool mismatch")
	}
	if rec.ArgsSHA256 != req.ArgsSHA256 {
		return errors.New("approver: receipt args_sha256 mismatch")
	}
	if rec.PolicyDigest != req.PolicyDigest {
		return errors.New("approver: receipt policy_digest mismatch")
	}
	if rec.Approved != ans.Approved {
		return errors.New("approver: receipt approved mismatch")
	}
	if rec.ApproverID == "" || (ans.ApproverID != "" && rec.ApproverID != ans.ApproverID) {
		return errors.New("approver: receipt approver_id mismatch")
	}
	exp, err := time.Parse(time.RFC3339Nano, rec.ExpiresAt)
	if err != nil || exp.IsZero() {
		return errors.New("approver: receipt expires_at invalid")
	}
	now := h.now()
	if !exp.After(now) {
		return errors.New("approver: receipt expired")
	}
	if !req.ExpiresAt.IsZero() && exp.After(req.ExpiresAt) {
		return errors.New("approver: receipt expires_at exceeds request deadline")
	}

	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rec.Signature))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("approver: receipt signature malformed")
	}
	pub, err := h.selectPublicKey(rec.KeyID)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, canonicalApprovalPayload(rec), sig) {
		return errors.New("approver: receipt signature invalid")
	}

	return h.consumeReceipt(rec.DecisionID, rec.Nonce, exp, now)
}

func (h *HTTP) selectPublicKey(keyID string) (ed25519.PublicKey, error) {
	if len(h.pubKey) == ed25519.PublicKeySize {
		return h.pubKey, nil
	}
	if len(h.keyring) > 0 {
		if keyID != "" {
			if pub, ok := h.keyring[keyID]; ok {
				return pub, nil
			}
			return nil, fmt.Errorf("approver: unknown receipt key_id %q", keyID)
		}
		if len(h.keyring) == 1 {
			for _, pub := range h.keyring {
				return pub, nil
			}
		}
		return nil, errors.New("approver: receipt missing key_id for multi-key keyring")
	}
	return nil, errors.New("approver: no verification public key configured")
}

func (h *HTTP) consumeReceipt(decisionID, nonce string, exp, now time.Time) error {
	key := usedReceiptKey{decisionID: decisionID, nonce: nonce}
	h.usedMu.Lock()
	defer h.usedMu.Unlock()
	if h.used == nil {
		h.used = make(map[usedReceiptKey]time.Time)
	}
	for k, e := range h.used {
		if !e.After(now) {
			delete(h.used, k)
		}
	}
	if _, seen := h.used[key]; seen {
		return errors.New("approver: receipt replay detected")
	}
	if len(h.used) >= maxUsedReceipts {
		return errors.New("approver: receipt replay cache full")
	}
	h.used[key] = exp
	return nil
}

// loadPublicKeys loads an Ed25519 public key from PKIX PEM, X.509 certificate PEM,
// JSON keyring ({"kid":"b64"}), raw base64, or raw hex.
func loadPublicKeys(path string) (ed25519.PublicKey, map[string]ed25519.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("approver: read pubkey %s: %w", path, err)
	}
	if blk, _ := pem.Decode(raw); blk != nil {
		switch blk.Type {
		case "PUBLIC KEY":
			pubAny, err := x509.ParsePKIXPublicKey(blk.Bytes)
			if err != nil {
				return nil, nil, fmt.Errorf("approver: parse PKIX pubkey %s: %w", path, err)
			}
			pub, ok := pubAny.(ed25519.PublicKey)
			if !ok {
				return nil, nil, fmt.Errorf("approver: pubkey %s is not Ed25519", path)
			}
			return pub, nil, nil
		case "CERTIFICATE":
			cert, err := x509.ParseCertificate(blk.Bytes)
			if err != nil {
				return nil, nil, fmt.Errorf("approver: parse cert pubkey %s: %w", path, err)
			}
			pub, ok := cert.PublicKey.(ed25519.PublicKey)
			if !ok {
				return nil, nil, fmt.Errorf("approver: cert %s public key is not Ed25519", path)
			}
			return pub, nil, nil
		default:
			return nil, nil, fmt.Errorf("approver: unsupported PEM block %q in %s", blk.Type, path)
		}
	}
	trimmed := strings.TrimSpace(string(raw))
	if strings.HasPrefix(trimmed, "{") {
		var m map[string]string
		if err := json.Unmarshal([]byte(trimmed), &m); err != nil {
			return nil, nil, fmt.Errorf("approver: parse keyring JSON %s: %w", path, err)
		}
		if len(m) == 0 {
			return nil, nil, fmt.Errorf("approver: empty keyring %s", path)
		}
		out := make(map[string]ed25519.PublicKey, len(m))
		for id, b64 := range m {
			b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
			if err != nil || len(b) != ed25519.PublicKeySize {
				return nil, nil, fmt.Errorf("approver: invalid Ed25519 pubkey %q in %s", id, path)
			}
			out[id] = ed25519.PublicKey(b)
		}
		return nil, out, nil
	}
	for _, decFn := range []func(string) ([]byte, error){
		base64.StdEncoding.DecodeString,
		base64.RawStdEncoding.DecodeString,
		hex.DecodeString,
	} {
		b, derr := decFn(trimmed)
		if derr == nil && len(b) == ed25519.PublicKeySize {
			return ed25519.PublicKey(b), nil, nil
		}
	}
	return nil, nil, fmt.Errorf("approver: unsupported pubkey format in %s", path)
}
