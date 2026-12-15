package identity

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/aarush323/zscalerthon/internal/config"
	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/gateway"
)

var _ gateway.Authenticator = (*Verifier)(nil)

type testKeys struct {
	edPub   ed25519.PublicKey
	edPriv  ed25519.PrivateKey
	rsaPriv *rsa.PrivateKey
	jwksRaw []byte
	keySet  *KeySet
}

func makeTestKeys(t *testing.T) testKeys {
	t.Helper()
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519 keygen: %v", err)
	}
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa keygen: %v", err)
	}
	doc := jwksDocument{
		Keys: []jwkEntry{
			{
				Kty: "OKP",
				Kid: "ed-1",
				Alg: AlgEdDSA,
				Crv: "Ed25519",
				X:   base64.RawURLEncoding.EncodeToString(edPub),
			},
			{
				Kty: "RSA",
				Kid: "rsa-1",
				Alg: AlgRS256,
				N:   base64.RawURLEncoding.EncodeToString(rsaPriv.N.Bytes()),
				E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaPriv.E)).Bytes()),
			},
		},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal jwks: %v", err)
	}
	ks, err := ParseJWKS(raw)
	if err != nil {
		t.Fatalf("ParseJWKS: %v", err)
	}
	return testKeys{
		edPub:   edPub,
		edPriv:  edPriv,
		rsaPriv: rsaPriv,
		jwksRaw: raw,
		keySet:  ks,
	}
}

func baseConfig() config.Identity {
	return config.Identity{
		Source:     SourceBearer,
		Issuer:     "https://issuer.zt.local",
		Audience:   "zt-mcp-broker",
		Typ:        "at+jwt",
		MaxTTL:     time.Hour,
		ReplayMode: ReplayAllowReuse,
		AgentClaim: "sub",
	}
}

func mintToken(t *testing.T, method jwt.SigningMethod, key any, headers map[string]any, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(method, claims)
	for k, v := range headers {
		tok.Header[k] = v
	}
	signed, err := tok.SignedString(key)
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return signed
}

func validClaims(now time.Time) jwt.MapClaims {
	return jwt.MapClaims{
		"iss": "https://issuer.zt.local",
		"aud": []string{"zt-mcp-broker"},
		"sub": "finance-agent",
		"iat": now.Unix(),
		"nbf": now.Unix(),
		"exp": now.Add(15 * time.Minute).Unix(),
		"jti": "0123456789abcdef0123456789abcdef",
	}
}

func TestVerifier_ValidEdDSAAndRS256(t *testing.T) {
	tk := makeTestKeys(t)
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

	v, err := NewVerifier(baseConfig(), tk.keySet)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	edTok := mintToken(t, jwt.SigningMethodEdDSA, tk.edPriv, map[string]any{"typ": "at+jwt", "kid": "ed-1"}, validClaims(now))
	p, err := v.Verify(context.Background(), edTok, now)
	if err != nil {
		t.Fatalf("Verify EdDSA: %v", err)
	}
	if p.AgentID != "finance-agent" || p.KeyID != "ed-1" || p.TokenID != "0123456789abcdef0123456789abcdef" || p.Scope.AgentID != "finance-agent" {
		t.Fatalf("unexpected principal: %+v", p)
	}

	rsaTok := mintToken(t, jwt.SigningMethodRS256, tk.rsaPriv, map[string]any{"typ": "at+jwt", "kid": "rsa-1"}, validClaims(now))
	p, err = v.Verify(context.Background(), rsaTok, now)
	if err != nil {
		t.Fatalf("Verify RS256: %v", err)
	}
	if p.AgentID != "finance-agent" || p.KeyID != "rsa-1" {
		t.Fatalf("unexpected principal: %+v", p)
	}
}

func TestVerifier_LoadJWKSFromFile(t *testing.T) {
	tk := makeTestKeys(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "jwks.json")
	if err := os.WriteFile(path, tk.jwksRaw, 0o600); err != nil {
		t.Fatalf("write jwks: %v", err)
	}
	cfg := baseConfig()
	cfg.JWKSPath = path
	v, err := NewVerifierFromConfig(cfg)
	if err != nil {
		t.Fatalf("NewVerifierFromConfig: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	tok := mintToken(t, jwt.SigningMethodEdDSA, tk.edPriv, map[string]any{"typ": "at+jwt", "kid": "ed-1"}, validClaims(now))
	if _, err := v.Verify(context.Background(), tok, now); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestVerifier_RejectsSecurityViolations(t *testing.T) {
	tk := makeTestKeys(t)
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	v, err := NewVerifier(baseConfig(), tk.keySet)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	// alg=none
	algNone := mintToken(t, jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, map[string]any{"typ": "at+jwt", "kid": "ed-1"}, validClaims(now))
	// HS256 confusion using Ed25519 public key bytes as HMAC secret
	hsConfusion := mintToken(t, jwt.SigningMethodHS256, []byte(tk.edPub), map[string]any{"typ": "at+jwt", "kid": "ed-1"}, validClaims(now))
	// Per-key alg pinning: sign with RSA key but claim kid=ed-1 (EdDSA key)
	algMismatch := mintToken(t, jwt.SigningMethodRS256, tk.rsaPriv, map[string]any{"typ": "at+jwt", "kid": "ed-1"}, validClaims(now))

	cases := []struct {
		name  string
		token string
	}{
		{"empty", ""},
		{"alg_none", algNone},
		{"hs256_confusion", hsConfusion},
		{"per_key_alg_mismatch", algMismatch},
		{"forbidden_jku", mintToken(t, jwt.SigningMethodEdDSA, tk.edPriv, map[string]any{"typ": "at+jwt", "kid": "ed-1", "jku": "https://evil.example/jwks"}, validClaims(now))},
		{"forbidden_x5u", mintToken(t, jwt.SigningMethodEdDSA, tk.edPriv, map[string]any{"typ": "at+jwt", "kid": "ed-1", "x5u": "https://evil.example/cert"}, validClaims(now))},
		{"forbidden_jwk", mintToken(t, jwt.SigningMethodEdDSA, tk.edPriv, map[string]any{"typ": "at+jwt", "kid": "ed-1", "jwk": map[string]any{"kty": "OKP"}}, validClaims(now))},
		{"wrong_typ", mintToken(t, jwt.SigningMethodEdDSA, tk.edPriv, map[string]any{"typ": "JWT", "kid": "ed-1"}, validClaims(now))},
		{"missing_kid", mintToken(t, jwt.SigningMethodEdDSA, tk.edPriv, map[string]any{"typ": "at+jwt"}, validClaims(now))},
		{"unknown_kid", mintToken(t, jwt.SigningMethodEdDSA, tk.edPriv, map[string]any{"typ": "at+jwt", "kid": "unknown"}, validClaims(now))},
		{"wrong_issuer", func() string {
			c := validClaims(now)
			c["iss"] = "https://other.issuer"
			return mintToken(t, jwt.SigningMethodEdDSA, tk.edPriv, map[string]any{"typ": "at+jwt", "kid": "ed-1"}, c)
		}()},
		{"wrong_audience", func() string {
			c := validClaims(now)
			c["aud"] = []string{"other-audience"}
			return mintToken(t, jwt.SigningMethodEdDSA, tk.edPriv, map[string]any{"typ": "at+jwt", "kid": "ed-1"}, c)
		}()},
		{"expired_beyond_skew", func() string {
			c := validClaims(now)
			c["iat"] = now.Add(-10 * time.Minute).Unix()
			c["exp"] = now.Add(-31 * time.Second).Unix()
			return mintToken(t, jwt.SigningMethodEdDSA, tk.edPriv, map[string]any{"typ": "at+jwt", "kid": "ed-1"}, c)
		}()},
		{"nbf_future_beyond_skew", func() string {
			c := validClaims(now)
			c["nbf"] = now.Add(31 * time.Second).Unix()
			return mintToken(t, jwt.SigningMethodEdDSA, tk.edPriv, map[string]any{"typ": "at+jwt", "kid": "ed-1"}, c)
		}()},
		{"iat_future_beyond_skew", func() string {
			c := validClaims(now)
			c["iat"] = now.Add(31 * time.Second).Unix()
			return mintToken(t, jwt.SigningMethodEdDSA, tk.edPriv, map[string]any{"typ": "at+jwt", "kid": "ed-1"}, c)
		}()},
		{"missing_iat", func() string {
			c := validClaims(now)
			delete(c, "iat")
			return mintToken(t, jwt.SigningMethodEdDSA, tk.edPriv, map[string]any{"typ": "at+jwt", "kid": "ed-1"}, c)
		}()},
		{"exceeds_max_ttl", func() string {
			c := validClaims(now)
			c["exp"] = now.Add(2 * time.Hour).Unix()
			return mintToken(t, jwt.SigningMethodEdDSA, tk.edPriv, map[string]any{"typ": "at+jwt", "kid": "ed-1"}, c)
		}()},
		{"missing_agent_claim", func() string {
			c := validClaims(now)
			delete(c, "sub")
			return mintToken(t, jwt.SigningMethodEdDSA, tk.edPriv, map[string]any{"typ": "at+jwt", "kid": "ed-1"}, c)
		}()},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := v.Verify(context.Background(), tc.token, now)
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if !errors.Is(err, gateway.ErrIdentity) {
				t.Fatalf("expected error wrapping gateway.ErrIdentity, got %v", err)
			}
		})
	}
}

func TestVerifier_ClockSkewAccepted(t *testing.T) {
	tk := makeTestKeys(t)
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	v, err := NewVerifier(baseConfig(), tk.keySet)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	c := validClaims(now)
	c["nbf"] = now.Add(25 * time.Second).Unix()
	c["iat"] = now.Add(25 * time.Second).Unix()
	tok := mintToken(t, jwt.SigningMethodEdDSA, tk.edPriv, map[string]any{"typ": "at+jwt", "kid": "ed-1"}, c)
	if _, err := v.Verify(context.Background(), tok, now); err != nil {
		t.Fatalf("expected 25s skew to be accepted, got %v", err)
	}
}

func TestVerifier_CustomAgentClaimAndDelegation(t *testing.T) {
	tk := makeTestKeys(t)
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	cfg := baseConfig()
	cfg.AgentClaim = "agent_id"
	v, err := NewVerifier(cfg, tk.keySet)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	// Custom agent claim without delegation.
	c := validClaims(now)
	c["agent_id"] = "cloudops"
	tok := mintToken(t, jwt.SigningMethodEdDSA, tk.edPriv, map[string]any{"typ": "at+jwt", "kid": "ed-1"}, c)
	p, err := v.Verify(context.Background(), tok, now)
	if err != nil {
		t.Fatalf("Verify custom claim: %v", err)
	}
	if p.AgentID != "cloudops" || p.Actor != "" {
		t.Fatalf("unexpected principal: %+v", p)
	}

	// Valid RFC 8693 delegation (may_act object).
	c2 := validClaims(now)
	c2["agent_id"] = "finance"
	c2["act"] = map[string]any{"sub": "delegate-bot"}
	c2["may_act"] = map[string]any{"sub": "delegate-bot"}
	tok2 := mintToken(t, jwt.SigningMethodEdDSA, tk.edPriv, map[string]any{"typ": "at+jwt", "kid": "ed-1"}, c2)
	p, err = v.Verify(context.Background(), tok2, now)
	if err != nil {
		t.Fatalf("Verify delegation object: %v", err)
	}
	if p.AgentID != "delegate-bot" || p.Actor != "delegate-bot" {
		t.Fatalf("expected policy principal to be top-level actor, got %+v", p)
	}

	// Valid delegation with may_act array.
	c3 := validClaims(now)
	c3["agent_id"] = "finance"
	c3["act"] = map[string]any{"sub": "delegate-2"}
	c3["may_act"] = []any{map[string]any{"sub": "other"}, map[string]any{"sub": "delegate-2"}}
	tok3 := mintToken(t, jwt.SigningMethodEdDSA, tk.edPriv, map[string]any{"typ": "at+jwt", "kid": "ed-1"}, c3)
	p, err = v.Verify(context.Background(), tok3, now)
	if err != nil {
		t.Fatalf("Verify delegation array: %v", err)
	}
	if p.AgentID != "delegate-2" || p.Actor != "delegate-2" {
		t.Fatalf("unexpected principal: %+v", p)
	}

	// act without may_act -> reject.
	c4 := validClaims(now)
	c4["agent_id"] = "finance"
	c4["act"] = map[string]any{"sub": "rogue"}
	tok4 := mintToken(t, jwt.SigningMethodEdDSA, tk.edPriv, map[string]any{"typ": "at+jwt", "kid": "ed-1"}, c4)
	if _, err := v.Verify(context.Background(), tok4, now); !errors.Is(err, gateway.ErrIdentity) {
		t.Fatalf("expected ErrIdentity when may_act missing, got %v", err)
	}

	// act not authorised by may_act -> reject.
	c5 := validClaims(now)
	c5["agent_id"] = "finance"
	c5["act"] = map[string]any{"sub": "rogue"}
	c5["may_act"] = map[string]any{"sub": "delegate-bot"}
	tok5 := mintToken(t, jwt.SigningMethodEdDSA, tk.edPriv, map[string]any{"typ": "at+jwt", "kid": "ed-1"}, c5)
	if _, err := v.Verify(context.Background(), tok5, now); !errors.Is(err, gateway.ErrIdentity) {
		t.Fatalf("expected ErrIdentity when actor unauthorised, got %v", err)
	}
}

func TestVerifier_ReplayModes(t *testing.T) {
	tk := makeTestKeys(t)
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

	// allow_reuse accepts the same token twice.
	vReuse, err := NewVerifier(baseConfig(), tk.keySet)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	tok := mintToken(t, jwt.SigningMethodEdDSA, tk.edPriv, map[string]any{"typ": "at+jwt", "kid": "ed-1"}, validClaims(now))
	if _, err := vReuse.Verify(context.Background(), tok, now); err != nil {
		t.Fatalf("first verify: %v", err)
	}
	if _, err := vReuse.Verify(context.Background(), tok, now); err != nil {
		t.Fatalf("second verify in allow_reuse: %v", err)
	}

	// single_use rejects second use, short jti, and fails closed when full.
	cfgSingle := baseConfig()
	cfgSingle.ReplayMode = ReplaySingleUse
	store := NewReplayStore(2)
	vSingle, err := NewVerifier(cfgSingle, tk.keySet, WithReplayStore(store))
	if err != nil {
		t.Fatalf("NewVerifier single_use: %v", err)
	}
	if _, err := vSingle.Verify(context.Background(), tok, now); err != nil {
		t.Fatalf("first verify in single_use: %v", err)
	}
	if _, err := vSingle.Verify(context.Background(), tok, now); !errors.Is(err, gateway.ErrIdentity) {
		t.Fatalf("expected replay rejection, got %v", err)
	}

	// Short jti rejected.
	cShort := validClaims(now)
	cShort["jti"] = "short"
	tokShort := mintToken(t, jwt.SigningMethodEdDSA, tk.edPriv, map[string]any{"typ": "at+jwt", "kid": "ed-1"}, cShort)
	if _, err := vSingle.Verify(context.Background(), tokShort, now); !errors.Is(err, gateway.ErrIdentity) {
		t.Fatalf("expected short jti rejection, got %v", err)
	}

	// Fill cap=2, third fails closed.
	c2 := validClaims(now)
	c2["jti"] = "second-unique-jti-123456"
	tok2 := mintToken(t, jwt.SigningMethodEdDSA, tk.edPriv, map[string]any{"typ": "at+jwt", "kid": "ed-1"}, c2)
	if _, err := vSingle.Verify(context.Background(), tok2, now); err != nil {
		t.Fatalf("second unique token: %v", err)
	}
	c3 := validClaims(now)
	c3["jti"] = "third-unique-jti-1234567"
	tok3 := mintToken(t, jwt.SigningMethodEdDSA, tk.edPriv, map[string]any{"typ": "at+jwt", "kid": "ed-1"}, c3)
	if _, err := vSingle.Verify(context.Background(), tok3, now); !errors.Is(err, gateway.ErrIdentity) || !strings.Contains(err.Error(), "full") {
		t.Fatalf("expected fail-closed replay store full, got %v", err)
	}

	// After expiry, eviction frees space.
	later := now.Add(20 * time.Minute)
	c4 := validClaims(later)
	c4["jti"] = "fourth-unique-jti-123456"
	tok4 := mintToken(t, jwt.SigningMethodEdDSA, tk.edPriv, map[string]any{"typ": "at+jwt", "kid": "ed-1"}, c4)
	if _, err := vSingle.Verify(context.Background(), tok4, later); err != nil {
		t.Fatalf("expected expired entries evicted, got %v", err)
	}
}

func TestVerifier_SingleUseRejectsReplayDuringSkew(t *testing.T) {
	tk := makeTestKeys(t)
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	cfg := baseConfig()
	cfg.ReplayMode = ReplaySingleUse
	v, err := NewVerifier(cfg, tk.keySet)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	c := validClaims(now)
	c["exp"] = now.Add(10 * time.Second).Unix()
	tok := mintToken(t, jwt.SigningMethodEdDSA, tk.edPriv, map[string]any{"typ": "at+jwt", "kid": "ed-1"}, c)
	if _, err := v.Verify(context.Background(), tok, now); err != nil {
		t.Fatalf("first verify: %v", err)
	}
	// exp+15s is inside the 30s JWT leeway, but the single_use replay entry must still be live.
	replayAt := now.Add(25 * time.Second)
	if _, err := v.Verify(context.Background(), tok, replayAt); !errors.Is(err, gateway.ErrIdentity) {
		t.Fatalf("expected replay rejection during skew window, got %v", err)
	}
}

func TestVerifier_ClientCertCnfConstraint(t *testing.T) {
	tk := makeTestKeys(t)
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	thumb := "rfc8705-x5t-s256-thumbprint"
	tokWithCnf := func(cnf any) string {
		c := validClaims(now)
		if cnf != nil {
			c["cnf"] = cnf
		}
		return mintToken(t, jwt.SigningMethodEdDSA, tk.edPriv, map[string]any{"typ": "at+jwt", "kid": "ed-1"}, c)
	}
	v, err := NewVerifier(baseConfig(), tk.keySet)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	matchCtx := core.WithClientCertThumbprint(context.Background(), thumb)
	if _, err := v.Verify(matchCtx, tokWithCnf(map[string]any{"x5t#S256": thumb}), now); err != nil {
		t.Fatalf("matching cnf.x5t#S256 rejected: %v", err)
	}
	mismatchCtx := core.WithClientCertThumbprint(context.Background(), "other-thumbprint")
	if _, err := v.Verify(mismatchCtx, tokWithCnf(map[string]any{"x5t#S256": thumb}), now); !errors.Is(err, gateway.ErrIdentity) {
		t.Fatalf("mismatched client cert accepted: %v", err)
	}
	if _, err := v.Verify(context.Background(), tokWithCnf(map[string]any{"x5t#S256": thumb}), now); !errors.Is(err, gateway.ErrIdentity) {
		t.Fatalf("missing client cert accepted: %v", err)
	}
	if _, err := v.Verify(matchCtx, tokWithCnf("not-an-object"), now); !errors.Is(err, gateway.ErrIdentity) {
		t.Fatalf("malformed cnf accepted: %v", err)
	}
	if _, err := v.Verify(matchCtx, tokWithCnf(map[string]any{"jkt": "other"}), now); !errors.Is(err, gateway.ErrIdentity) {
		t.Fatalf("cnf without x5t#S256 accepted: %v", err)
	}

	cfgReq := baseConfig()
	cfgReq.RequireClientCert = true
	vReq, err := NewVerifier(cfgReq, tk.keySet)
	if err != nil {
		t.Fatalf("NewVerifier require cnf: %v", err)
	}
	if _, err := vReq.Verify(matchCtx, tokWithCnf(nil), now); !errors.Is(err, gateway.ErrIdentity) {
		t.Fatalf("token without cnf accepted when RequireClientCert=true: %v", err)
	}
	if _, err := vReq.Verify(matchCtx, tokWithCnf(map[string]any{"x5t#S256": thumb}), now); err != nil {
		t.Fatalf("required cnf with matching cert rejected: %v", err)
	}
}

func writeEdJWKS(t *testing.T, path, kid string, pub ed25519.PublicKey) {
	t.Helper()
	doc := jwksDocument{Keys: []jwkEntry{{
		Kty: "OKP", Kid: kid, Alg: AlgEdDSA, Crv: "Ed25519",
		X: base64.RawURLEncoding.EncodeToString(pub),
	}}}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal jwks: %v", err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write jwks: %v", err)
	}
}

func TestVerifier_ReloadRetiresRemovedKeyAndPreservesOnMalformed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "jwks.json")
	pub1, priv1, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub2, priv2, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	writeEdJWKS(t, path, "ed-1", pub1)
	cfg := baseConfig()
	cfg.JWKSPath = path
	v, err := NewVerifierFromConfig(cfg)
	if err != nil {
		t.Fatalf("NewVerifierFromConfig: %v", err)
	}
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	tok1 := mintToken(t, jwt.SigningMethodEdDSA, priv1, map[string]any{"typ": "at+jwt", "kid": "ed-1"}, validClaims(now))
	if _, err := v.Verify(context.Background(), tok1, now); err != nil {
		t.Fatalf("verify ed-1 before rotation: %v", err)
	}

	writeEdJWKS(t, path, "ed-2", pub2)
	count, err := v.Reload()
	if err != nil || count != 1 {
		t.Fatalf("Reload: count=%d err=%v", count, err)
	}
	if _, err := v.Verify(context.Background(), tok1, now); !errors.Is(err, gateway.ErrIdentity) {
		t.Fatalf("retired kid accepted after reload: %v", err)
	}
	tok2 := mintToken(t, jwt.SigningMethodEdDSA, priv2, map[string]any{"typ": "at+jwt", "kid": "ed-2"}, validClaims(now))
	if _, err := v.Verify(context.Background(), tok2, now); err != nil {
		t.Fatalf("verify ed-2 after rotation: %v", err)
	}

	if err := os.WriteFile(path, []byte("{malformed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Reload(); err == nil {
		t.Fatal("malformed JWKS accepted")
	}
	if _, err := v.Verify(context.Background(), tok2, now); err != nil {
		t.Fatalf("active keys clobbered by malformed reload: %v", err)
	}
	if err := os.WriteFile(path, []byte(`{"keys":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Reload(); err == nil {
		t.Fatal("empty JWKS accepted")
	}
	if _, err := v.Verify(context.Background(), tok2, now); err != nil {
		t.Fatalf("active keys clobbered by empty reload: %v", err)
	}
}

func TestVerifier_WatchReloadsOnSIGHUP(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "jwks.json")
	pub1, priv1, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub2, priv2, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	writeEdJWKS(t, path, "ed-1", pub1)
	cfg := baseConfig()
	cfg.JWKSPath = path
	v, err := NewVerifierFromConfig(cfg)
	if err != nil {
		t.Fatalf("NewVerifierFromConfig: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sighup := make(chan os.Signal, 1)
	reloaded := make(chan error, 1)
	done := make(chan error, 1)
	go func() {
		done <- v.Watch(ctx, 0, sighup, func(count int, err error) {
			if err == nil && count != 1 {
				err = errors.New("unexpected key count")
			}
			reloaded <- err
		})
	}()
	writeEdJWKS(t, path, "ed-2", pub2)
	sighup <- syscall.SIGHUP
	select {
	case err := <-reloaded:
		if err != nil {
			t.Fatalf("watch reload: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for JWKS reload")
	}
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	oldTok := mintToken(t, jwt.SigningMethodEdDSA, priv1, map[string]any{"typ": "at+jwt", "kid": "ed-1"}, validClaims(now))
	if _, err := v.Verify(context.Background(), oldTok, now); !errors.Is(err, gateway.ErrIdentity) {
		t.Fatalf("retired kid accepted: %v", err)
	}
	newTok := mintToken(t, jwt.SigningMethodEdDSA, priv2, map[string]any{"typ": "at+jwt", "kid": "ed-2"}, validClaims(now))
	if _, err := v.Verify(context.Background(), newTok, now); err != nil {
		t.Fatalf("new kid rejected: %v", err)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("Watch return = %v, want context.Canceled", err)
	}
}

func TestTokenSources(t *testing.T) {
	bs, err := NewTokenSource(SourceBearer, "")
	if err != nil {
		t.Fatalf("NewTokenSource bearer: %v", err)
	}
	req := httptest.NewRequest("POST", "/mcp", nil)
	if _, err := bs.Extract(req); err == nil {
		t.Fatal("expected error for missing Authorization header")
	}
	req.Header.Set("Authorization", "Bearer abc.def.ghi")
	tok, err := bs.Extract(req)
	if err != nil || tok != "abc.def.ghi" {
		t.Fatalf("Extract bearer: got %q, %v", tok, err)
	}
	req.Header.Set("Authorization", "Basic dXNlcjpwYXNz")
	if _, err := bs.Extract(req); err == nil {
		t.Fatal("expected error for Basic auth")
	}

	es, err := NewTokenSource(SourceEnv, "static-jwt-token")
	if err != nil {
		t.Fatalf("NewTokenSource env: %v", err)
	}
	tok, err = es.Extract(nil)
	if err != nil || tok != "static-jwt-token" {
		t.Fatalf("Extract env: got %q, %v", tok, err)
	}
	if _, err := NewTokenSource(SourceEnv, ""); err == nil {
		t.Fatal("expected error for empty static token")
	}
}

func TestParseJWKS_RejectsInvalid(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{"empty", `{"keys":[]}`},
		{"hmac_key", `{"keys":[{"kty":"oct","kid":"k1","alg":"HS256","k":"secret"}]}`},
		{"missing_alg", `{"keys":[{"kty":"OKP","kid":"k1","crv":"Ed25519","x":"AAAA"}]}`},
		{"missing_kid", `{"keys":[{"kty":"OKP","alg":"EdDSA","crv":"Ed25519","x":"AAAA"}]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseJWKS([]byte(tc.raw)); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}
