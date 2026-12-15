package issuer

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// Default claim values; the test harness may override them.
const (
	DefaultIssuer   = "zscalerthon-sim"
	DefaultAudience = "zt-broker"
	DefaultTyp      = "at+jwt"
	DefaultTTL      = time.Hour
)

// Agents are the five principals in policy/acme.yaml.
var Agents = []string{"finance", "hr", "cloud_ops", "security_investigator", "customer_support"}

// Issuer holds a test Ed25519 keypair and the claim defaults for minting.
type Issuer struct {
	KeyID    string
	Issuer   string
	Audience string
	Typ      string
	TTL      time.Duration
	private  ed25519.PrivateKey
	public   ed25519.PublicKey
}

// KeyFile is the on-disk representation of an Issuer.
type KeyFile struct {
	KeyID      string `json:"key_id"`
	Issuer     string `json:"issuer"`
	Audience   string `json:"audience"`
	Typ        string `json:"typ"`
	TTL        string `json:"ttl"`
	Algorithm  string `json:"algorithm"`
	PrivateKey string `json:"private_key"`
	PublicKey  string `json:"public_key"`
}

// Generate creates a fresh Ed25519 keypair with deterministic defaults.
func Generate() (*Issuer, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("issuer: generate key: %w", err)
	}
	sum := sha256.Sum256(pub)
	return &Issuer{
		KeyID:    fmt.Sprintf("sim-%x", sum[:8]),
		Issuer:   DefaultIssuer,
		Audience: DefaultAudience,
		Typ:      DefaultTyp,
		TTL:      DefaultTTL,
		private:  priv,
		public:   pub,
	}, nil
}

// Save writes the private key and claim defaults to path (mode 0600).
func (i *Issuer) Save(path string) error {
	kf := KeyFile{
		KeyID: i.KeyID, Issuer: i.Issuer, Audience: i.Audience, Typ: i.Typ,
		TTL:        i.TTL.String(),
		Algorithm:  "EdDSA",
		PrivateKey: base64.RawURLEncoding.EncodeToString(i.private),
		PublicKey:  base64.RawURLEncoding.EncodeToString(i.public),
	}
	b, err := json.MarshalIndent(kf, "", "  ")
	if err != nil {
		return fmt.Errorf("issuer: marshal key: %w", err)
	}
	if err := os.WriteFile(path, append(b, '\n'), 0o600); err != nil {
		return fmt.Errorf("issuer: write %s: %w", path, err)
	}
	return nil
}

// Load reads a key file written by Save.
func Load(path string) (*Issuer, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("issuer: read %s: %w", path, err)
	}
	var kf KeyFile
	if err := json.Unmarshal(b, &kf); err != nil {
		return nil, fmt.Errorf("issuer: parse %s: %w", path, err)
	}
	priv, err := base64.RawURLEncoding.DecodeString(kf.PrivateKey)
	if err != nil || len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("issuer: invalid private key in %s", path)
	}
	pub, err := base64.RawURLEncoding.DecodeString(kf.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("issuer: invalid public key in %s", path)
	}
	ttl, err := time.ParseDuration(kf.TTL)
	if err != nil || ttl <= 0 {
		ttl = DefaultTTL
	}
	if kf.Typ == "" {
		kf.Typ = DefaultTyp
	}
	return &Issuer{
		KeyID: kf.KeyID, Issuer: kf.Issuer, Audience: kf.Audience, Typ: kf.Typ, TTL: ttl,
		private: ed25519.PrivateKey(priv), public: ed25519.PublicKey(pub),
	}, nil
}

// JWK is the public key in JWKS form.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	X   string `json:"x"`
}

// JWKS is the set served to the broker via ZT_JWKS_PATH.
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// PublicJWKS returns the issuer's public key in JWKS form.
func (i *Issuer) PublicJWKS() JWKS {
	return JWKS{Keys: []JWK{{
		Kty: "OKP", Crv: "Ed25519", Kid: i.KeyID,
		Use: "sig", Alg: "EdDSA",
		X: base64.RawURLEncoding.EncodeToString(i.public),
	}}}
}

// WriteJWKS writes the JWKS document to path.
func (i *Issuer) WriteJWKS(path string) error {
	b, err := json.MarshalIndent(i.PublicJWKS(), "", "  ")
	if err != nil {
		return fmt.Errorf("issuer: marshal JWKS: %w", err)
	}
	if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
		return fmt.Errorf("issuer: write %s: %w", path, err)
	}
	return nil
}

// PublicKey returns the raw public key bytes (used by the HS256 attack variant).
func (i *Issuer) PublicKey() ed25519.PublicKey { return i.public }

// Claims builds the standard claim set. A fresh jti and task_id are generated
// when the caller passes an empty taskID.
func (i *Issuer) Claims(agent, taskID string, now time.Time) jwt.MapClaims {
	if taskID == "" {
		taskID = uuid.NewString()
	}
	return jwt.MapClaims{
		"sub": agent, "iss": i.Issuer, "aud": i.Audience,
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(i.TTL).Unix(),
		"jti": uuid.NewString(), "typ": i.Typ, "task_id": taskID,
	}
}

// Mint creates a valid token for an agent. Every call gets a unique task_id
// unless the caller supplies one explicitly.
func (i *Issuer) Mint(agent, taskID string) (string, error) {
	return i.MintAt(agent, taskID, time.Now().UTC())
}

// MintAt mints a token as if issued at now (tests that pin the broker's clock, e.g. to business hours).
func (i *Issuer) MintAt(agent, taskID string, now time.Time) (string, error) {
	claims := i.Claims(agent, taskID, now)
	return i.Sign(claims, jwt.SigningMethodEdDSA, i.private, map[string]any{"kid": i.KeyID, "typ": i.Typ})
}

// MintWithCertThumbprint mints a valid token carrying the RFC 8705
// cnf.x5t#S256 certificate confirmation claim.
func (i *Issuer) MintWithCertThumbprint(agent, taskID, thumbprint string) (string, error) {
	claims := i.Claims(agent, taskID, time.Now().UTC())
	claims["cnf"] = map[string]any{"x5t#S256": thumbprint}
	return i.Sign(claims, jwt.SigningMethodEdDSA, i.private, map[string]any{"kid": i.KeyID, "typ": i.Typ})
}

// Sign marshals and signs claims with the supplied method and key. Header
// values override the defaults, enabling the malformed-header attack variants.
func (i *Issuer) Sign(claims jwt.MapClaims, method jwt.SigningMethod, key any, header map[string]any) (string, error) {
	token := jwt.NewWithClaims(method, claims)
	token.Header["kid"] = i.KeyID
	token.Header["typ"] = i.Typ
	for k, v := range header {
		token.Header[k] = v
	}
	s, err := token.SignedString(key)
	if err != nil {
		return "", fmt.Errorf("issuer: sign: %w", err)
	}
	return s, nil
}
