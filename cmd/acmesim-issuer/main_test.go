package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/aarush323/zscalerthon/sim/issuer"
	"github.com/golang-jwt/jwt/v5"
)

func TestBootstrapPKIAndIdempotency(t *testing.T) {
	dir := t.TempDir()
	if err := bootstrapPKI(dir); err != nil {
		t.Fatal(err)
	}

	certFiles := []string{
		"ca.crt", "broker.crt", "acmesim.crt", "approver.crt", "soc.crt", "client.crt",
		"approver-sign.pub",
	}
	keyFiles := []string{
		"ca.key", "broker.key", "acmesim.key", "approver.key", "soc.key", "client.key",
		"approver-sign.key", "admin.token", "soc.token",
	}
	for _, name := range certFiles {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("missing %s: %v", name, err)
		}
		if fi.Mode().Perm() != 0o644 {
			t.Errorf("%s mode = %o, want 0644", name, fi.Mode().Perm())
		}
	}
	for _, name := range keyFiles {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("missing %s: %v", name, err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %o, want 0600", name, fi.Mode().Perm())
		}
	}

	// Verify the leaf certs parse and carry the expected identities/EKUs.
	type want struct {
		cn     string
		server bool
		client bool
	}
	for name, w := range map[string]want{
		"broker":   {"broker", true, true},
		"acmesim":  {"acmesim", true, false},
		"approver": {"approver", true, false},
		"soc":      {"soc", true, true},
		"client":   {"agent-client", false, true},
	} {
		raw, err := os.ReadFile(filepath.Join(dir, name+".crt"))
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(raw)
		if block == nil {
			t.Fatalf("%s.crt is not PEM", name)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		if cert.Subject.CommonName != w.cn {
			t.Errorf("%s CN = %q, want %q", name, cert.Subject.CommonName, w.cn)
		}
		hasServer, hasClient := false, false
		for _, eku := range cert.ExtKeyUsage {
			if eku == x509.ExtKeyUsageServerAuth {
				hasServer = true
			}
			if eku == x509.ExtKeyUsageClientAuth {
				hasClient = true
			}
		}
		if hasServer != w.server || hasClient != w.client {
			t.Errorf("%s EKUs server=%v client=%v, want server=%v client=%v", name, hasServer, hasClient, w.server, w.client)
		}
	}

	// Approver signing keypair is Ed25519 PKCS8/PKIX and matches.
	keyRaw, err := os.ReadFile(filepath.Join(dir, "approver-sign.key"))
	if err != nil {
		t.Fatal(err)
	}
	keyBlock, _ := pem.Decode(keyRaw)
	if keyBlock == nil || keyBlock.Type != "PRIVATE KEY" {
		t.Fatal("approver-sign.key is not PKCS8 PEM")
	}
	keyAny, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	priv, ok := keyAny.(ed25519.PrivateKey)
	if !ok {
		t.Fatal("approver-sign.key is not Ed25519")
	}
	pubRaw, err := os.ReadFile(filepath.Join(dir, "approver-sign.pub"))
	if err != nil {
		t.Fatal(err)
	}
	pubBlock, _ := pem.Decode(pubRaw)
	if pubBlock == nil || pubBlock.Type != "PUBLIC KEY" {
		t.Fatal("approver-sign.pub is not PKIX PEM")
	}
	pubAny, err := x509.ParsePKIXPublicKey(pubBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pub, ok := pubAny.(ed25519.PublicKey)
	if !ok {
		t.Fatal("approver-sign.pub is not Ed25519")
	}
	if !priv.Public().(ed25519.PublicKey).Equal(pub) {
		t.Fatal("approver signing keypair does not match")
	}

	// Tokens are 32 random bytes hex-encoded (64 hex chars).
	for _, name := range []string{"admin.token", "soc.token"} {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		tok := string(raw)
		if len(tok) != 65 || tok[64] != '\n' {
			t.Errorf("%s length = %d, want 64 hex chars + newline", name, len(tok))
		}
		for _, c := range tok[:len(tok)-1] {
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				t.Errorf("%s contains non-hex char %q", name, c)
				break
			}
		}
	}

	// Second run must not overwrite anything.
	snapshot := map[string]string{}
	for _, name := range append(append([]string{}, certFiles...), keyFiles...) {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		snapshot[name] = string(raw)
	}
	if err := bootstrapPKI(dir); err != nil {
		t.Fatal(err)
	}
	for name, before := range snapshot {
		after, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if string(after) != before {
			t.Errorf("%s changed on second bootstrap", name)
		}
	}
}

func TestCertThumbprintAndMintClaim(t *testing.T) {
	dir := t.TempDir()
	if err := bootstrapPKI(dir); err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "client.crt")
	thumb, err := certThumbprintOf(certPath)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(certPath)
	block, _ := pem.Decode(raw)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	want := sha256Base64URL(cert.Raw)
	if thumb != want {
		t.Fatalf("thumbprint = %s, want %s", thumb, want)
	}
	if base64.RawURLEncoding.DecodedLen(len(thumb)) != 32 {
		t.Fatalf("thumbprint length = %d, want 32-byte digest", len(thumb))
	}

	iss, err := issuer.Generate()
	if err != nil {
		t.Fatal(err)
	}
	token, err := iss.MintWithCertThumbprint("finance", "task-123", thumb)
	if err != nil {
		t.Fatal(err)
	}
	parsed, _, err := jwt.NewParser().ParseUnverified(token, jwt.MapClaims{})
	if err != nil {
		t.Fatal(err)
	}
	claims, ok := parsed.Claims.(jwt.MapClaims)
	if !ok {
		t.Fatal("unexpected claims type")
	}
	cnf, ok := claims["cnf"].(map[string]any)
	if !ok || cnf["x5t#S256"] != thumb {
		t.Fatalf("cnf claim = %#v, want x5t#S256=%s", claims["cnf"], thumb)
	}

	if _, err := certThumbprintOf(filepath.Join(dir, "admin.token")); err == nil {
		t.Fatal("non-certificate thumbprint input accepted")
	}
}

func sha256Base64URL(der []byte) string {
	sum := sha256.Sum256(der)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
