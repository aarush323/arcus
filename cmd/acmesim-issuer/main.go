// Command acmesim-issuer generates test Ed25519 keys, JWKS documents and JWTs
// for the five AcmeSim agents, including identity attack variants. It also
// bootstraps the local mTLS PKI, signing keys and bearer tokens with --pki-dir.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"

	"github.com/aarush323/zscalerthon/internal/tlsutil"
	"github.com/aarush323/zscalerthon/sim/issuer"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "acmesim-issuer:", err)
		os.Exit(1)
	}
}

func run() error {
	keys := flag.String("keys", "", "key file to create or read")
	jwks := flag.String("jwks", "", "JWKS output path (with --init)")
	pkiDir := flag.String("pki-dir", "", "bootstrap the internal CA, service certs, signing keys and tokens in this directory")
	initKeys := flag.Bool("init", false, "generate a new keypair")
	mint := flag.Bool("mint", false, "mint a token from --keys")
	agent := flag.String("agent", "finance", "agent ID for the token")
	taskID := flag.String("task-id", "", "task ID claim (unique when empty)")
	variant := flag.String("variant", string(issuer.VariantNone), "identity variant: none, expired, wrong_audience, wrong_typ, alg_none, hs256_public_key, unknown_kid, missing_sub, unknown_agent")
	certThumbprint := flag.String("cert-thumbprint", "", "PEM certificate path; embeds RFC 8705 cnf.x5t#S256 into the minted token")
	out := flag.String("out", "", "token output file (default stdout)")
	issuerName := flag.String("issuer", issuer.DefaultIssuer, "iss claim override for --init")
	audience := flag.String("audience", issuer.DefaultAudience, "aud claim override for --init")
	typ := flag.String("typ", issuer.DefaultTyp, "typ claim override for --init")
	flag.Parse()

	if *pkiDir != "" {
		if err := bootstrapPKI(*pkiDir); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "acmesim-issuer: bootstrapped PKI in %s\n", *pkiDir)
		return nil
	}
	if *keys == "" {
		return fmt.Errorf("--keys is required")
	}
	if *initKeys {
		iss, err := issuer.Generate()
		if err != nil {
			return err
		}
		iss.Issuer, iss.Audience, iss.Typ = *issuerName, *audience, *typ
		if err := iss.Save(*keys); err != nil {
			return err
		}
		if *jwks != "" {
			if err := iss.WriteJWKS(*jwks); err != nil {
				return err
			}
		}
		fmt.Fprintf(os.Stderr, "acmesim-issuer: generated key %s\n", iss.KeyID)
		return nil
	}
	if !*mint {
		return fmt.Errorf("select --init or --mint")
	}
	iss, err := issuer.Load(*keys)
	if err != nil {
		return err
	}
	var token string
	if *certThumbprint != "" {
		if issuer.Variant(*variant) != issuer.VariantNone {
			return fmt.Errorf("--cert-thumbprint requires --variant none")
		}
		thumb, err := certThumbprintOf(*certThumbprint)
		if err != nil {
			return err
		}
		token, err = iss.MintWithCertThumbprint(*agent, *taskID, thumb)
		if err != nil {
			return err
		}
	} else {
		token, err = iss.MintVariant(*agent, issuer.Variant(*variant), *taskID)
		if err != nil {
			return err
		}
	}
	if *out == "" {
		fmt.Println(token)
		return nil
	}
	if err := os.WriteFile(*out, []byte(token+"\n"), 0o644); err != nil {
		return fmt.Errorf("acmesim-issuer: write %s: %w", *out, err)
	}
	return nil
}

type leafSpec struct {
	name       string
	commonName string
	dnsNames   []string
	server     bool
	client     bool
}

// bootstrapPKI idempotently creates the internal CA, per-service leaf certs,
// approver Ed25519 signing keypair and service bearer tokens under dir.
func bootstrapPKI(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("acmesim-issuer: create PKI dir: %w", err)
	}
	caCert := filepath.Join(dir, "ca.crt")
	caKey := filepath.Join(dir, "ca.key")
	if err := tlsutil.GenerateCA(caCert, caKey, "arcus-internal-ca"); err != nil {
		return err
	}
	loopback := []net.IP{net.ParseIP("127.0.0.1")}
	leaves := []leafSpec{
		{name: "broker", commonName: "broker", dnsNames: []string{"broker", "localhost"}, server: true, client: true},
		{name: "acmesim", commonName: "acmesim", dnsNames: []string{"acmesim", "localhost"}, server: true},
		{name: "approver", commonName: "approver", dnsNames: []string{"approver", "localhost"}, server: true},
		{name: "soc", commonName: "soc", dnsNames: []string{"soc", "localhost"}, server: true, client: true},
		{name: "client", commonName: "agent-client", dnsNames: []string{"localhost"}, client: true},
	}
	for _, l := range leaves {
		if err := tlsutil.IssueLeaf(
			caCert, caKey,
			filepath.Join(dir, l.name+".crt"), filepath.Join(dir, l.name+".key"),
			l.commonName, l.dnsNames, loopback, l.server, l.client,
		); err != nil {
			return err
		}
	}
	if err := ensureSigningKeypair(filepath.Join(dir, "approver-sign.key"), filepath.Join(dir, "approver-sign.pub")); err != nil {
		return err
	}
	for _, name := range []string{"admin.token", "soc.token"} {
		if err := ensureRandomToken(filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	return nil
}

func ensureSigningKeypair(keyPath, pubPath string) error {
	priv, err := readOrCreateEd25519Key(keyPath)
	if err != nil {
		return err
	}
	if _, err := os.Stat(pubPath); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	pub := priv.Public().(ed25519.PublicKey)
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return fmt.Errorf("acmesim-issuer: marshal approver public key: %w", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	return writeIfMissing(pubPath, pubPEM, 0o644)
}

func readOrCreateEd25519Key(keyPath string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(keyPath)
	if err == nil {
		block, _ := pem.Decode(raw)
		if block == nil {
			return nil, fmt.Errorf("acmesim-issuer: invalid signing key PEM %s", keyPath)
		}
		keyAny, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("acmesim-issuer: parse signing key %s: %w", keyPath, err)
		}
		priv, ok := keyAny.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("acmesim-issuer: signing key %s is not Ed25519", keyPath)
		}
		return priv, nil
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := writeIfMissing(keyPath, keyPEM, 0o600); err != nil {
		return nil, err
	}
	// If another process created the key concurrently, load its contents so the
	// public key matches the on-disk private key.
	raw, err = os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	if len(raw) != len(keyPEM) || string(raw) != string(keyPEM) {
		block, _ := pem.Decode(raw)
		if block == nil {
			return nil, fmt.Errorf("acmesim-issuer: invalid signing key PEM %s", keyPath)
		}
		keyAny, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		if p, ok := keyAny.(ed25519.PrivateKey); ok {
			return p, nil
		}
		return nil, fmt.Errorf("acmesim-issuer: signing key %s is not Ed25519", keyPath)
	}
	return priv, nil
}

func ensureRandomToken(path string) error {
	if _, err := os.Stat(path); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return err
	}
	return writeIfMissing(path, []byte(hex.EncodeToString(buf)+"\n"), 0o600)
}

func writeIfMissing(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// certThumbprintOf computes the RFC 8705 x5t#S256 value (base64url, unpadded
// SHA-256 of the DER certificate) from a PEM certificate file.
func certThumbprintOf(certPath string) (string, error) {
	raw, err := os.ReadFile(certPath)
	if err != nil {
		return "", fmt.Errorf("acmesim-issuer: read cert %s: %w", certPath, err)
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", fmt.Errorf("acmesim-issuer: no PEM certificate in %s", certPath)
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		return "", fmt.Errorf("acmesim-issuer: parse cert %s: %w", certPath, err)
	}
	sum := sha256.Sum256(block.Bytes)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}
