package approve

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/aarush323/zscalerthon/internal/gateway"
)

// LoadPrivateKey loads an Ed25519 private key from PKCS8 PEM, base64 (raw 64-byte key or
// 32-byte seed), or hex. It mirrors the key formats loadPublicKeys accepts so a signer
// can be provisioned from the same material as the verifier keyring.
func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("approve: read signing key %s: %w", path, err)
	}
	if blk, _ := pem.Decode(raw); blk != nil {
		k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("approve: parse PKCS8 private key %s: %w", path, err)
		}
		priv, ok := k.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("approve: key %s is not Ed25519", path)
		}
		if len(priv) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("approve: key %s has invalid Ed25519 length %d", path, len(priv))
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
	return nil, errors.New("approve: unsupported signing key format (expected PKCS8 PEM, base64, or hex Ed25519 key)")
}

// SignReceipt returns a copy of rec with KeyID and Signature set, signing the exact
// canonicalApprovalPayload that HTTP.verifyReceipt checks, so a receipt produced here
// passes signed verification by any broker holding the matching public key (ARC-02).
func SignReceipt(priv ed25519.PrivateKey, keyID string, rec gateway.ApprovalReceipt) gateway.ApprovalReceipt {
	if len(priv) != ed25519.PrivateKeySize {
		return rec // leave Signature empty; verification will reject it
	}
	rec.KeyID = keyID
	sig := ed25519.Sign(priv, canonicalApprovalPayload(rec))
	rec.Signature = base64.StdEncoding.EncodeToString(sig)
	return rec
}
