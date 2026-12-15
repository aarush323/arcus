// Package tlsutil provides minimal stdlib TLS 1.3 / mTLS configuration,
// constant-time bearer auth, client-CN enforcement, and local Ed25519 PKI helpers.
package tlsutil

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ServerConfig builds a TLS 1.3 server configuration with optional mTLS client verification.
func ServerConfig(certPath, keyPath, clientCAPath string, requireClientCert bool) (*tls.Config, error) {
	if certPath == "" || keyPath == "" {
		return nil, errors.New("tlsutil: server cert and key paths are required")
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("tlsutil: load server keypair: %w", err)
	}
	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}
	if clientCAPath != "" {
		pool, err := loadCertPool(clientCAPath)
		if err != nil {
			return nil, fmt.Errorf("tlsutil: load client CA: %w", err)
		}
		cfg.ClientCAs = pool
		if requireClientCert {
			cfg.ClientAuth = tls.RequireAndVerifyClientCert
		} else {
			cfg.ClientAuth = tls.VerifyClientCertIfGiven
		}
	} else if requireClientCert {
		return nil, errors.New("tlsutil: client CA path is required when client certs are enforced")
	}
	return cfg, nil
}

// ClientConfig builds a TLS 1.3 client configuration with optional CA bundle and mTLS client cert.
func ClientConfig(caPath, certPath, keyPath, serverName string) (*tls.Config, error) {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: serverName,
	}
	if caPath != "" {
		pool, err := loadCertPool(caPath)
		if err != nil {
			return nil, fmt.Errorf("tlsutil: load root CA: %w", err)
		}
		cfg.RootCAs = pool
	}
	if (certPath == "") != (keyPath == "") {
		return nil, errors.New("tlsutil: client cert and key paths must be set together")
	}
	if certPath != "" {
		cert, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, fmt.Errorf("tlsutil: load client keypair: %w", err)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return cfg, nil
}

func loadCertPool(path string) (*x509.CertPool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		return nil, fmt.Errorf("no valid PEM certificates in %s", path)
	}
	return pool, nil
}

// ReadTokenFile reads and trims a non-empty secret token file.
func ReadTokenFile(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	tok := strings.TrimSpace(string(raw))
	if tok == "" {
		return "", fmt.Errorf("token file %s is empty", path)
	}
	return tok, nil
}

// CheckBearer returns true when Authorization contains a constant-time match for expected.
func CheckBearer(headerVal, expected string) bool {
	if expected == "" {
		return false
	}
	const prefix = "Bearer "
	if len(headerVal) <= len(prefix) || !strings.EqualFold(headerVal[:len(prefix)], prefix) {
		return false
	}
	got := strings.TrimSpace(headerVal[len(prefix):])
	return subtle.ConstantTimeCompare([]byte(got), []byte(expected)) == 1
}

// RequireAuth wraps next to enforce mTLS client CN and/or bearer token authentication.
// If requireCN != "", a verified TLS peer cert with matching Subject.CommonName is required.
// If bearerToken != "", Authorization: Bearer <token> is required (constant-time).
func RequireAuth(requireCN, bearerToken string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requireCN != "" {
			if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
				http.Error(w, "client certificate required", http.StatusUnauthorized)
				return
			}
			if r.TLS.PeerCertificates[0].Subject.CommonName != requireCN {
				http.Error(w, "client certificate unauthorized", http.StatusForbidden)
				return
			}
		}
		if bearerToken != "" {
			if !CheckBearer(r.Header.Get("Authorization"), bearerToken) {
				w.Header().Set("WWW-Authenticate", `Bearer realm="arcus"`)
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// GenerateCA idempotently creates an Ed25519 self-signed CA certificate (0644) and key (0600).
func GenerateCA(caCertPath, caKeyPath, commonName string) error {
	if fileExists(caCertPath) && fileExists(caKeyPath) {
		return nil
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	serial, err := randSerial()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"Arcus ZeroTrust"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return err
	}
	return writeCertAndKey(caCertPath, caKeyPath, der, priv)
}

// IssueLeaf idempotently issues an Ed25519 leaf certificate signed by caCertPath/caKeyPath.
func IssueLeaf(caCertPath, caKeyPath, certPath, keyPath, commonName string, dnsNames []string, ips []net.IP, isServer, isClient bool) error {
	if fileExists(certPath) && fileExists(keyPath) {
		return nil
	}
	caCert, caKey, err := loadCA(caCertPath, caKeyPath)
	if err != nil {
		return err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	serial, err := randSerial()
	if err != nil {
		return err
	}
	var eku []x509.ExtKeyUsage
	if isServer {
		eku = append(eku, x509.ExtKeyUsageServerAuth)
	}
	if isClient {
		eku = append(eku, x509.ExtKeyUsageClientAuth)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"Arcus ZeroTrust"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(90 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           eku,
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, pub, caKey)
	if err != nil {
		return err
	}
	return writeCertAndKey(certPath, keyPath, der, priv)
}

func loadCA(certPath, keyPath string) (*x509.Certificate, ed25519.PrivateKey, error) {
	cRaw, err := os.ReadFile(certPath)
	if err != nil {
		return nil, nil, err
	}
	cBlk, _ := pem.Decode(cRaw)
	if cBlk == nil {
		return nil, nil, fmt.Errorf("invalid CA cert PEM %s", certPath)
	}
	cert, err := x509.ParseCertificate(cBlk.Bytes)
	if err != nil {
		return nil, nil, err
	}
	kRaw, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, nil, err
	}
	kBlk, _ := pem.Decode(kRaw)
	if kBlk == nil {
		return nil, nil, fmt.Errorf("invalid CA key PEM %s", keyPath)
	}
	keyAny, err := x509.ParsePKCS8PrivateKey(kBlk.Bytes)
	if err != nil {
		return nil, nil, err
	}
	priv, ok := keyAny.(ed25519.PrivateKey)
	if !ok {
		return nil, nil, fmt.Errorf("CA key %s is not Ed25519", keyPath)
	}
	return cert, priv, nil
}

func writeCertAndKey(certPath, keyPath string, der []byte, priv ed25519.PrivateKey) error {
	if err := os.MkdirAll(filepath.Dir(certPath), 0o750); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o750); err != nil {
		return err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	//nolint:gosec // G306: X.509 certificate is public material and may be read across container UIDs.
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	return os.WriteFile(keyPath, keyPEM, 0o600)
}

func randSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
