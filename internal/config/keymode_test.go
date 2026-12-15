package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCheckKeyModesRefusesGroupOrWorldReadable covers TM-41 S2: a key file the group or any other user can read
// stops the broker at startup with an error that names the setting and the mode.
func TestCheckKeyModesRefusesGroupOrWorldReadable(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name    string
		mode    os.FileMode
		wantErr bool
	}{
		{"0400 owner read only", 0o400, false},
		{"0600 owner read write", 0o600, false},
		{"0640 group readable", 0o640, true},
		{"0440 group readable", 0o440, true},
		{"0604 world readable", 0o604, true},
		{"0644 world readable", 0o644, true},
		{"0666 world writable", 0o666, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := filepath.Join(dir, strings.ReplaceAll(c.name, " ", "-")+".key")
			if err := os.WriteFile(p, []byte("key material\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(p, c.mode); err != nil { // #nosec G302 -- the test sets the exact mode under test
				t.Fatal(err)
			}
			err := CheckKeyModes([]KeyFile{{Setting: "ZT_AUDIT_KEY_PATH", Path: p, Secret: true}})
			if c.wantErr {
				if err == nil {
					t.Fatalf("mode %04o accepted; want a startup refusal", c.mode)
				}
				if !strings.Contains(err.Error(), "ZT_AUDIT_KEY_PATH") || !strings.Contains(err.Error(), "0400") {
					t.Fatalf("error does not name the setting and the fix: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("mode %04o refused: %v", c.mode, err)
			}
		})
	}
}

// TestCheckKeyModesNamesEveryBadFile checks the guard reports all offending files at once, so one restart fixes all
// of them, and that a missing key file fails closed.
func TestCheckKeyModesNamesEveryBadFile(t *testing.T) {
	dir := t.TempDir()
	auditKey := filepath.Join(dir, "audit.key")
	policyPub := filepath.Join(dir, "policy.pub")
	tlsKey := filepath.Join(dir, "tls.key")
	for _, p := range []string{auditKey, tlsKey} {
		if err := os.WriteFile(p, []byte("k\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o644); err != nil { // #nosec G302 -- the test sets the refusing mode on purpose
			t.Fatal(err)
		}
	}
	// A keyring is allowed to be readable but never writable: a writable keyring lets an attacker add a signer.
	if err := os.WriteFile(policyPub, []byte("k\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(policyPub, 0o666); err != nil { // #nosec G302 -- the test sets the refusing mode on purpose
		t.Fatal(err)
	}
	err := CheckKeyModes([]KeyFile{
		{Setting: "ZT_AUDIT_KEY_PATH", Path: auditKey, Secret: true},
		{Setting: "ZT_POLICY_PUBKEY_PATH", Path: policyPub},
		{Setting: "ZT_TLS_KEY_PATH", Path: tlsKey, Secret: true},
		{Setting: "ZT_AUDIT_PUBKEY_PATH", Path: filepath.Join(dir, "missing.pub")},
	})
	if err == nil {
		t.Fatal("group/world writable key files and a missing key were accepted")
	}
	for _, want := range []string{"ZT_AUDIT_KEY_PATH", "ZT_POLICY_PUBKEY_PATH", "ZT_TLS_KEY_PATH", "ZT_AUDIT_PUBKEY_PATH"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not name %s: %v", want, err)
		}
	}
}

// TestKeyFilesReadsTheConfig checks the guard is pointed at the settings the broker actually loads, and that an unset
// optional key (policy pubkey with an unsigned bundle, TLS key when TLS terminates in front of the broker) is skipped.
func TestKeyFilesReadsTheConfig(t *testing.T) {
	m := minimal()
	m["ZT_AUDIT_KEY_PATH"] = "/keys/audit.key"
	c, err := Load(env(m))
	if err != nil {
		t.Fatal(err)
	}
	files := c.KeyFiles()
	if len(files) != 3 || files[0].Setting != "ZT_AUDIT_KEY_PATH" || files[1].Setting != "ZT_POLICY_PUBKEY_PATH" ||
		files[2].Setting != "ZT_JWKS_PATH" {
		t.Fatalf("key files = %+v, want the audit key, policy keyring and JWKS", files)
	}
	if !files[0].Secret || files[1].Secret || files[2].Secret {
		t.Fatalf("secrecy flags = %+v, want only the audit key marked secret", files)
	}

	m["ZT_TLS_CERT_PATH"] = "/tls/server.crt"
	m["ZT_TLS_KEY_PATH"] = "/tls/server.key"
	c, err = Load(env(m))
	if err != nil {
		t.Fatal(err)
	}
	files = c.KeyFiles()
	if len(files) != 5 {
		t.Fatalf("key files = %+v, want 5 entries", files)
	}
	bySetting := map[string]KeyFile{}
	for _, f := range files {
		bySetting[f.Setting] = f
	}
	if f := bySetting["ZT_TLS_KEY_PATH"]; !f.Secret {
		t.Fatalf("TLS key not marked secret: %+v", f)
	}
	if f, ok := bySetting["ZT_TLS_CERT_PATH"]; !ok || f.Secret {
		t.Fatalf("TLS cert missing or marked secret: %+v", f)
	}
}

// TestKeyFilesIncludesUpstreamTokens verifies upstream bearer credentials and per-agent token files are checked
// as secrets, and non-token files in the token directory are ignored.
func TestKeyFilesIncludesUpstreamTokens(t *testing.T) {
	dir := t.TempDir()
	tokDir := filepath.Join(dir, "tokens")
	if err := os.MkdirAll(tokDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tokDir, "finance.token"), []byte("t\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tokDir, "notes.txt"), []byte("n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sharedTok := filepath.Join(dir, "upstream.token")
	if err := os.WriteFile(sharedTok, []byte("s\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := minimal()
	m["ZT_UPSTREAM_TOKEN_PATH"] = sharedTok
	m["ZT_UPSTREAM_TOKEN_DIR"] = tokDir
	c, err := Load(env(m))
	if err != nil {
		t.Fatal(err)
	}
	files := c.KeyFiles()
	var sawShared, sawAgent bool
	for _, f := range files {
		switch f.Setting {
		case "ZT_UPSTREAM_TOKEN_PATH":
			if f.Path != sharedTok || !f.Secret {
				t.Fatalf("shared token entry = %+v", f)
			}
			sawShared = true
		case "ZT_UPSTREAM_TOKEN_DIR":
			if !f.Secret || filepath.Base(f.Path) != "finance.token" {
				t.Fatalf("token dir entry = %+v, want only finance.token marked secret", f)
			}
			sawAgent = true
		}
	}
	if !sawShared || !sawAgent {
		t.Fatalf("key files = %+v, want shared and per-agent token entries", files)
	}
}

// TestKeyFilesRejectsBadTrustAnchorAndTokenModes verifies JWKS/TLS cert are refused when group/world-writable and
// upstream token files are refused when group/world-readable.
func TestKeyFilesRejectsBadTrustAnchorAndTokenModes(t *testing.T) {
	dir := t.TempDir()
	auditKey := filepath.Join(dir, "audit.key")
	jwks := filepath.Join(dir, "jwks.json")
	tlsCert := filepath.Join(dir, "tls.crt")
	tlsKey := filepath.Join(dir, "tls.key")
	sharedTok := filepath.Join(dir, "upstream.token")
	tokDir := filepath.Join(dir, "tokens")
	if err := os.MkdirAll(tokDir, 0o700); err != nil {
		t.Fatal(err)
	}
	agentTok := filepath.Join(tokDir, "finance.token")
	for _, p := range []string{auditKey, tlsKey} {
		if err := os.WriteFile(p, []byte("k\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{jwks, tlsCert} {
		if err := os.WriteFile(p, []byte("pub\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o666); err != nil { // #nosec G302 -- the test sets the refusing mode on purpose
			t.Fatal(err)
		}
	}
	for _, p := range []string{sharedTok, agentTok} {
		if err := os.WriteFile(p, []byte("secret\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o644); err != nil { // #nosec G302 -- the test sets the refusing mode on purpose
			t.Fatal(err)
		}
	}
	c := &Config{
		Proxy: Proxy{
			UpstreamTokenPath: sharedTok,
			UpstreamTokenDir:  tokDir,
			TLSCertPath:       tlsCert,
			TLSKeyPath:        tlsKey,
		},
		Identity: Identity{JWKSPath: jwks},
		Policy:   Policy{PubkeyPath: ""},
		Audit:    Audit{KeyPath: auditKey},
	}
	err := CheckKeyModes(c.KeyFiles())
	if err == nil {
		t.Fatal("bad trust-anchor and token modes accepted")
	}
	for _, want := range []string{"ZT_JWKS_PATH", "ZT_TLS_CERT_PATH", "ZT_UPSTREAM_TOKEN_PATH", "ZT_UPSTREAM_TOKEN_DIR"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not name %s: %v", want, err)
		}
	}

	// Fix the modes: 0644 is fine for trust anchors, 0600 is required for token secrets.
	for _, p := range []string{jwks, tlsCert} {
		if err := os.Chmod(p, 0o644); err != nil { // #nosec G302 -- the allowed mode under test
			t.Fatal(err)
		}
	}
	for _, p := range []string{sharedTok, agentTok} {
		if err := os.Chmod(p, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := CheckKeyModes(c.KeyFiles()); err != nil {
		t.Fatalf("valid modes refused: %v", err)
	}
}

// TestCheckKeyModesAllowsAGroupReadableKeyring keeps the guard narrowly correct: a public keyring is meant to be
// readable (the SOC container verifies with it), only write access is refused.
func TestCheckKeyModesAllowsAGroupReadableKeyring(t *testing.T) {
	dir := t.TempDir()
	pub := filepath.Join(dir, "audit.pub")
	if err := os.WriteFile(pub, []byte("key\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(pub, 0o644); err != nil { // #nosec G302 -- the mode is what the test verifies
		t.Fatal(err)
	}
	if err := CheckKeyModes([]KeyFile{{Setting: "ZT_AUDIT_PUBKEY_PATH", Path: pub}}); err != nil {
		t.Fatalf("0644 public keyring refused: %v", err)
	}
	if err := os.Chmod(pub, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := CheckKeyModes([]KeyFile{{Setting: "ZT_AUDIT_PUBKEY_PATH", Path: pub}}); err == nil {
		t.Fatal("world-writable keyring accepted")
	}
}

// TestTLSFilesMustBePaired checks a half-configured TLS listener is a startup error, not a silent plaintext listener.
func TestTLSFilesMustBePaired(t *testing.T) {
	for _, set := range []string{"ZT_TLS_CERT_PATH", "ZT_TLS_KEY_PATH"} {
		m := minimal()
		m[set] = "/tls/one-of-two"
		if _, err := Load(env(m)); err == nil || !strings.Contains(err.Error(), "ZT_TLS_CERT_PATH") {
			t.Fatalf("%s alone accepted: %v", set, err)
		}
	}
}

func TestKeyFilesIncludesWave3ASecretsAndPubkeys(t *testing.T) {
	m := minimal()
	m["ZT_UPSTREAM_CA_PATH"] = "/pki/ca.crt"
	m["ZT_UPSTREAM_CERT_PATH"] = "/pki/up.crt"
	m["ZT_UPSTREAM_KEY_PATH"] = "/pki/up.key"
	m["ZT_APPROVER_PUBKEY_PATH"] = "/pki/approver.pub"
	m["ZT_APPROVER_CA_PATH"] = "/pki/app-ca.crt"
	m["ZT_APPROVER_CERT_PATH"] = "/pki/app.crt"
	m["ZT_APPROVER_KEY_PATH"] = "/pki/app.key"
	m["ZT_TLS_CERT_PATH"] = "/pki/srv.crt"
	m["ZT_TLS_KEY_PATH"] = "/pki/srv.key"
	m["ZT_TLS_CLIENT_CA_PATH"] = "/pki/client-ca.crt"
	m["ZT_ADMIN_TLS_CERT_PATH"] = "/pki/admin.crt"
	m["ZT_ADMIN_TLS_KEY_PATH"] = "/pki/admin.key"
	m["ZT_ADMIN_TLS_CLIENT_CA_PATH"] = "/pki/admin-ca.crt"
	m["ZT_ADMIN_TOKEN_PATH"] = "/pki/admin.token"
	m["ZT_AUDIT_WITNESS_PUBKEY_PATH"] = "/pki/witness.pub"

	c, err := Load(env(m))
	if err != nil {
		t.Fatal(err)
	}
	bySetting := map[string]KeyFile{}
	for _, f := range c.KeyFiles() {
		bySetting[f.Setting] = f
	}
	wantSecret := map[string]bool{
		"ZT_UPSTREAM_CA_PATH":          false,
		"ZT_UPSTREAM_CERT_PATH":        false,
		"ZT_UPSTREAM_KEY_PATH":         true,
		"ZT_APPROVER_PUBKEY_PATH":      false,
		"ZT_APPROVER_CA_PATH":          false,
		"ZT_APPROVER_CERT_PATH":        false,
		"ZT_APPROVER_KEY_PATH":         true,
		"ZT_TLS_CLIENT_CA_PATH":        false,
		"ZT_ADMIN_TLS_CERT_PATH":       false,
		"ZT_ADMIN_TLS_KEY_PATH":        true,
		"ZT_ADMIN_TLS_CLIENT_CA_PATH":  false,
		"ZT_ADMIN_TOKEN_PATH":          true,
		"ZT_AUDIT_WITNESS_PUBKEY_PATH": false,
	}
	for setting, want := range wantSecret {
		got, ok := bySetting[setting]
		if !ok {
			t.Errorf("KeyFiles missing %s", setting)
			continue
		}
		if got.Secret != want {
			t.Errorf("%s Secret=%v, want %v", setting, got.Secret, want)
		}
	}
}
