package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestZTPolicyCLIEndToEnd(t *testing.T) {
	acmePolicy := filepath.Join("..", "..", "policy", "acme.yaml")
	acmeTests := filepath.Join("..", "..", "policy", "tests", "acme_policy_test.yaml")
	dir := t.TempDir()
	privPath := filepath.Join(dir, "signing.key")
	pubPath := filepath.Join(dir, "keyring.json")
	bundlePath := filepath.Join(dir, "acme.bundle.dsse.json")

	// 1. lint
	var out, errBuf bytes.Buffer
	if code := run([]string{"lint", acmePolicy}, &out, &errBuf); code != 0 {
		t.Fatalf("lint failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "OK:") {
		t.Fatalf("unexpected lint output: %s", out.String())
	}

	// 2. test (30 cases)
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"test", acmePolicy, acmeTests}, &out, &errBuf); code != 0 {
		t.Fatalf("test failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "30/30 passed (0 failed)") {
		t.Fatalf("unexpected test output: %s", out.String())
	}

	// 3. keygen
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"keygen", "--key-id", "acme-k1", "--out-key", privPath, "--out-pub", pubPath}, &out, &errBuf); code != 0 {
		t.Fatalf("keygen failed (%d): %s", code, errBuf.String())
	}

	// 4. sign
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"sign", "--key", privPath, "--key-id", "acme-k1", "--in", acmePolicy, "--out", bundlePath}, &out, &errBuf); code != 0 {
		t.Fatalf("sign failed (%d): %s", code, errBuf.String())
	}

	// 5. verify
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"verify", "--keyring", pubPath, "--in", bundlePath}, &out, &errBuf); code != 0 {
		t.Fatalf("verify failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "VERIFIED:") {
		t.Fatalf("unexpected verify output: %s", out.String())
	}

	// 6. diff (expanded)
	raw, err := os.ReadFile(acmePolicy)
	if err != nil {
		t.Fatal(err)
	}
	expandedPath := filepath.Join(dir, "acme_expanded.yaml")
	expandedYAML := strings.Replace(string(raw), "max_num: 10000", "max_num: 20000", 1)
	if err := os.WriteFile(expandedPath, []byte(expandedYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"diff", acmePolicy, expandedPath}, &out, &errBuf); code != 0 {
		t.Fatalf("diff failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "privilege_change: expanded") {
		t.Fatalf("unexpected diff output: %s", out.String())
	}
}

func TestKeygenPreservesExistingKeyring(t *testing.T) {
	dir := t.TempDir()
	priv, pub := filepath.Join(dir, "private"), filepath.Join(dir, "public")
	if err := os.WriteFile(pub, []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	var out, diag bytes.Buffer
	if run([]string{"keygen", "--out-key", priv, "--out-pub", pub}, &out, &diag) == 0 {
		t.Fatal("replaced an existing keyring")
	}
	if _, err := os.Stat(priv); !os.IsNotExist(err) {
		t.Fatalf("left orphaned private key: %v", err)
	}
	if b, err := os.ReadFile(pub); err != nil || string(b) != "existing" {
		t.Fatal("keyring changed")
	}
}
