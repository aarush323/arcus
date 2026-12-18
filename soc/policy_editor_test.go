package soc

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aarush323/zscalerthon/internal/audit"
	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/policy"
)

type policyTestFixtures struct {
	policyPath  string
	signKeyPath string
	pubkeyPath  string
	privBase64  string
	seedBase64  string
	acmeYAML    []byte
	pub         ed25519.PublicKey
	priv        ed25519.PrivateKey
}

func setupPolicyFixtures(t *testing.T, signedInitial bool) policyTestFixtures {
	t.Helper()
	dir := t.TempDir()

	pub, priv, err := policy.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	signKeyPath := filepath.Join(dir, "policy.key")
	encodedPriv := policy.EncodePrivateKey(priv)
	if err := os.WriteFile(signKeyPath, encodedPriv, 0o600); err != nil {
		t.Fatal(err)
	}

	pubkeyPath := filepath.Join(dir, "policy.pub.json")
	krBytes, err := policy.MarshalKeyring(map[string]ed25519.PublicKey{"soc-policy": pub})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pubkeyPath, krBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	acmeYAML, err := os.ReadFile(filepath.Join("..", "policy", "acme.yaml"))
	if err != nil {
		t.Fatal(err)
	}

	policyPath := filepath.Join(dir, "active-policy.json")
	if signedInitial {
		env, err := policy.Sign(acmeYAML, "soc-policy", priv)
		if err != nil {
			t.Fatal(err)
		}
		envBytes, err := json.MarshalIndent(env, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(policyPath, append(envBytes, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	} else {
		policyPath = filepath.Join(dir, "active-policy.yaml")
		if err := os.WriteFile(policyPath, acmeYAML, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	return policyTestFixtures{
		policyPath:  policyPath,
		signKeyPath: signKeyPath,
		pubkeyPath:  pubkeyPath,
		privBase64:  strings.TrimSpace(string(encodedPriv)),
		seedBase64:  base64.StdEncoding.EncodeToString(priv.Seed()),
		acmeYAML:    acmeYAML,
		pub:         pub,
		priv:        priv,
	}
}

func doPolicyRequest(t *testing.T, h http.Handler, method, path, bearer string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var rdr *bytes.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rdr = bytes.NewReader(raw)
	} else {
		rdr = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rdr)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func assertNoPrivateKeyLeak(t *testing.T, body string, fix policyTestFixtures) {
	t.Helper()
	if fix.privBase64 != "" && strings.Contains(body, fix.privBase64) {
		t.Fatalf("response leaked private key material")
	}
	if fix.seedBase64 != "" && strings.Contains(body, fix.seedBase64) {
		t.Fatalf("response leaked private key seed material")
	}
}

func TestPolicyRoutesRequireAuthAndMethod(t *testing.T) {
	_, logPath, pubPath, ckptDir := fixtureLog(t, 1)
	fix := setupPolicyFixtures(t, true)
	const token = "soc-policy-secret"

	srv, err := New(Options{
		AuditPath:          logPath,
		PubkeyPath:         pubPath,
		CheckpointDir:      ckptDir,
		AuthToken:          token,
		PolicyPath:         fix.policyPath,
		PolicyPubkeyPath:   fix.pubkeyPath,
		PolicySignKeyPath:  fix.signKeyPath,
		PolicyKeyID:        "soc-policy",
		EnablePolicyEditor: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// Unauthenticated requests to all 4 routes must be 401.
	routes := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/policy/current"},
		{http.MethodPost, "/api/policy/validate"},
		{http.MethodPost, "/api/policy/apply"},
		{http.MethodPost, "/api/policy/revert"},
	}
	for _, rt := range routes {
		rec := doPolicyRequest(t, h, rt.method, rt.path, "", nil)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s without auth = %d, want 401", rt.method, rt.path, rec.Code)
		}
		assertNoPrivateKeyLeak(t, rec.Body.String(), fix)
	}

	// Wrong HTTP methods must be rejected with 405.
	wrongMethods := []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/api/policy/current"},
		{http.MethodGet, "/api/policy/validate"},
		{http.MethodGet, "/api/policy/apply"},
		{http.MethodGet, "/api/policy/revert"},
	}
	for _, rt := range wrongMethods {
		rec := doPolicyRequest(t, h, rt.method, rt.path, token, nil)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s %s = %d, want 405", rt.method, rt.path, rec.Code)
		}
	}
}

func TestPolicyEditorInvalidConfigFailsClosed(t *testing.T) {
	_, logPath, pubPath, ckptDir := fixtureLog(t, 1)
	fix := setupPolicyFixtures(t, true)

	badSignKey := filepath.Join(t.TempDir(), "bad.key")
	if err := os.WriteFile(badSignKey, []byte("not-base64!!!"), 0o600); err != nil {
		t.Fatal(err)
	}
	oversizedKey := filepath.Join(t.TempDir(), "huge.key")
	if err := os.WriteFile(oversizedKey, bytes.Repeat([]byte("A"), policySignKeyMaxBytes+10), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		opts Options
	}{
		{
			name: "missing policy path",
			opts: Options{
				AuditPath: logPath, PubkeyPath: pubPath, CheckpointDir: ckptDir,
				EnablePolicyEditor: true, PolicySignKeyPath: fix.signKeyPath,
			},
		},
		{
			name: "missing sign key path",
			opts: Options{
				AuditPath: logPath, PubkeyPath: pubPath, CheckpointDir: ckptDir,
				EnablePolicyEditor: true, PolicyPath: fix.policyPath,
			},
		},
		{
			name: "nonexistent sign key",
			opts: Options{
				AuditPath: logPath, PubkeyPath: pubPath, CheckpointDir: ckptDir,
				EnablePolicyEditor: true, PolicyPath: fix.policyPath,
				PolicySignKeyPath: filepath.Join(t.TempDir(), "missing.key"),
			},
		},
		{
			name: "invalid sign key content",
			opts: Options{
				AuditPath: logPath, PubkeyPath: pubPath, CheckpointDir: ckptDir,
				EnablePolicyEditor: true, PolicyPath: fix.policyPath,
				PolicySignKeyPath: badSignKey,
			},
		},
		{
			name: "oversized sign key",
			opts: Options{
				AuditPath: logPath, PubkeyPath: pubPath, CheckpointDir: ckptDir,
				EnablePolicyEditor: true, PolicyPath: fix.policyPath,
				PolicySignKeyPath: oversizedKey,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := New(tc.opts); err == nil {
				t.Fatalf("New succeeded for %s, expected error", tc.name)
			}
		})
	}
}

func TestPolicyEditorReadOnlyMode(t *testing.T) {
	_, logPath, pubPath, ckptDir := fixtureLog(t, 1)
	fix := setupPolicyFixtures(t, false)

	// No --policy configured at all.
	srvNoPolicy, err := New(Options{
		AuditPath:     logPath,
		PubkeyPath:    pubPath,
		CheckpointDir: ckptDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := doPolicyRequest(t, srvNoPolicy.Handler(), http.MethodGet, "/api/policy/current", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/policy/current without policy = %d", rec.Code)
	}
	var curEmpty policyCurrentResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &curEmpty); err != nil {
		t.Fatal(err)
	}
	if curEmpty.Loaded || curEmpty.Editable || !strings.Contains(curEmpty.Detail, "--policy") {
		t.Fatalf("unexpected empty policy current response: %+v", curEmpty)
	}

	// Read-only with --policy set (EnablePolicyEditor: false).
	srv, err := New(Options{
		AuditPath:          logPath,
		PubkeyPath:         pubPath,
		CheckpointDir:      ckptDir,
		PolicyPath:         fix.policyPath,
		EnablePolicyEditor: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	rec = doPolicyRequest(t, h, http.MethodGet, "/api/policy/current", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/policy/current = %d: %s", rec.Code, rec.Body.String())
	}
	var cur policyCurrentResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &cur); err != nil {
		t.Fatal(err)
	}
	if !cur.Loaded || cur.Editable || cur.Signed || cur.Verified || cur.BundleVersion != 1 {
		t.Fatalf("unexpected read-only current response: %+v", cur)
	}

	// Validate still works in read-only mode.
	narrowed := strings.Replace(string(fix.acmeYAML), "max_num: 2000", "max_num: 250", 1)
	rec = doPolicyRequest(t, h, http.MethodPost, "/api/policy/validate", "", policyValidateRequest{
		YAML:            narrowed,
		AutoBumpVersion: true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/policy/validate = %d: %s", rec.Code, rec.Body.String())
	}
	var val policyValidateResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &val); err != nil {
		t.Fatal(err)
	}
	if !val.Valid || val.PrivilegeChange != policy.PrivilegeNarrowed || val.NewVersion != 2 {
		t.Fatalf("unexpected validate response in read-only mode: %+v", val)
	}

	// Apply and revert return 403 in read-only mode.
	rec = doPolicyRequest(t, h, http.MethodPost, "/api/policy/apply", "", policyApplyRequest{
		YAML:            narrowed,
		AutoBumpVersion: true,
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST /api/policy/apply in read-only mode = %d, want 403", rec.Code)
	}
	rec = doPolicyRequest(t, h, http.MethodPost, "/api/policy/revert", "", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST /api/policy/revert in read-only mode = %d, want 403", rec.Code)
	}

	// Catalog reflects policy_editor_enabled: false.
	rec = doPolicyRequest(t, h, http.MethodGet, "/api/catalog", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/catalog = %d", rec.Code)
	}
	var cat CatalogResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &cat); err != nil {
		t.Fatal(err)
	}
	if cat.Connectors.PolicyEditorEnabled {
		t.Fatalf("expected policy_editor_enabled=false, got true")
	}
}

func TestPolicyEditorFullE2EWithBrokerStore(t *testing.T) {
	_, logPath, pubPath, ckptDir := fixtureLog(t, 1)
	fix := setupPolicyFixtures(t, true)
	const token = "studio-e2e-token"

	store, initRec, err := policy.NewStore(policy.StoreConfig{
		Path:       fix.policyPath,
		PubkeyPath: fix.pubkeyPath,
	})
	if err != nil {
		t.Fatalf("policy.NewStore initial load: %v", err)
	}
	if initRec.NewVersion != 1 {
		t.Fatalf("initial store version = %d, want 1", initRec.NewVersion)
	}

	srv, err := New(Options{
		AuditPath:          logPath,
		PubkeyPath:         pubPath,
		CheckpointDir:      ckptDir,
		AuthToken:          token,
		PolicyPath:         fix.policyPath,
		PolicyPubkeyPath:   fix.pubkeyPath,
		PolicySignKeyPath:  fix.signKeyPath,
		PolicyKeyID:        "soc-policy",
		EnablePolicyEditor: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// 1. Catalog reports policy_editor_enabled: true.
	rec := doPolicyRequest(t, h, http.MethodGet, "/api/catalog", token, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/catalog = %d: %s", rec.Code, rec.Body.String())
	}
	var cat CatalogResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &cat); err != nil {
		t.Fatal(err)
	}
	if !cat.Connectors.PolicyConfigured || !cat.Connectors.PolicyEditorEnabled || cat.BundleVersion != 1 {
		t.Fatalf("unexpected catalog: %+v", cat.Connectors)
	}

	// 2. GET /api/policy/current returns verified DSSE bundle with editable: true.
	rec = doPolicyRequest(t, h, http.MethodGet, "/api/policy/current", token, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/policy/current = %d: %s", rec.Code, rec.Body.String())
	}
	assertNoPrivateKeyLeak(t, rec.Body.String(), fix)
	var cur policyCurrentResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &cur); err != nil {
		t.Fatal(err)
	}
	if !cur.Loaded || !cur.Editable || !cur.Signed || !cur.Verified {
		t.Fatalf("current flags mismatch: %+v", cur)
	}
	if cur.SignerKeyID != "soc-policy" || cur.KeyID != "soc-policy" || cur.BundleVersion != 1 {
		t.Fatalf("current metadata mismatch: %+v", cur)
	}
	if cur.CanRevert || cur.PreviousVersion != 0 || cur.YAML != string(fix.acmeYAML) {
		t.Fatalf("current revert/yaml mismatch: can_revert=%v prev=%d", cur.CanRevert, cur.PreviousVersion)
	}

	// Revert before any apply returns 409.
	rec = doPolicyRequest(t, h, http.MethodPost, "/api/policy/revert", token, nil)
	if rec.Code != http.StatusConflict {
		t.Fatalf("POST /api/policy/revert with no history = %d, want 409", rec.Code)
	}

	// 3. Validate narrowed rule (support.arg.refund_hard_cap: 2000 -> 250).
	narrowedYAML := strings.Replace(string(fix.acmeYAML), "max_num: 2000", "max_num: 250", 1)
	if narrowedYAML == string(fix.acmeYAML) {
		t.Fatal("failed to locate max_num: 2000 in policy/acme.yaml")
	}
	rec = doPolicyRequest(t, h, http.MethodPost, "/api/policy/validate", token, policyValidateRequest{
		YAML:            narrowedYAML,
		AutoBumpVersion: true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/policy/validate = %d: %s", rec.Code, rec.Body.String())
	}
	assertNoPrivateKeyLeak(t, rec.Body.String(), fix)
	var val policyValidateResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &val); err != nil {
		t.Fatal(err)
	}
	if !val.Valid || len(val.Errors) != 0 {
		t.Fatalf("expected valid=true, got valid=%v errors=%v", val.Valid, val.Errors)
	}
	if val.PrivilegeChange != policy.PrivilegeNarrowed {
		t.Fatalf("privilege_change = %q, want %q", val.PrivilegeChange, policy.PrivilegeNarrowed)
	}
	if val.OldVersion != 1 || val.NewVersion != 2 || val.StaleVersion {
		t.Fatalf("version mismatch: %+v", val)
	}
	if val.DiffAdded == 0 || val.DiffRemoved == 0 || len(val.DiffPreview) == 0 {
		t.Fatalf("expected non-empty diff: added=%d removed=%d preview=%v", val.DiffAdded, val.DiffRemoved, val.DiffPreview)
	}
	if !strings.Contains(strings.Join(val.DiffPreview, "\n"), "-             max_num: 2000") ||
		!strings.Contains(strings.Join(val.DiffPreview, "\n"), "+             max_num: 250") {
		t.Fatalf("diff_preview missing refund_hard_cap change: %v", val.DiffPreview)
	}
	if val.BumpedYAML == "" || !strings.Contains(val.BumpedYAML, "bundle_version: 2") {
		t.Fatalf("expected bumped_yaml with bundle_version: 2")
	}

	// 4. Validate invalid YAML and L01 lint failure.
	rec = doPolicyRequest(t, h, http.MethodPost, "/api/policy/validate", token, policyValidateRequest{
		YAML: "not: [valid: yaml",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("validate malformed YAML status = %d", rec.Code)
	}
	var badVal policyValidateResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &badVal); err != nil {
		t.Fatal(err)
	}
	if badVal.Valid || len(badVal.Errors) == 0 {
		t.Fatalf("expected valid=false with errors for malformed YAML: %+v", badVal)
	}

	lintBrokenYAML := strings.Replace(narrowedYAML, "default_action: BLOCK", "default_action: ALLOW", 1)
	rec = doPolicyRequest(t, h, http.MethodPost, "/api/policy/validate", token, policyValidateRequest{
		YAML:            lintBrokenYAML,
		AutoBumpVersion: true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("validate lint-broken YAML status = %d", rec.Code)
	}
	var lintVal policyValidateResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &lintVal); err != nil {
		t.Fatal(err)
	}
	if lintVal.Valid || len(lintVal.Errors) == 0 || !strings.Contains(strings.Join(lintVal.Errors, "\n"), "L01") {
		t.Fatalf("expected L01 error, got %+v", lintVal)
	}

	// 5. Apply with auto_bump_version: false and stale version returns 409 and does not mutate disk.
	beforeApplyBytes, err := os.ReadFile(fix.policyPath)
	if err != nil {
		t.Fatal(err)
	}
	rec = doPolicyRequest(t, h, http.MethodPost, "/api/policy/apply", token, policyApplyRequest{
		YAML:            narrowedYAML,
		AutoBumpVersion: false,
		Operator:        "alice",
	})
	if rec.Code != http.StatusConflict {
		t.Fatalf("stale apply = %d, want 409: %s", rec.Code, rec.Body.String())
	}
	afterStaleBytes, err := os.ReadFile(fix.policyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeApplyBytes, afterStaleBytes) {
		t.Fatal("stale apply mutated policy file on disk")
	}

	// Apply with lint error returns 422 and does not mutate disk.
	rec = doPolicyRequest(t, h, http.MethodPost, "/api/policy/apply", token, policyApplyRequest{
		YAML:            lintBrokenYAML,
		AutoBumpVersion: true,
		Operator:        "alice",
	})
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("lint-broken apply = %d, want 422: %s", rec.Code, rec.Body.String())
	}
	afterBrokenBytes, err := os.ReadFile(fix.policyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeApplyBytes, afterBrokenBytes) {
		t.Fatal("invalid apply mutated policy file on disk")
	}

	// 6. Apply narrowed rule -> 200, DSSE JSON verified by policy.Store.Reload(policy.TriggerPoll).
	rec = doPolicyRequest(t, h, http.MethodPost, "/api/policy/apply", token, policyApplyRequest{
		YAML:            narrowedYAML,
		AutoBumpVersion: true,
		Operator:        "alice",
		Reason:          "narrow refund hard cap",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/policy/apply = %d: %s", rec.Code, rec.Body.String())
	}
	assertNoPrivateKeyLeak(t, rec.Body.String(), fix)
	var applied policyApplyResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &applied); err != nil {
		t.Fatal(err)
	}
	if !applied.Applied || applied.OldVersion != 1 || applied.NewVersion != 2 {
		t.Fatalf("unexpected apply response: %+v", applied)
	}
	if applied.SignerKeyID != "soc-policy" || applied.PrivilegeChange != policy.PrivilegeNarrowed {
		t.Fatalf("unexpected apply metadata: %+v", applied)
	}
	if !applied.CanRevert || applied.PreviousVersion != 1 || applied.Operator != "alice" {
		t.Fatalf("unexpected apply revert/operator: %+v", applied)
	}
	if applied.PrivilegeDiff == nil || applied.DiffPreview == nil || len(applied.DiffPreview) == 0 {
		t.Fatalf("expected non-nil slices and non-empty diff preview: %+v", applied)
	}
	fi, err := os.Stat(fix.policyPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o644 {
		t.Fatalf("written policy mode = %o, want 0644", fi.Mode().Perm())
	}

	// Broker policy.Store reloads the newly written DSSE bundle.
	reloadRec, err := store.Reload(policy.TriggerPoll)
	if err != nil {
		t.Fatalf("policy.Store.Reload after apply failed: %v", err)
	}
	if reloadRec.OldVersion != 1 || reloadRec.NewVersion != 2 || reloadRec.PrivilegeChange != policy.PrivilegeNarrowed {
		t.Fatalf("unexpected Store reload record after apply: %+v", reloadRec)
	}

	// Catalog cache was invalidated by apply and reflects version 2.
	rec = doPolicyRequest(t, h, http.MethodGet, "/api/catalog", token, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/catalog after apply = %d", rec.Code)
	}
	var catAfter policyCurrentResponse // reuse check on catalog below
	_ = catAfter
	var cat2 CatalogResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &cat2); err != nil {
		t.Fatal(err)
	}
	if cat2.BundleVersion != 2 {
		t.Fatalf("catalog bundle_version after apply = %d, want 2", cat2.BundleVersion)
	}

	// 7. POST /api/policy/revert -> 200, restores original rule at version 3 (old+2).
	rec = doPolicyRequest(t, h, http.MethodPost, "/api/policy/revert", token, policyRevertRequest{
		Operator: "bob",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/policy/revert = %d: %s", rec.Code, rec.Body.String())
	}
	assertNoPrivateKeyLeak(t, rec.Body.String(), fix)
	var reverted policyApplyResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &reverted); err != nil {
		t.Fatal(err)
	}
	if !reverted.Applied || reverted.OldVersion != 2 || reverted.NewVersion != 3 {
		t.Fatalf("unexpected revert response: %+v", reverted)
	}
	if reverted.PrivilegeChange != policy.PrivilegeExpanded || len(reverted.PrivilegeDiff) == 0 {
		t.Fatalf("expected expanded privilege diff on revert, got %+v", reverted)
	}
	if !reverted.CanRevert || reverted.PreviousVersion != 2 || reverted.Operator != "bob" {
		t.Fatalf("unexpected revert metadata: %+v", reverted)
	}
	if !strings.Contains(reverted.YAML, "max_num: 2000") {
		t.Fatalf("reverted YAML did not restore max_num: 2000")
	}

	// Broker policy.Store reloads reverted v3 and reports PrivilegeExpanded.
	reloadRec2, err := store.Reload(policy.TriggerPoll)
	if err != nil {
		t.Fatalf("policy.Store.Reload after revert failed: %v", err)
	}
	if reloadRec2.OldVersion != 2 || reloadRec2.NewVersion != 3 || reloadRec2.PrivilegeChange != policy.PrivilegeExpanded {
		t.Fatalf("unexpected Store reload record after revert: %+v", reloadRec2)
	}

	// Current reflects v3.
	rec = doPolicyRequest(t, h, http.MethodGet, "/api/policy/current", token, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/policy/current after revert = %d", rec.Code)
	}
	assertNoPrivateKeyLeak(t, rec.Body.String(), fix)
	var cur3 policyCurrentResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &cur3); err != nil {
		t.Fatal(err)
	}
	if cur3.BundleVersion != 3 || !cur3.Verified || !strings.Contains(cur3.YAML, "max_num: 2000") {
		t.Fatalf("unexpected current after revert: %+v", cur3)
	}
}

func TestPolicyApplySelfVerifyFailsClosedOnKeyMismatch(t *testing.T) {
	_, logPath, pubPath, ckptDir := fixtureLog(t, 1)
	fix := setupPolicyFixtures(t, true)

	// Overwrite keyring with an unrelated public key so self-verification fails.
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherKr, err := policy.MarshalKeyring(map[string]ed25519.PublicKey{"soc-policy": otherPub})
	if err != nil {
		t.Fatal(err)
	}
	// First construct server using valid keyring, or even at apply time swap keyring.
	srv, err := New(Options{
		AuditPath:          logPath,
		PubkeyPath:         pubPath,
		CheckpointDir:      ckptDir,
		PolicyPath:         fix.policyPath,
		PolicyPubkeyPath:   fix.pubkeyPath,
		PolicySignKeyPath:  fix.signKeyPath,
		PolicyKeyID:        "soc-policy",
		EnablePolicyEditor: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Write unsigned initial policy so readActiveLocked doesn't fail before sign/self-verify,
	// while PolicyPubkeyPath holds a mismatched key.
	rawPath := filepath.Join(t.TempDir(), "raw.yaml")
	if err := os.WriteFile(rawPath, fix.acmeYAML, 0o644); err != nil {
		t.Fatal(err)
	}
	mismatchPub := filepath.Join(t.TempDir(), "mismatch.pub.json")
	if err := os.WriteFile(mismatchPub, otherKr, 0o644); err != nil {
		t.Fatal(err)
	}
	srv.policyEd.policyPath = rawPath
	srv.policyEd.pubkeyPath = mismatchPub

	narrowed := strings.Replace(string(fix.acmeYAML), "max_num: 2000", "max_num: 250", 1)
	rec := doPolicyRequest(t, srv.Handler(), http.MethodPost, "/api/policy/apply", "", policyApplyRequest{
		YAML:            narrowed,
		AutoBumpVersion: true,
	})
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("apply with mismatched keyring = %d, want 500: %s", rec.Code, rec.Body.String())
	}
	onDisk, err := os.ReadFile(rawPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(onDisk, fix.acmeYAML) {
		t.Fatal("failed self-verify modified policy file on disk")
	}
}

func TestPolicyCurrentDSSEWithoutKeyring(t *testing.T) {
	_, logPath, pubPath, ckptDir := fixtureLog(t, 1)
	fix := setupPolicyFixtures(t, true)

	srv, err := New(Options{
		AuditPath:     logPath,
		PubkeyPath:    pubPath,
		CheckpointDir: ckptDir,
		PolicyPath:    fix.policyPath,
		// No PolicyPubkeyPath and EnablePolicyEditor: false -> signed=true, verified=false.
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := doPolicyRequest(t, srv.Handler(), http.MethodGet, "/api/policy/current", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/policy/current = %d", rec.Code)
	}
	var cur policyCurrentResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &cur); err != nil {
		t.Fatal(err)
	}
	if !cur.Loaded || !cur.Signed || cur.Verified || cur.SignerKeyID != "soc-policy" || cur.Editable {
		t.Fatalf("unexpected DSSE-without-keyring state: %+v", cur)
	}
}

func TestBumpBundleVersionYAML(t *testing.T) {
	src := []byte("schema_version: 1\n  bundle_version: 12   # keep trailing comment\ndescription: |\n  bundle_version: 99\n")
	out, ok := bumpBundleVersionYAML(src, 13)
	if !ok {
		t.Fatal("bumpBundleVersionYAML returned false")
	}
	want := "schema_version: 1\n  bundle_version: 13   # keep trailing comment\ndescription: |\n  bundle_version: 99\n"
	if string(out) != want {
		t.Fatalf("got:\n%s\nwant:\n%s", string(out), want)
	}
	if _, ok := bumpBundleVersionYAML([]byte("schema_version: 1\n"), 2); ok {
		t.Fatal("expected false when bundle_version line is absent")
	}
}

func TestComputeLineDiffDeterministicAndCapped(t *testing.T) {
	oldDoc := []byte("a\nb\nc\nd\ne\n")
	newDoc := []byte("a\nb2\nc\nd\ne\nf\n")
	added, removed, preview := computeLineDiff(oldDoc, newDoc, 20)
	if added != 2 || removed != 1 {
		t.Fatalf("added=%d removed=%d, want 2/1; preview=%v", added, removed, preview)
	}
	joined := strings.Join(preview, "\n")
	if !strings.Contains(joined, "@@ line 2 @@") || !strings.Contains(joined, "- b") || !strings.Contains(joined, "+ b2") || !strings.Contains(joined, "+ f") {
		t.Fatalf("unexpected diff preview:\n%s", joined)
	}

	// Identical inputs yield zero diff and non-nil empty preview.
	added, removed, preview = computeLineDiff(oldDoc, oldDoc, 20)
	if added != 0 || removed != 0 || preview == nil || len(preview) != 0 {
		t.Fatalf("identical diff = added:%d removed:%d preview:%#v", added, removed, preview)
	}

	// maxLines cap is enforced while total counts remain exact.
	added, removed, preview = computeLineDiff([]byte("1\n2\n3\n4\n5\n"), []byte("a\nb\nc\nd\ne\n"), 3)
	if added != 5 || removed != 5 || len(preview) > 3 {
		t.Fatalf("capped diff = added:%d removed:%d len(preview):%d", added, removed, len(preview))
	}

	// Verify Myers and DP LCS agree on edit counts across multi-hunk cases.
	a := []string{"h1", "x", "h2", "y1", "y2", "h3", "z"}
	b := []string{"h1", "x2", "h2", "y1", "y3", "y4", "h3"}
	myersOps, ok := myersDiffLines(a, b, 0, maxMyersDiffD)
	if !ok {
		t.Fatal("myersDiffLines returned false")
	}
	dpOps := dpLCSDiffLines(a, b, 0)
	countOps := func(ops []diffOp) (ins, del int) {
		for _, op := range ops {
			switch op.kind {
			case diffInsert:
				ins++
			case diffDelete:
				del++
			}
		}
		return ins, del
	}
	mi, md := countOps(myersOps)
	di, dd := countOps(dpOps)
	if mi != di || md != dd {
		t.Fatalf("myers (%d ins, %d del) != dp (%d ins, %d del)", mi, md, di, dd)
	}
}

func TestStorePolicySummaryRejectsFailedReloadAndPreservesPrivilegeDiff(t *testing.T) {
	s := newStore()
	s.add(audit.Record{
		Seq:    1,
		TS:     time.Now().UTC().Format(time.RFC3339),
		TimeMS: time.Now().UnixMilli(),
		Kind:   string(core.KindPolicyReload),
		Policy: audit.PolicyRef{BundleVersion: 2, BundleDigest: strings.Repeat("a", 64)},
		PolicyReload: &audit.PolicyReloadRef{
			OldVersion:      1,
			NewVersion:      2,
			OldDigest:       strings.Repeat("0", 64),
			NewDigest:       strings.Repeat("a", 64),
			Trigger:         "poll",
			PrivilegeChange: "expanded",
			PrivilegeDiff:   []string{"agent support allow_tools added: crm_refund_issue"},
		},
	})
	s.add(audit.Record{
		Seq:    2,
		TS:     time.Now().UTC().Format(time.RFC3339),
		TimeMS: time.Now().UnixMilli(),
		Kind:   string(core.KindPolicyReload),
		Policy: audit.PolicyRef{BundleVersion: 9, BundleDigest: strings.Repeat("f", 64)},
		PolicyReload: &audit.PolicyReloadRef{
			OldVersion:      2,
			NewVersion:      9,
			OldDigest:       strings.Repeat("a", 64),
			NewDigest:       strings.Repeat("f", 64),
			Trigger:         "poll",
			PrivilegeChange: "unchanged",
			Error:           "signature invalid",
		},
	})

	sum := s.summary(IntegrityStatus{}, LatencyStatus{})
	if sum.Policy.Version != 2 || sum.Policy.Digest != strings.Repeat("a", 64) {
		t.Fatalf("policy summary version/digest = %d/%s, want 2/aaaa...", sum.Policy.Version, sum.Policy.Digest)
	}
	if len(sum.Policy.History) != 2 {
		t.Fatalf("policy history len = %d, want 2", len(sum.Policy.History))
	}
	// History is newest-first.
	if sum.Policy.History[0].Error != "signature invalid" || sum.Policy.History[0].NewVersion != 9 {
		t.Fatalf("newest reload item = %+v", sum.Policy.History[0])
	}
	if len(sum.Policy.History[1].PrivilegeDiff) != 1 || sum.Policy.History[1].PrivilegeDiff[0] != "agent support allow_tools added: crm_refund_issue" {
		t.Fatalf("accepted reload privilege_diff missing: %+v", sum.Policy.History[1])
	}
}
