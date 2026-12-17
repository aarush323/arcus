package soc

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aarush323/zscalerthon/internal/gateway"
)

func TestCatalogAndGrafanaAndPNGAsset(t *testing.T) {
	_, logPath, pubPath, ckptDir := fixtureLog(t, 2)
	policyFile := filepath.Join("..", "policy", "acme.yaml")

	srv, err := New(Options{
		AuditPath:      logPath,
		PubkeyPath:     pubPath,
		CheckpointDir:  ckptDir,
		PolicyPath:     policyFile,
		EnableApprover: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// GET /api/catalog parses real policy/acme.yaml cleanly.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/catalog", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/catalog = %d: %s", rec.Code, rec.Body.String())
	}
	var cat CatalogResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &cat); err != nil {
		t.Fatalf("decode catalog: %v", err)
	}
	if !cat.Loaded || len(cat.Agents) != 5 || len(cat.Tools) < 20 {
		t.Fatalf("unexpected catalog: loaded=%v agents=%d tools=%d", cat.Loaded, len(cat.Agents), len(cat.Tools))
	}
	foundFE := 0
	for _, tl := range cat.Tools {
		if tl.Name == "payment_transfer" || tl.Name == "vendor_bank_update" {
			if !tl.FourEyes {
				t.Errorf("expected %s to be marked four_eyes=true", tl.Name)
			}
			foundFE++
		}
	}
	if foundFE != 2 {
		t.Errorf("expected both AcmeSim four-eyes tools, found %d", foundFE)
	}

	// DSSE-wrapped envelope decodes identically.
	rawYAML, err := os.ReadFile(policyFile)
	if err != nil {
		t.Fatal(err)
	}
	dssePath := filepath.Join(t.TempDir(), "acme.dsse")
	envBytes, _ := json.Marshal(map[string]any{
		"payloadType": "application/vnd.arcus.policy+yaml",
		"payload":     base64.StdEncoding.EncodeToString(rawYAML),
	})
	if err := os.WriteFile(dssePath, envBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	dsseCat := newCatalogCache(dssePath, DefaultFourEyesTools).snapshot(ConnectorStatus{})
	if !dsseCat.Loaded || len(dsseCat.Agents) != 5 {
		t.Fatalf("DSSE catalog failed to load: %+v", dsseCat)
	}

	// GET /api/grafana-dashboard serves importable JSON.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/grafana-dashboard", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "zt_stage_duration_seconds_bucket") {
		t.Fatalf("GET /api/grafana-dashboard = %d", rec.Code)
	}

	// Embedded AWS latency PNG asset is served cleanly.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/assets/aws-latency-concurrency.png", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "image/png" {
		t.Fatalf("GET /assets/aws-latency-concurrency.png = %d ct=%q", rec.Code, rec.Header().Get("Content-Type"))
	}

	// Four-eyes defaults include AcmeSim tools as well as Sentinel tools.
	for _, tool := range []string{"create_payment", "update_vendor_bank", "payment_transfer", "vendor_bank_update"} {
		if got := srv.approvals.requiredApprovers(gateway.ApprovalRequest{Tool: tool}); got != 2 {
			t.Errorf("requiredApprovers(%s) = %d, want 2", tool, got)
		}
	}
}
