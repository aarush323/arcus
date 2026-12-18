package soc

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/osamingo/checkdigit"
)

func TestHandleDLPRedact(t *testing.T) {
	_, logPath, pubPath, ckptDir := fixtureLog(t, 1)
	srv := startFixtureServer(t, logPath, pubPath, ckptDir)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	d, err := checkdigit.NewVerhoeff().Generate("23456789012")
	if err != nil {
		t.Fatal(err)
	}
	validAadhaar := "23456789012" + string(rune('0'+d))
	validToken := "ghp_" + strings.Repeat("a1B2c3D4e5", 3) + "f6G7h8"

	payload := map[string]string{
		"path": "$.body",
		"text": "Onboard Priya: Aadhaar " + validAadhaar + ", PAN ABCPD1234E, phone +91 98765 43210, email priya.sharma@example.org, token " + validToken,
	}
	raw, _ := json.Marshal(payload)
	resp, err := http.Post(ts.URL+"/api/dlp/redact", "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var got dlpRedactResponse
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	t.Logf("validAadhaar=%s redacted=%q entities=%v latency=%dus", validAadhaar, got.Redacted, got.Entities, got.LatencyUS)
	if got.HitCount < 5 {
		t.Fatalf("hit_count = %d, want >= 5 (resp=%+v)", got.HitCount, got)
	}
	for _, secret := range []string{validAadhaar, "ABCPD1234E", "+91 98765 43210", "priya.sharma@example.org", validToken} {
		if strings.Contains(got.Redacted, secret) {
			t.Fatalf("redacted output leaked %q: %q", secret, got.Redacted)
		}
	}
	for _, wantTag := range []string{"[REDACTED:IN_AADHAAR]", "[REDACTED:IN_PAN]", "[REDACTED:PHONE_NUMBER]", "[REDACTED:EMAIL_ADDRESS]", "[REDACTED:SECRET:"} {
		if !strings.Contains(got.Redacted, wantTag) {
			t.Fatalf("redacted output missing %q: %q", wantTag, got.Redacted)
		}
	}
	if got.MaxClass != "Restricted" {
		t.Fatalf("max_class = %q, want Restricted", got.MaxClass)
	}
}
