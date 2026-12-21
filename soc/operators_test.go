package soc

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func operatorOptions(t *testing.T) Options {
	t.Helper()
	dir := t.TempDir()
	var rows []string
	for id, role := range map[string]string{"alice": "approver", "bob": "approver", "ed": "policy-editor", "v": "viewer"} {
		path := filepath.Join(dir, id)
		if err := os.WriteFile(path, []byte(id+"-token\n"), 0600); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, fmt.Sprintf(`{"id":%q,"role":%q,"token_file":%q}`, id, role, path))
	}
	file := filepath.Join(dir, "operators.json")
	if err := os.WriteFile(file, []byte("["+strings.Join(rows, ",")+"]"), 0600); err != nil {
		t.Fatal(err)
	}
	return Options{AuditPath: "audit", TLSCertPath: "cert", TLSKeyPath: "key", TLSClientCAPath: "ca", OperatorsFile: file, EnableApprover: true}
}

func TestOperatorRoles(t *testing.T) {
	opts := operatorOptions(t)
	fix := setupPolicyFixtures(t, true)
	opts.EnablePolicyEditor = true
	opts.PolicyPath, opts.PolicySignKeyPath, opts.PolicyPubkeyPath = fix.policyPath, fix.signKeyPath, fix.pubkeyPath
	srv, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	for user, role := range map[string]string{"alice": "approver", "ed": "policy-editor", "v": "viewer"} {
		rec := doPolicyRequest(t, h, "GET", "/api/session", user+"-token", nil)
		var session struct {
			Mode, ID, Role          string
			Approvals, PolicyEditor bool
		}
		if json.Unmarshal(rec.Body.Bytes(), &session) != nil || session.Mode != "operators" || session.ID != user || session.Role != role || session.Approvals != (user == "alice") || session.PolicyEditor != (user == "ed") {
			t.Fatalf("%s session %s", user, rec.Body)
		}
		for _, path := range []string{"/api/policy/apply", "/api/policy/%61pply", "/api/policy/revert", "/api/approvals/d/decide", "/api/approvals/d/%64ecide", "/api/approve"} {
			if user == "ed" && strings.Contains(path, "policy") || user == "alice" && strings.Contains(path, "approvals") {
				continue
			}
			if rec := doPolicyRequest(t, h, "POST", path, user+"-token", nil); rec.Code != 403 {
				t.Errorf("%s POST %s = %d", user, path, rec.Code)
			}
		}
	}
	if _, err := srv.approvals.enqueue(approvalRequest("d", "payment", 990, time.Now().Add(time.Minute))); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		user, claim string
		status      int
	}{{"alice", "bob", 202}, {"alice", "mallory", 409}, {"bob", "mallory", 200}} {
		rec := doPolicyRequest(t, h, "POST", "/api/approvals/d/decide", tc.user+"-token", decideRequest{Approved: true, ApproverID: tc.claim})
		if rec.Code != tc.status || (tc.status == 200 && !strings.Contains(rec.Body.String(), "alice+bob")) {
			t.Fatalf("%s vote %d %s", tc.user, rec.Code, rec.Body)
		}
	}
	for _, tc := range []struct {
		path    string
		payload any
	}{
		{"apply", policyApplyRequest{YAML: string(fix.acmeYAML), AutoBumpVersion: true, Operator: "alice"}},
		{"revert", policyRevertRequest{Operator: "alice"}},
	} {
		rec := doPolicyRequest(t, h, "POST", "/api/policy/"+tc.path, "ed-token", tc.payload)
		var result policyApplyResponse
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &result) != nil || result.Operator != "ed" {
			t.Fatalf("%s %d %.160s", tc.path, rec.Code, rec.Body.String())
		}
	}
}

func TestOperatorAuthentication(t *testing.T) {
	srv, err := New(operatorOptions(t))
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	for _, tc := range []struct {
		user, pass string
		code       int
	}{{"", "", 401}, {"alice", "bob-token", 401}, {"alice", "alice-token", 200}} {
		req := httptest.NewRequest("GET", "/api/session", nil)
		if tc.user != "" {
			req.SetBasicAuth(tc.user, tc.pass)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.code {
			t.Errorf("basic %s = %d", tc.user, rec.Code)
		}
	}
	for cn, want := range map[string]int{"client": 403, "broker": 400} {
		req := httptest.NewRequest("POST", "/api/approve", nil)
		req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{Subject: pkix.Name{CommonName: cn}}}}}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Errorf("callback %s = %d", cn, rec.Code)
		}
	}
}

func TestOperatorConfigRejected(t *testing.T) {
	opts := operatorOptions(t)
	for _, change := range []func(*Options){
		func(o *Options) { o.AuthToken = "shared" },
		func(o *Options) { o.AuthTokenPath = "shared" },
		func(o *Options) {
			o.TLSCertPath, o.TLSKeyPath, o.TLSClientCAPath = "", "", ""
			o.EnableApprover = false
		},
		func(o *Options) { o.TLSClientCAPath = "" },
	} {
		invalid := opts
		change(&invalid)
		if _, err := New(invalid); err == nil {
			t.Fatal("accepted invalid operator options")
		}
	}
	file := opts.OperatorsFile
	token := filepath.Join(filepath.Dir(file), "v")
	entry := fmt.Sprintf(`{"id":"v","role":"viewer","token_file":%q}`, token)
	for _, raw := range []string{"[]", "[" + entry + "," + entry + "]", "[" + entry + "," + strings.Replace(entry, `"id":"v"`, `"id":"u"`, 1) + "]", "[" + strings.Replace(entry, "viewer", "admin", 1) + "]", "[" + entry + "]{}"} {
		if err := os.WriteFile(file, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := New(opts); err == nil {
			t.Fatal("accepted bad operators file")
		}
	}
	if err := os.WriteFile(file, []byte("["+entry+"]"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := New(opts); err == nil {
		t.Fatal("accepted public operators file")
	}
}

func TestSessionCapabilities(t *testing.T) {
	for _, mode := range []string{"local", "shared", "operators"} {
		opts := Options{AuditPath: "audit", EnableApprover: true}
		token := ""
		switch mode {
		case "shared":
			token = "shared-secret"
			opts.AuthToken = token
		case "operators":
			opts = operatorOptions(t)
			opts.EnableApprover = false
			token = "alice-token"
		}
		srv, err := New(opts)
		if err != nil {
			t.Fatal(err)
		}
		rec := doPolicyRequest(t, srv.Handler(), "GET", "/api/session", token, nil)
		var session struct {
			Mode, ID, Role          string
			Approvals, PolicyEditor bool
		}
		if json.Unmarshal(rec.Body.Bytes(), &session) != nil || session.Mode != mode || session.Approvals != (mode != "operators") || session.PolicyEditor || (mode != "operators" && (session.ID != "" || session.Role != "")) {
			t.Errorf("%s capabilities %s", mode, rec.Body)
		}
	}
}
