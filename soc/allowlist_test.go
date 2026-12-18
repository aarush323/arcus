package soc

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/aarush323/zscalerthon/internal/audit"
	"github.com/aarush323/zscalerthon/internal/core"
)

// allowedJSONKeys is the complete, explicit output contract of the dashboard.
// If a field is added to a view type it must be added here on purpose.
var allowedJSONKeys = map[string]bool{
	// shared / feed
	"seq": true, "ts": true, "kind": true, "event_type": true, "agent": true,
	"tool": true, "decision": true, "outcome": true, "response_action": true,
	"top_signal": true, "risk_milli": true, "trust_before_milli": true,
	"trust_milli": true, "signal_count": true, "quarantined": true,
	// detail
	"latency_us": true, "fail_mode": true, "result_sha256": true,
	"quarantine_sha256": true, "taint_labels": true, "explanation": true,
	"signals": true, "policy": true, "policy_reload": true, "step_up": true, "step_up_outcome": true,
	"stage_us": true,
	// chain proof, redaction steps & agent response
	"chain_proof": true, "record_sha256": true, "prev_record_sha256": true,
	"args_digest_sha256": true, "result_digest_sha256": true, "quarantine_digest_sha256": true,
	"tool_pin_sha256": true, "policy_bundle_digest": true, "mcp_method": true,
	"upstream_is_error": true, "scheme": true,
	"redaction_steps": true, "field_path": true, "shape": true, "entities": true,
	"action": true, "redacted_value": true,
	"agent_response": true, "delivery": true, "upstream_called": true,
	"redaction_applied": true, "result_preview": true, "wire_json": true,
	// tool / signal / explanation / policy views
	"name": true, "effect": true, "resource_class": true, "resource_uri": true,
	"server":   true, // multi-MCP upstream label from tool.server, never an upstream URL or credential
	"def_hash": true, "args_shape": true, "args_preview": true, "redacted_entities": true,
	"id": true, "detector": true,
	"stage": true, "score_milli": true, "owasp": true, "atlas": true,
	"evidence_summary": true, "field_paths": true, "summary": true,
	"remediation": true, "template_id": true, "bundle_version": true,
	"bundle_digest": true, "matched_rules": true, "old_version": true,
	"new_version": true, "old_digest": true, "new_digest": true,
	"trigger": true, "duration_us": true, "privilege_change": true,
	"privilege_diff": true, "error": true, "approver_kind": true,
	"frame": true, "identity": true, "protocol": true, "schema": true,
	"req_detect": true, "decide": true,
	"upstream": true, "resp_detect": true,
	// outcome mix
	"allow": true, "monitor": true, "block": true,
	"info": true, "label": true, "agents": true, "total": true,
	// trust / threat grid
	"before": true, "after": true, "moved": true, "series": true, "bands": true,
	"families": true, "counts": true, "high": true, "normal": true, "low": true,
	// policy panel
	"version": true, "digest": true, "last_reload_ts": true,
	"last_reload_us": true, "history": true,
	// quarantine
	"sha256": true, "reason": true,
	// integrity
	"status": true, "verified_seq": true, "head_seq": true,
	"records_checked": true, "checkpoints_verified": true,
	"latest_checkpoint_seq": true, "latest_signer": true, "latest_witness": true,
	"witness_cosigned": true, "unmatched_dispatches": true, "anchor_verified": true, "classes": true,
	"detail": true, "checked_at": true,
	// latency
	"audit_window": true, "available": true, "source": true, "stages": true, "p50_us": true, "p99_us": true,
	// summary
	"generated_at": true, "record_count": true, "feed": true, "windows": true,
	"trust": true, "threat_map": true, "integrity": true, "latency": true,
	"quarantine": true,
}

func TestViewTypesOnlyExposeAllowedFields(t *testing.T) {
	visited := make(map[reflect.Type]bool)
	var walk func(reflect.Type)
	walk = func(typ reflect.Type) {
		for typ.Kind() == reflect.Pointer || typ.Kind() == reflect.Slice || typ.Kind() == reflect.Array {
			typ = typ.Elem()
		}
		if typ.Kind() == reflect.Map {
			walk(typ.Elem()) // map keys are agent names and other dynamic labels
			return
		}
		if typ.Kind() != reflect.Struct || visited[typ] {
			return
		}
		visited[typ] = true
		for i := 0; i < typ.NumField(); i++ {
			field := typ.Field(i)
			tag := strings.Split(field.Tag.Get("json"), ",")[0]
			if tag == "" || tag == "-" {
				continue
			}
			if !allowedJSONKeys[tag] {
				t.Errorf("field %s.%s has json key %q outside the allowlist", typ.Name(), field.Name, tag)
			}
			walk(field.Type)
		}
	}
	walk(reflect.TypeOf(Summary{}))
	walk(reflect.TypeOf(RecordDetail{}))
	walk(reflect.TypeOf(Event{}))
}

// TestToolServerIsProjected: the multi-MCP upstream label is projected as tool.server,
// args_preview is DLP-scrubbed so secrets/PII never leak, and args_sha256 is never served.
func TestToolServerIsProjected(t *testing.T) {
	r := audit.Record{
		Seq:       7,
		TS:        "2026-07-28T10:00:00Z",
		Kind:      string(core.KindCallCompleted),
		Principal: audit.PrincipalRef{AgentID: "finance"},
		Decision:  "ALLOW",
		Tool: &audit.ToolRef{
			Name:       "ledger_query",
			Server:     "core",
			ArgsSHA256: strings.Repeat("9", 64),
			ArgsRedacted: map[string]string{
				"$.body":          "Email priya.sharma@acme.in with token ghp_a1B2c3D4e5a1B2c3D4e5a1B2c3D4e5f6G7h8",
				"$.password":      "hunter2-custom-secret",
				"$.api_key":       "acme-internal-custom-key-99",
				"$.authorization": "Bearer eyJhbGciOiJFZERTQSJ9.supersecretpayload",
			},
		},
	}
	ev := projectEvent(r)
	if ev.Tool != "ledger_query" || ev.Server != "core" {
		t.Fatalf("feed event = %+v, want tool/server projected", ev)
	}
	detail := projectRecord(r)
	if detail.Tool == nil || detail.Tool.Name != "ledger_query" || detail.Tool.Server != "core" {
		t.Fatalf("record tool view = %+v, want server projected", detail.Tool)
	}
	if got := detail.Tool.ArgsPreview["$.body"]; !strings.Contains(got, "[REDACTED:EMAIL_ADDRESS]") {
		t.Fatalf("args_preview did not redact email: %q", got)
	}
	if detail.ChainProof == nil || detail.ChainProof.ArgsDigestSHA256 != strings.Repeat("9", 64) {
		t.Fatalf("chain_proof missing args_digest_sha256: %+v", detail.ChainProof)
	}
	for _, body := range []any{ev, detail} {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		for _, forbidden := range []string{
			"priya.sharma@acme.in",
			"ghp_a1B2c3D4e5a1B2c3D4e5a1B2c3D4e5f6G7h8",
			"hunter2-custom-secret",
			"acme-internal-custom-key-99",
			"supersecretpayload",
			"args_sha256",
			"args_redacted",
		} {
			if strings.Contains(string(raw), forbidden) {
				t.Fatalf("projection leaked %q: %s", forbidden, raw)
			}
		}
	}
	if raw, err := json.Marshal(projectEvent(audit.Record{Seq: 8})); err != nil {
		t.Fatal(err)
	} else if strings.Contains(string(raw), `"server"`) {
		t.Fatalf("a record with no upstream label carries the key anyway: %s", raw)
	}
}

// TestAPINeverServesSecrets plants secret-looking keys in a raw log line and
// checks that no handler or SSE frame ever projects them.
func TestAPINeverServesSecrets(t *testing.T) {
	w, logPath, pubPath, ckptDir := fixtureLog(t, 4)
	srv := startFixtureServer(t, logPath, pubPath, ckptDir)
	waitForSeq(t, srv, 4)

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	line := lines[len(lines)-1]
	idx := strings.LastIndex(line, "}")
	if idx < 0 {
		t.Fatal("malformed fixture line")
	}
	planted := line[:idx] + `,"seq":777,"token":"Bearer eyJsecret","raw_arguments":"RAW_ARGUMENT_DO_NOT_SERVE",` +
		`"result_body":"RAW_RESULT_DO_NOT_SERVE","args_redacted":{"body":"AKIA_SUPER_SECRET"},` +
		`"password":"hunter2","ocsf":{"message":"RAW_OCSF_DO_NOT_SERVE"}}` + "\n"
	f, err := os.OpenFile(logPath, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(planted); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	waitForSeq(t, srv, 777)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	events := srv.store.subscribe()
	defer srv.store.unsubscribe(events)

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	var bodies []string
	for _, path := range []string{"/api/summary", "/api/record/777", "/api/record/1", "/"} {
		resp, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s = %d", path, resp.StatusCode)
		}
		bodies = append(bodies, string(body))
	}
	// Append one more record and inspect the SSE projection.
	if _, err := w.Append(ctx, liveInput("ops-agent", 8)); err != nil {
		t.Fatal(err)
	}
	select {
	case ev := <-events:
		b, _ := json.Marshal(ev)
		bodies = append(bodies, string(b))
	case <-ctx.Done():
		t.Fatal("no SSE event received")
	}

	forbiddenKeys := []string{
		`"token"`, `"raw_arguments"`, `"result_body"`, `"args_redacted"`,
		`"password"`, `"ocsf"`, `"trace_id"`, `"span_id"`, `"token_jti"`,
		`"token_kid"`, `"session_id"`, `"decision_id"`, `"prev_hash"`,
		`"artefact_digests"`, `"broker_id"`, `"hash"`, `"args_sha256"`,
	}
	forbiddenValues := []string{
		"eyJsecret", "RAW_ARGUMENT_DO_NOT_SERVE", "RAW_RESULT_DO_NOT_SERVE",
		"AKIA_SUPER_SECRET", "hunter2", "RAW_OCSF_DO_NOT_SERVE",
	}
	for i, body := range bodies {
		// The page deliberately mentions the words "tokens" and "secrets" in
		// its footer; only the API projections are checked for JSON keys.
		if i == 3 {
			for _, v := range forbiddenValues {
				if strings.Contains(body, v) {
					t.Fatalf("page contains planted secret %q", v)
				}
			}
			continue
		}
		for _, key := range forbiddenKeys {
			if strings.Contains(body, key) {
				t.Fatalf("response %d contains forbidden JSON key %s", i, key)
			}
		}
		for _, v := range forbiddenValues {
			if strings.Contains(body, v) {
				t.Fatalf("response %d contains planted secret %q", i, v)
			}
		}
	}
	// Sanity-check that the planted record was actually projected at all.
	if !strings.Contains(bodies[0], `"seq":777`) {
		t.Fatal("planted record missing from summary feed")
	}
}
