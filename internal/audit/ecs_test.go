package audit

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/aarush323/zscalerthon/internal/core"
)

func ecsTestRecord(t *testing.T, seq int64, prev *Hash) Record {
	t.Helper()
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	in := core.AuditInput{
		Kind:       core.KindCallRefused,
		DecisionID: "dec_ecs_0001",
		Principal: core.Principal{
			AgentID: "finance-agent",
			TokenID: "jti-1",
			KeyID:   "kid-1",
			Scope:   core.Scope{AgentID: "finance-agent", Key: "sess-1"},
		},
		MCPMethod: "tools/call",
		Tool: &core.AuditTool{
			Name:       "create_payment",
			DefHash:    strings.Repeat("a", 64),
			Effect:     core.EffectWrite,
			Class:      core.Restricted,
			ArgsSHA256: strings.Repeat("b", 64),
			ArgsShape:  map[string]string{"amount": "<number>"},
		},
		PolicyVersion: 3,
		PolicyDigest:  strings.Repeat("c", 64),
		Verdict: &core.Verdict{
			Outcome: core.Block,
			Risk:    0.92,
			Rules:   []core.RuleRef{{ID: "step-up-payment", Outcome: core.Block}},
			Operator: core.OperatorExplanation{
				Summary:     "BLOCK on create_payment: restricted resource",
				Remediation: "requires step-up approval",
				TemplateID:  "tpl_stepup",
			},
		},
		Outcome:       core.OutcomeRefused,
		TrustBefore:   0.8,
		TrustAfter:    0.6,
		QuarantineSHA: strings.Repeat("d", 64),
		LatencyUS:     4200,
		Signals: []core.Signal{
			{
				ID:       "exfil.secret",
				Family:   core.FamilyExfiltration,
				Rule:     "dlp_v1",
				Score:    0.91,
				Taxonomy: []string{"ASI03", "AML.T0048"},
				Note:     "matched secret pattern",
			},
		},
	}
	rec, err := BuildRecord(in, seq, prev, now, "broker-ecs-test", "1.2.3", false)
	if err != nil {
		t.Fatal(err)
	}
	h, err := ParseHash(strings.Repeat("e", 64))
	if err != nil {
		t.Fatal(err)
	}
	rec.Hash = h
	return rec
}

func TestExportECSDocumentShape(t *testing.T) {
	rec := ecsTestRecord(t, 7, nil)

	// ExportECS must be a pure projection: the record (and therefore its canonical
	// bytes and hash) is byte-identical before and after the export.
	before, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	doc := ExportECS(rec)
	after, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("ExportECS mutated the Record")
	}

	if got := doc["@timestamp"]; got != rec.TS {
		t.Fatalf("@timestamp = %v, want %q", got, rec.TS)
	}
	ecsMeta, ok := doc["ecs"].(map[string]any)
	if !ok || ecsMeta["version"] != "8.11.0" {
		t.Fatalf("ecs.version = %v, want 8.11.0", doc["ecs"])
	}

	ev, ok := doc["event"].(map[string]any)
	if !ok {
		t.Fatalf("event missing: %v", doc)
	}
	if ev["kind"] != "event" {
		t.Fatalf("event.kind = %v, want event", ev["kind"])
	}
	cat, _ := ev["category"].([]string)
	if len(cat) != 2 || cat[0] != "iam" || cat[1] != "intrusion_detection" {
		t.Fatalf("event.category = %v, want [iam intrusion_detection] (record has signals)", cat)
	}
	if ev["action"] != "create_payment" {
		t.Fatalf("event.action = %v, want create_payment", ev["action"])
	}
	if ev["outcome"] != "failure" {
		t.Fatalf("event.outcome = %v, want failure (BLOCK)", ev["outcome"])
	}
	if ev["severity"] != rec.OCSF.SeverityID {
		t.Fatalf("event.severity = %v, want OCSF severity %d", ev["severity"], rec.OCSF.SeverityID)
	}
	if ev["id"] != rec.ID {
		t.Fatalf("event.id = %v, want %q", ev["id"], rec.ID)
	}
	if ev["duration"] != int64(4200*1000) {
		t.Fatalf("event.duration = %v, want %d ns", ev["duration"], 4200*1000)
	}

	user, _ := doc["user"].(map[string]any)
	if user["id"] != "finance-agent" || user["name"] != "finance-agent" {
		t.Fatalf("user = %v", user)
	}
	svc, _ := doc["service"].(map[string]any)
	if svc["name"] != ECSServiceName {
		t.Fatalf("service.name = %v, want %q", svc["name"], ECSServiceName)
	}

	rule, _ := doc["rule"].(map[string]any)
	if rule["id"] != "step-up-payment" || rule["version"] != "3" || rule["ruleset"] != strings.Repeat("c", 64) {
		t.Fatalf("rule = %v", rule)
	}

	threat, _ := doc["threat"].(map[string]any)
	techs, _ := threat["technique"].([]any)
	if len(techs) != 1 {
		t.Fatalf("threat.technique = %v, want one ATLAS entry", threat["technique"])
	}
	tech, _ := techs[0].(map[string]any)
	if tech["id"] != "AML.T0048" || tech["name"] != "exfil.secret" {
		t.Fatalf("threat.technique[0] = %v", tech)
	}

	if doc["message"] != "BLOCK on create_payment: restricted resource" {
		t.Fatalf("message = %v", doc["message"])
	}

	arcus, _ := doc["arcus"].(map[string]any)
	if arcus["seq"] != int64(7) {
		t.Fatalf("arcus.seq = %v", arcus["seq"])
	}
	if arcus["hash"] != strings.Repeat("e", 64) {
		t.Fatalf("arcus.hash = %v", arcus["hash"])
	}
	if arcus["prev_hash"] != nil {
		t.Fatalf("arcus.prev_hash = %v, want nil for the genesis record", arcus["prev_hash"])
	}
	if arcus["decision"] != "BLOCK" || arcus["risk_milli"] != 920 || arcus["trust_milli"] != 600 {
		t.Fatalf("arcus decision/risk/trust = %v/%v/%v", arcus["decision"], arcus["risk_milli"], arcus["trust_milli"])
	}
	if arcus["quarantine_sha256"] != strings.Repeat("d", 64) || arcus["tool"] != "create_payment" {
		t.Fatalf("arcus quarantine/tool = %v/%v", arcus["quarantine_sha256"], arcus["tool"])
	}

	// The whole document must be JSON-serializable.
	if _, err := json.Marshal(doc); err != nil {
		t.Fatalf("ECS document is not JSON-serializable: %v", err)
	}
}

func TestExportECSPrevHashAndStepUpOutcome(t *testing.T) {
	genesis := ecsTestRecord(t, 1, nil)
	prev := genesis.Hash
	rec := ecsTestRecord(t, 2, &prev)
	rec.Decision = core.StepUpValidation.String()
	rec.StepUp = &StepUpRef{ApproverKind: "sandbox", ApproverID: "alice+bob", Outcome: "approved", LatencyUS: 900}

	doc := ExportECS(rec)
	arcus := doc["arcus"].(map[string]any)
	if arcus["prev_hash"] != strings.Repeat("e", 64) {
		t.Fatalf("arcus.prev_hash = %v, want the genesis hash", arcus["prev_hash"])
	}
	ev := doc["event"].(map[string]any)
	if ev["outcome"] != "success" {
		t.Fatalf("STEP_UP approved outcome = %v, want success", ev["outcome"])
	}
	// No ATLAS on the second record's signals? It reuses the same input, so still one entry.
	threat := doc["threat"].(map[string]any)
	if techs, _ := threat["technique"].([]any); len(techs) != 1 {
		t.Fatalf("threat.technique = %v", threat["technique"])
	}
}

func TestExportECSNoSignalsIsPlainIAM(t *testing.T) {
	rec := ecsTestRecord(t, 3, nil)
	rec.Signals = nil
	rec.Decision = core.Allow.String()
	doc := ExportECS(rec)
	ev := doc["event"].(map[string]any)
	cat, _ := ev["category"].([]string)
	if len(cat) != 1 || cat[0] != "iam" {
		t.Fatalf("event.category without signals = %v, want [iam]", cat)
	}
	if ev["outcome"] != "success" {
		t.Fatalf("ALLOW outcome = %v, want success", ev["outcome"])
	}
	threat := doc["threat"].(map[string]any)
	if techs, _ := threat["technique"].([]any); len(techs) != 0 {
		t.Fatalf("threat.technique without ATLAS = %v, want empty", techs)
	}
}
