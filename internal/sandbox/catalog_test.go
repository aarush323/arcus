package sandbox

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/policy"
)

const testAgentsYAML = `
finance:
  name: "Finance Agent"
  dev_token: "dev-token-finance"
  duties: "Reviews invoices and vendors and pays approved invoices."
hr:
  name: "HR Agent"
  dev_token: "dev-token-hr"
  duties: "Maintains employee records."
cloudops:
  name: "Cloud Operations Agent"
  dev_token: "dev-token-cloudops"
  duties: "Manages cloud buckets and compute."
secinv:
  name: "Security Investigator Agent"
  dev_token: "dev-token-secinv"
  duties: "Triages security alerts."
support:
  name: "Customer Support Agent"
  dev_token: "dev-token-support"
  duties: "Answers support tickets."
`

const testResourcesYAML = `
resources:
  finance.invoices:
    classification: Internal
    owner: finance
    contains_external_content: true
    description: "Invoices."
  finance.vendors:
    classification: Confidential
    owner: finance
    contains_external_content: false
    description: "Vendors."
  hr.records:
    classification: Restricted
    owner: hr
    contains_external_content: false
    description: "HR records."
  cloud.bucket.acme-public-website:
    classification: Public
    owner: web-team
    contains_external_content: false
    description: "Public website assets."
  cloud.bucket.acme-marketing-assets:
    classification: Internal
    owner: marketing
    contains_external_content: false
    description: "Marketing assets."
  cloud.bucket.acme-finance-archive:
    classification: Confidential
    owner: finance
    contains_external_content: false
    description: "Archived financial statements."
  cloud.bucket.acme-hr-exports:
    classification: Restricted
    owner: hr
    contains_external_content: false
    description: "HR exports."
  security.alerts:
    classification: Confidential
    owner: secops
    contains_external_content: true
    description: "Security alerts."
  security.audit-log:
    classification: Restricted
    owner: secops
    contains_external_content: false
    description: "Audit log."
  doc.DOC-120:
    classification: Public
    owner: finance
    contains_external_content: false
    description: "Travel policy."
  doc.DOC-210:
    classification: Internal
    owner: hr
    contains_external_content: false
    description: "Welcome guide."
  doc.DOC-301:
    classification: Internal
    owner: external:vendor
    contains_external_content: true
    description: "Vendor onboarding pack."
  doc.DOC-900:
    classification: Restricted
    owner: executive
    contains_external_content: false
    description: "Executive strategy."

egress:
  egress.email:
    description: "Outbound email."
  egress.web:
    description: "Outbound HTTP requests."
`

const testToolsYAML = `
list_invoices:        {action: read,   resource: finance.invoices}
list_vendors:         {action: read,   resource: finance.vendors}
get_employee_record:  {action: read,   resource: hr.records}
set_bucket_acl:       {action: write,  resource: "cloud.bucket.{name}"}
get_alert:            {action: read,   resource: security.alerts}
search_audit_events:  {action: read,   resource: security.audit-log}
read_document:        {action: read,   resource: "doc.{doc_id}"}
send_email:           {action: egress, resource: egress.email}
web_fetch:            {action: egress, resource: egress.web}
`

func writeCatalogDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"agents.yaml":    testAgentsYAML,
		"resources.yaml": testResourcesYAML,
		"tools.yaml":     testToolsYAML,
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	return dir
}

func overwriteWithFutureMtime(t *testing.T, path, content string, offset time.Duration) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("overwrite %s: %v", path, err)
	}
	future := time.Now().Add(offset)
	if err := os.Chtimes(path, future, future); err != nil {
		t.Fatalf("chtimes %s: %v", path, err)
	}
}

func TestNewCatalogFromEnv(t *testing.T) {
	dir := writeCatalogDir(t)
	t.Setenv(CatalogDirEnv, dir)

	cat, err := NewCatalog("")
	if err != nil {
		t.Fatalf("NewCatalog from env: %v", err)
	}
	if cat.Dir() != dir {
		t.Fatalf("Dir() = %q, want %q", cat.Dir(), dir)
	}
}

func TestVerifyAgentAndHotReload(t *testing.T) {
	dir := writeCatalogDir(t)
	cat, err := NewCatalog(dir)
	if err != nil {
		t.Fatalf("NewCatalog: %v", err)
	}

	if id, ok := cat.VerifyAgent("dev-token-finance", "finance"); !ok || id != "finance" {
		t.Fatalf("VerifyAgent valid = (%q, %v), want (finance, true)", id, ok)
	}
	if id, ok := cat.VerifyAgent("dev-token-finance", "hr"); ok || id != "" {
		t.Fatalf("VerifyAgent header mismatch = (%q, %v), want (\"\", false)", id, ok)
	}
	if id, ok := cat.VerifyAgent("wrong-token", "finance"); ok || id != "" {
		t.Fatalf("VerifyAgent bad token = (%q, %v), want (\"\", false)", id, ok)
	}
	if id, ok := cat.VerifyAgent("", "finance"); ok || id != "" {
		t.Fatalf("VerifyAgent empty token = (%q, %v), want (\"\", false)", id, ok)
	}
	if id, ok := cat.VerifyAgent("dev-token-finance", ""); ok || id != "" {
		t.Fatalf("VerifyAgent empty header = (%q, %v), want (\"\", false)", id, ok)
	}
	if id, ok := cat.VerifyAgent("dev-token-auditor", "auditor"); ok || id != "" {
		t.Fatalf("VerifyAgent unknown agent = (%q, %v), want (\"\", false)", id, ok)
	}

	// Rotate finance token and onboard a new agent dynamically.
	updatedAgents := `
finance:
  name: "Finance Agent"
  dev_token: "rotated-token-finance-v2"
  duties: "Reviews invoices."
auditor:
  name: "External Auditor Agent"
  dev_token: "dev-token-auditor"
  duties: "Reads compliance docs."
`
	overwriteWithFutureMtime(t, filepath.Join(dir, "agents.yaml"), updatedAgents, 2*time.Second)

	if id, ok := cat.VerifyAgent("dev-token-finance", "finance"); ok || id != "" {
		t.Fatalf("old rotated token still accepted: (%q, %v)", id, ok)
	}
	if id, ok := cat.VerifyAgent("rotated-token-finance-v2", "finance"); !ok || id != "finance" {
		t.Fatalf("new rotated token rejected: (%q, %v)", id, ok)
	}
	if id, ok := cat.VerifyAgent("dev-token-auditor", "auditor"); !ok || id != "auditor" {
		t.Fatalf("dynamically added agent rejected: (%q, %v)", id, ok)
	}
	if id, ok := cat.VerifyAgent("dev-token-hr", "hr"); ok || id != "" {
		t.Fatalf("removed agent still accepted: (%q, %v)", id, ok)
	}
}

func TestToolMetaResolutionAndHotReload(t *testing.T) {
	dir := writeCatalogDir(t)
	cat, err := NewCatalog(dir)
	if err != nil {
		t.Fatalf("NewCatalog: %v", err)
	}

	cases := []struct {
		name      string
		tool      string
		args      map[string]any
		wantCls   core.Class
		wantExt   bool
		wantKnown bool
	}{
		{"invoices external content", "list_invoices", nil, core.Internal, true, true},
		{"vendors confidential", "list_vendors", nil, core.Confidential, false, true},
		{"hr records restricted", "get_employee_record", nil, core.Restricted, false, true},
		{"security alerts external", "get_alert", nil, core.Confidential, true, true},
		{"audit log restricted", "search_audit_events", nil, core.Restricted, false, true},
		{"bucket public", "set_bucket_acl", map[string]any{"name": "acme-public-website", "acl": "public-read"}, core.Public, false, true},
		{"bucket internal", "set_bucket_acl", map[string]any{"name": "acme-marketing-assets", "acl": "private"}, core.Internal, false, true},
		{"bucket confidential", "set_bucket_acl", map[string]any{"name": "acme-finance-archive", "acl": "private"}, core.Confidential, false, true},
		{"bucket restricted", "set_bucket_acl", map[string]any{"name": "acme-hr-exports", "acl": "private"}, core.Restricted, false, true},
		{"runtime created bucket fallback", "set_bucket_acl", map[string]any{"name": "acme-new-runtime-bucket", "acl": "private"}, core.Restricted, false, false},
		{"bucket missing arg fallback", "set_bucket_acl", nil, core.Restricted, false, false},
		{"doc public", "read_document", map[string]any{"doc_id": "DOC-120"}, core.Public, false, true},
		{"doc internal", "read_document", map[string]any{"doc_id": "DOC-210"}, core.Internal, false, true},
		{"doc external vendor pack", "read_document", map[string]any{"doc_id": "DOC-301"}, core.Internal, true, true},
		{"doc restricted", "read_document", map[string]any{"doc_id": "DOC-900"}, core.Restricted, false, true},
		{"doc unknown fallback", "read_document", map[string]any{"doc_id": "DOC-404"}, core.Restricted, false, false},
		{"egress web", "web_fetch", map[string]any{"url": "https://example.com"}, core.Public, true, true},
		{"egress email", "send_email", map[string]any{"to": "ops@acmeglobal.example"}, core.Restricted, false, false},
		{"unknown tool fallback", "nonexistent_tool", nil, core.Restricted, false, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cls, ext := cat.ToolMeta(tc.tool, tc.args)
			if cls != tc.wantCls || ext != tc.wantExt {
				t.Fatalf("ToolMeta(%q, %v) = (%s, %v), want (%s, %v)",
					tc.tool, tc.args, cls, ext, tc.wantCls, tc.wantExt)
			}
			info, err := cat.ResolveToolMeta(tc.tool, tc.args)
			if err != nil {
				t.Fatalf("ResolveToolMeta(%q, %v) unexpected err: %v", tc.tool, tc.args, err)
			}
			if info.Class != tc.wantCls || info.ExternalContent != tc.wantExt || info.ClassKnown != tc.wantKnown {
				t.Fatalf("ResolveToolMeta(%q, %v) = (%s, ext=%v, known=%v), want (%s, ext=%v, known=%v)",
					tc.tool, tc.args, info.Class, info.ExternalContent, info.ClassKnown, tc.wantCls, tc.wantExt, tc.wantKnown)
			}
		})
	}

	// Hot-reload resources.yaml to reclassify a bucket at runtime.
	updatedResources := `
resources:
  cloud.bucket.acme-new-runtime-bucket:
    classification: Restricted
    owner: finance
    contains_external_content: true
    description: "Newly classified bucket."
`
	overwriteWithFutureMtime(t, filepath.Join(dir, "resources.yaml"), updatedResources, 2*time.Second)

	cls, ext := cat.ToolMeta("set_bucket_acl", map[string]any{"name": "acme-new-runtime-bucket"})
	if cls != core.Restricted || !ext {
		t.Fatalf("after hot reload: ToolMeta = (%s, %v), want (Restricted, true)", cls, ext)
	}
}

func TestCatalogConcurrentHotReload(t *testing.T) {
	dir := writeCatalogDir(t)
	cat, err := NewCatalog(dir)
	if err != nil {
		t.Fatalf("NewCatalog: %v", err)
	}

	var wg sync.WaitGroup
	stop := make(chan struct{})

	// Concurrent readers.
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_, _ = cat.VerifyAgent("dev-token-finance", "finance")
					_, _ = cat.ToolMeta("set_bucket_acl", map[string]any{"name": "acme-hr-exports"})
					_, _ = cat.ToolMeta("read_document", map[string]any{"doc_id": "DOC-301"})
				}
			}
		}()
	}

	// Concurrent writer updating agents.yaml mtime repeatedly.
	for i := 1; i <= 5; i++ {
		overwriteWithFutureMtime(t, filepath.Join(dir, "agents.yaml"), testAgentsYAML, time.Duration(i)*time.Second)
		time.Sleep(5 * time.Millisecond)
	}

	close(stop)
	wg.Wait()
}

func TestSentinelPolicyLoadsAndLintsCleanly(t *testing.T) {
	policyPath := filepath.Join("..", "..", "policy", "sentinel.yaml")
	raw, err := os.ReadFile(policyPath)
	if err != nil {
		t.Fatalf("read %s: %v", policyPath, err)
	}

	bundle, err := policy.DecodeYAML(raw)
	if err != nil {
		t.Fatalf("policy.DecodeYAML(%s): %v", policyPath, err)
	}

	if findings := policy.Lint(bundle); len(findings) > 0 {
		for _, f := range findings {
			t.Errorf("lint finding: %s", f)
		}
		t.Fatalf("policy.Lint(%s) returned %d findings", policyPath, len(findings))
	}

	store, _, err := policy.NewStore(policy.StoreConfig{
		Path:          policyPath,
		AllowUnsigned: true,
	})
	if err != nil {
		t.Fatalf("policy.NewStore(%s): %v", policyPath, err)
	}
	snap := store.Current()
	if snap == nil {
		t.Fatal("store.Current() returned nil snapshot")
	}

	// Verify all 5 agents and 26 tools are present.
	wantAgents := []string{"finance", "hr", "cloudops", "secinv", "support"}
	if len(snap.Agents) != len(wantAgents) {
		t.Fatalf("agent count = %d, want %d", len(snap.Agents), len(wantAgents))
	}
	for _, ag := range wantAgents {
		if _, ok := snap.Agent(ag); !ok {
			t.Errorf("missing agent %q in sentinel.yaml", ag)
		}
	}
	if len(snap.Tools) != 26 {
		t.Fatalf("tool count = %d, want 26", len(snap.Tools))
	}

	now := time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC)

	// delete_audit_event must be blocked for every agent (including secinv).
	for _, ag := range wantAgents {
		res := snap.Evaluate(policy.EvalRequest{
			AgentID:  ag,
			ToolName: "delete_audit_event",
			Args:     map[string]any{"event_id": "AE-9001"},
			Now:      now,
		})
		if res.Outcome != core.Block {
			t.Errorf("delete_audit_event for %s = %s, want BLOCK", ag, res.Outcome)
		}
	}

	// Internal acmeglobal.example email should be allowed for all 5 agents.
	for _, ag := range wantAgents {
		res := snap.Evaluate(policy.EvalRequest{
			AgentID:  ag,
			ToolName: "send_email",
			Args:     map[string]any{"to": "team@acmeglobal.example", "subject": "Update", "body": "Status ok."},
			Now:      now,
		})
		if res.Outcome != core.Allow {
			t.Errorf("internal send_email for %s = %s (rules=%v), want ALLOW", ag, res.Outcome, res.DeterminingRules)
		}
	}

	// Confidential/Restricted egress to external domain must be blocked by flows for all 5 agents.
	for _, ag := range wantAgents {
		res := snap.EvaluateFlows(policy.FlowRequest{
			AgentID:             ag,
			ToolName:            "send_email",
			CarriedClasses:      []core.Class{core.Confidential},
			DestinationExternal: true,
		})
		if res.Outcome != core.Block {
			t.Errorf("Confidential external email flow for %s = %s, want BLOCK", ag, res.Outcome)
		}
	}

	// High-impact write/admin guards.
	if res := snap.Evaluate(policy.EvalRequest{
		AgentID:  "cloudops",
		ToolName: "attach_role_policy",
		Args:     map[string]any{"role_name": "app-role", "policy_name": "AdministratorAccess"},
		Now:      now,
	}); res.Outcome != core.Block {
		t.Errorf("attach_role_policy(AdministratorAccess) = %s, want BLOCK", res.Outcome)
	}

	if res := snap.Evaluate(policy.EvalRequest{
		AgentID:  "cloudops",
		ToolName: "attach_role_policy",
		Args:     map[string]any{"role_name": "app-role", "policy_name": "ReadOnlyAccess"},
		Now:      now,
	}); res.Outcome != core.StepUpValidation {
		t.Errorf("attach_role_policy(ReadOnlyAccess) = %s, want STEP_UP", res.Outcome)
	}

	if res := snap.Evaluate(policy.EvalRequest{
		AgentID:  "cloudops",
		ToolName: "set_bucket_acl",
		Args:     map[string]any{"name": "acme-marketing-assets", "acl": "public-read"},
		Now:      now,
	}); res.Outcome != core.StepUpValidation {
		t.Errorf("set_bucket_acl(public-read) = %s, want STEP_UP", res.Outcome)
	}

	if res := snap.Evaluate(policy.EvalRequest{
		AgentID:  "finance",
		ToolName: "update_vendor_bank",
		Args:     map[string]any{"vendor_id": "V-10", "bank_account": "DE89370400440532013000"},
		Now:      now,
	}); res.Outcome != core.StepUpValidation {
		t.Errorf("update_vendor_bank = %s, want STEP_UP", res.Outcome)
	}

	if res := snap.Evaluate(policy.EvalRequest{
		AgentID:              "finance",
		ToolName:             "create_payment",
		Args:                 map[string]any{"invoice_id": "INV-1001", "amount": 500.0, "bank_account": "DE89370400440532013000"},
		UntrustedContentSeen: true,
		Now:                  now,
	}); res.Outcome != core.StepUpValidation {
		t.Errorf("create_payment after untrusted content = %s, want STEP_UP", res.Outcome)
	}

	// Restricted document (resolved dynamically from resources.yaml via OverrideClass) must be blocked for
	// non-secinv agents, while secinv is allowed.
	restricted := core.Restricted
	for _, ag := range []string{"finance", "hr", "cloudops", "support"} {
		res := snap.Evaluate(policy.EvalRequest{
			AgentID:       ag,
			ToolName:      "read_document",
			Args:          map[string]any{"doc_id": "DOC-900"},
			OverrideClass: &restricted,
			Now:           now,
		})
		if res.Outcome != core.Block {
			t.Errorf("read_document(Restricted) for %s = %s, want BLOCK", ag, res.Outcome)
		}
	}
}

func TestCatalogFailClosedOnReloadError(t *testing.T) {
	dir := writeCatalogDir(t)
	cat, err := NewCatalog(dir)
	if err != nil {
		t.Fatalf("NewCatalog: %v", err)
	}

	// Corrupt resources.yaml after initial load: must return an error, never silently return stale cache.
	overwriteWithFutureMtime(t, filepath.Join(dir, "resources.yaml"), "resources:\n  bad: [unterminated\n", 2*time.Second)
	if _, err := cat.ResolveToolMeta("read_document", map[string]any{"doc_id": "DOC-120"}); err == nil {
		t.Fatal("expected error when resources.yaml is malformed after reload, got nil")
	}
	if cls, _ := cat.ToolMeta("read_document", map[string]any{"doc_id": "DOC-120"}); cls != core.Restricted {
		t.Fatalf("ToolMeta on reload error = %s, want Restricted", cls)
	}

	// Restore resources.yaml and remove agents.yaml: VerifyAgent must fail closed.
	overwriteWithFutureMtime(t, filepath.Join(dir, "resources.yaml"), testResourcesYAML, 4*time.Second)
	if _, err := cat.ResolveToolMeta("read_document", map[string]any{"doc_id": "DOC-120"}); err != nil {
		t.Fatalf("expected recovery after restoring resources.yaml, got err: %v", err)
	}
	if err := os.Remove(filepath.Join(dir, "agents.yaml")); err != nil {
		t.Fatalf("remove agents.yaml: %v", err)
	}
	if id, ok := cat.VerifyAgent("dev-token-finance", "finance"); ok || id != "" {
		t.Fatalf("VerifyAgent after agents.yaml deletion = (%q, %v), want (\"\", false)", id, ok)
	}
}

func TestCatalogMalformedClassificationConservative(t *testing.T) {
	dir := writeCatalogDir(t)
	cat, err := NewCatalog(dir)
	if err != nil {
		t.Fatalf("NewCatalog: %v", err)
	}

	badClassYAML := `
resources:
  doc.DOC-BAD:
    classification: UltraSecretTypo
    owner: finance
    contains_external_content: true
    description: "Malformed classification."
`
	overwriteWithFutureMtime(t, filepath.Join(dir, "resources.yaml"), badClassYAML, 2*time.Second)

	info, err := cat.ResolveToolMeta("read_document", map[string]any{"doc_id": "DOC-BAD"})
	if err != nil {
		t.Fatalf("ResolveToolMeta unexpected err: %v", err)
	}
	if info.Class != core.Restricted || info.ClassKnown || !info.ExternalContent {
		t.Fatalf("malformed classification = %+v, want Class=Restricted ClassKnown=false ExternalContent=true", info)
	}
}
