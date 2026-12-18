package soc

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// CatalogTool is the safe structural summary of one declared MCP tool.
type CatalogTool struct {
	Name                  string `json:"name"`
	Family                string `json:"family,omitempty"`
	Effect                string `json:"effect"`
	Classification        string `json:"classification"`
	MaxClassification     string `json:"max_classification,omitempty"`
	TrustSource           string `json:"trust_source,omitempty"`
	FailMode              string `json:"fail_mode"`
	Destructive           bool   `json:"destructive,omitempty"`
	IrreversibleFinancial bool   `json:"irreversible_financial,omitempty"`
	FourEyes              bool   `json:"four_eyes,omitempty"`
}

// CatalogAgent is the safe structural summary of one agent's least-privilege role.
type CatalogAgent struct {
	ID                 string            `json:"id"`
	DisplayName        string            `json:"display_name"`
	MaxResourceClass   string            `json:"max_resource_class"`
	MaxCallsPerSession int               `json:"max_calls_per_session,omitempty"`
	MaxStepUps         int               `json:"max_step_ups,omitempty"`
	AnalysesUntrusted  bool              `json:"analyses_untrusted,omitempty"`
	AllowedTools       []string          `json:"allowed_tools"`
	StepUpTools        []string          `json:"step_up_tools"`
	ForbiddenTools     []string          `json:"forbidden_tools"`
	ToolModes          map[string]string `json:"tool_modes"` // tool -> allow | step_up | forbid
}

// ConnectorStatus reports live readiness of external observability & control integrations.
type ConnectorStatus struct {
	MetricsConfigured   bool     `json:"metrics_configured"`
	MetricsSource       string   `json:"metrics_source,omitempty"`
	WitnessConfigured   bool     `json:"witness_configured"`
	AnchorConfigured    bool     `json:"anchor_configured"`
	ApproverEnabled     bool     `json:"approver_enabled"`
	FourEyesTools       []string `json:"four_eyes_tools"`
	FourEyesMinRisk     int      `json:"four_eyes_min_risk_milli"`
	PolicyConfigured    bool     `json:"policy_configured"`
	PolicyEditorEnabled bool     `json:"policy_editor_enabled"`
}

// CatalogResponse is served at GET /api/catalog (read-only structural view, never raw secrets).
type CatalogResponse struct {
	BundleID      string          `json:"bundle_id,omitempty"`
	BundleVersion int             `json:"bundle_version,omitempty"`
	OrgName       string          `json:"org_name,omitempty"`
	DefaultAction string          `json:"default_action,omitempty"`
	SignedPins    bool            `json:"require_signed_pins"`
	Loaded        bool            `json:"loaded"`
	Detail        string          `json:"detail,omitempty"`
	Tools         []CatalogTool   `json:"tools"`
	Agents        []CatalogAgent  `json:"agents"`
	Connectors    ConnectorStatus `json:"connectors"`
}

type catalogCache struct {
	mu       sync.Mutex
	path     string
	modTime  time.Time
	size     int64
	cached   CatalogResponse
	fourEyes map[string]struct{}
}

func newCatalogCache(path string, fourEyesTools []string) *catalogCache {
	fe := make(map[string]struct{}, len(fourEyesTools))
	for _, t := range fourEyesTools {
		if t = strings.TrimSpace(t); t != "" {
			fe[t] = struct{}{}
		}
	}
	return &catalogCache{path: strings.TrimSpace(path), fourEyes: fe}
}

func (c *catalogCache) invalidate() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cached.Loaded = false
	c.size = -1
}

type rawPolicyDoc struct {
	BundleID      string `yaml:"bundle_id"`
	BundleVersion int    `yaml:"bundle_version"`
	Global        struct {
		DefaultAction     string `yaml:"default_action"`
		RequireSignedPins bool   `yaml:"require_signed_pins"`
	} `yaml:"global"`
	Org struct {
		Name string `yaml:"name"`
	} `yaml:"org"`
	Tools map[string]struct {
		Family                string `yaml:"family"`
		Effect                string `yaml:"effect"`
		Classification        string `yaml:"classification"`
		MaxClassification     string `yaml:"max_classification"`
		TrustSource           string `yaml:"trust_source"`
		FailMode              string `yaml:"fail_mode"`
		Destructive           bool   `yaml:"destructive"`
		IrreversibleFinancial bool   `yaml:"irreversible_financial"`
	} `yaml:"tools"`
	Agents map[string]struct {
		DisplayName        string `yaml:"display_name"`
		MaxResourceClass   string `yaml:"max_resource_class"`
		MaxCallsPerSession int    `yaml:"max_calls_per_session"`
		MaxStepUps         int    `yaml:"max_step_ups_per_session"`
		AnalysesUntrusted  bool   `yaml:"analyses_untrusted_content"`
		AllowTools         []struct {
			Tool       string `yaml:"tool"`
			StepUpWhen []any  `yaml:"step_up_when"`
			ArgRules   []struct {
				Action string `yaml:"action"`
			} `yaml:"arg_rules"`
		} `yaml:"allow_tools"`
		ForbidTools []struct {
			Tool string `yaml:"tool"`
		} `yaml:"forbid_tools"`
	} `yaml:"agents"`
}

func decodePolicyBytes(raw []byte) ([]byte, error) {
	trimmed := strings.TrimSpace(string(raw))
	if strings.HasPrefix(trimmed, "{") {
		var env struct {
			Payload string `json:"payload"`
		}
		if err := json.Unmarshal(raw, &env); err == nil && env.Payload != "" {
			if dec, err := base64.StdEncoding.DecodeString(env.Payload); err == nil {
				return dec, nil
			}
			if dec, err := base64.RawStdEncoding.DecodeString(env.Payload); err == nil {
				return dec, nil
			}
		}
	}
	return raw, nil
}

func (c *catalogCache) snapshot(conn ConnectorStatus) CatalogResponse {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.path == "" {
		return CatalogResponse{
			Loaded:     false,
			Detail:     "start zt-soc with --policy <path> to expose the live tool & agent registry",
			Tools:      []CatalogTool{},
			Agents:     []CatalogAgent{},
			Connectors: conn,
		}
	}
	fi, err := os.Stat(c.path)
	if err != nil {
		return CatalogResponse{
			Loaded:     false,
			Detail:     "policy file unreadable",
			Tools:      []CatalogTool{},
			Agents:     []CatalogAgent{},
			Connectors: conn,
		}
	}
	if !c.cached.Loaded || !fi.ModTime().Equal(c.modTime) || fi.Size() != c.size {
		raw, err := os.ReadFile(c.path)
		if err != nil {
			return CatalogResponse{
				Loaded:     false,
				Detail:     "policy file read failed",
				Tools:      []CatalogTool{},
				Agents:     []CatalogAgent{},
				Connectors: conn,
			}
		}
		yamlBytes, err := decodePolicyBytes(raw)
		if err != nil {
			return CatalogResponse{
				Loaded:     false,
				Detail:     "policy decode failed",
				Tools:      []CatalogTool{},
				Agents:     []CatalogAgent{},
				Connectors: conn,
			}
		}
		var doc rawPolicyDoc
		if err := yaml.Unmarshal(yamlBytes, &doc); err != nil {
			return CatalogResponse{
				Loaded:     false,
				Detail:     "policy parse failed",
				Tools:      []CatalogTool{},
				Agents:     []CatalogAgent{},
				Connectors: conn,
			}
		}
		res := CatalogResponse{
			BundleID:      doc.BundleID,
			BundleVersion: doc.BundleVersion,
			OrgName:       doc.Org.Name,
			DefaultAction: doc.Global.DefaultAction,
			SignedPins:    doc.Global.RequireSignedPins,
			Loaded:        true,
			Tools:         make([]CatalogTool, 0, len(doc.Tools)),
			Agents:        make([]CatalogAgent, 0, len(doc.Agents)),
		}
		toolNames := make([]string, 0, len(doc.Tools))
		for name := range doc.Tools {
			toolNames = append(toolNames, name)
		}
		sort.Strings(toolNames)
		for _, name := range toolNames {
			t := doc.Tools[name]
			fm := t.FailMode
			if fm == "" {
				if t.Effect == "read" && t.TrustSource == "internal_trusted" && (t.Classification == "Public" || t.Classification == "Internal") {
					fm = "fail_monitor"
				} else {
					fm = "fail_closed"
				}
			}
			_, isFE := c.fourEyes[name]
			res.Tools = append(res.Tools, CatalogTool{
				Name:                  name,
				Family:                t.Family,
				Effect:                t.Effect,
				Classification:        t.Classification,
				MaxClassification:     t.MaxClassification,
				TrustSource:           t.TrustSource,
				FailMode:              fm,
				Destructive:           t.Destructive,
				IrreversibleFinancial: t.IrreversibleFinancial,
				FourEyes:              isFE,
			})
		}
		agentIDs := make([]string, 0, len(doc.Agents))
		for id := range doc.Agents {
			agentIDs = append(agentIDs, id)
		}
		sort.Strings(agentIDs)
		for _, id := range agentIDs {
			a := doc.Agents[id]
			name := a.DisplayName
			if name == "" {
				name = id
			}
			ca := CatalogAgent{
				ID:                 id,
				DisplayName:        name,
				MaxResourceClass:   a.MaxResourceClass,
				MaxCallsPerSession: a.MaxCallsPerSession,
				MaxStepUps:         a.MaxStepUps,
				AnalysesUntrusted:  a.AnalysesUntrusted,
				AllowedTools:       []string{},
				StepUpTools:        []string{},
				ForbiddenTools:     []string{},
				ToolModes:          make(map[string]string),
			}
			for _, ft := range a.ForbidTools {
				ca.ForbiddenTools = append(ca.ForbiddenTools, ft.Tool)
				ca.ToolModes[ft.Tool] = "forbid"
			}
			for _, at := range a.AllowTools {
				hasStepUp := len(at.StepUpWhen) > 0
				if !hasStepUp {
					for _, ar := range at.ArgRules {
						if strings.EqualFold(ar.Action, "STEP_UP") || strings.EqualFold(ar.Action, "STEP_UP_VALIDATION") {
							hasStepUp = true
							break
						}
					}
				}
				if hasStepUp {
					ca.StepUpTools = append(ca.StepUpTools, at.Tool)
					ca.ToolModes[at.Tool] = "step_up"
				} else {
					ca.AllowedTools = append(ca.AllowedTools, at.Tool)
					ca.ToolModes[at.Tool] = "allow"
				}
			}
			sort.Strings(ca.AllowedTools)
			sort.Strings(ca.StepUpTools)
			sort.Strings(ca.ForbiddenTools)
			res.Agents = append(res.Agents, ca)
		}
		c.cached = res
		c.modTime = fi.ModTime()
		c.size = fi.Size()
	}
	out := c.cached
	out.Connectors = conn
	return out
}

func (s *Server) handleCatalog(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	feTools := make([]string, 0, len(s.approvals.fourEyesTools))
	for t := range s.approvals.fourEyesTools {
		feTools = append(feTools, t)
	}
	sort.Strings(feTools)
	conn := ConnectorStatus{
		MetricsConfigured:   s.opts.MetricsURL != "",
		MetricsSource:       s.opts.MetricsURL,
		WitnessConfigured:   s.opts.WitnessPubkeyPath != "",
		AnchorConfigured:    s.opts.AnchorDir != "",
		ApproverEnabled:     s.approvals.enabled,
		FourEyesTools:       feTools,
		FourEyesMinRisk:     s.approvals.fourEyesMinRisk,
		PolicyConfigured:    s.opts.PolicyPath != "",
		PolicyEditorEnabled: s.policyEd != nil && s.policyEd.enabled,
	}
	writeJSON(w, s.catalog.snapshot(conn))
}

func (s *Server) handleGrafanaDashboard(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	dash := map[string]any{
		"uid":           "arcus-zerotrust-soc",
		"title":         "Arcus ZeroTrust MCP Enforcement",
		"schemaVersion": 39,
		"version":       1,
		"refresh":       "5s",
		"tags":          []string{"arcus", "zerotrust", "mcp", "security"},
		"panels": []map[string]any{
			{
				"id":      1,
				"type":    "timeseries",
				"title":   "MCP Decisions by Outcome (rate/s)",
				"gridPos": map[string]int{"x": 0, "y": 0, "w": 12, "h": 8},
				"targets": []map[string]any{
					{"expr": `sum by (decision) (rate(zt_calls_total[1m]))`, "legendFormat": "{{decision}}"},
				},
			},
			{
				"id":      2,
				"type":    "timeseries",
				"title":   "Broker Enforcement Stage Latency (p99 ms)",
				"gridPos": map[string]int{"x": 12, "y": 0, "w": 12, "h": 8},
				"targets": []map[string]any{
					{"expr": `histogram_quantile(0.99, sum by (le, stage) (rate(zt_stage_duration_seconds_bucket[5m]))) * 1000`, "legendFormat": "{{stage}} p99"},
				},
			},
			{
				"id":      3,
				"type":    "bargauge",
				"title":   "Detector Signals by Family",
				"gridPos": map[string]int{"x": 0, "y": 8, "w": 12, "h": 8},
				"targets": []map[string]any{
					{"expr": `sum by (family) (increase(zt_detector_signals_total[15m]))`, "legendFormat": "{{family}}"},
				},
			},
			{
				"id":      4,
				"type":    "stat",
				"title":   "Audit Append Failures & Policy Reloads",
				"gridPos": map[string]int{"x": 12, "y": 8, "w": 12, "h": 8},
				"targets": []map[string]any{
					{"expr": `sum(zt_audit_append_failures_total)`, "legendFormat": "Audit failures"},
					{"expr": `sum(zt_policy_reloads_total)`, "legendFormat": "Policy reloads"},
					{"expr": `sum(zt_refusals_total)`, "legendFormat": "Total blocks"},
				},
			},
		},
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="arcus-soc-grafana.json"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	_ = enc.Encode(dash)
}
