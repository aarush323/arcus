package audit

import (
	"strconv"

	"github.com/aarush323/zscalerthon/internal/core"
)

// ECS 8.11 constants for the audit export (read-time projection, AUDIT D6 sibling of OCSF).
const (
	// ECSVersion is the Elastic Common Schema version ExportECS targets.
	ECSVersion = "8.11.0"
	// ECSServiceName names the producing service in service.name.
	ECSServiceName = "arcus"
)

// ExportECS projects a Record into an Elastic Common Schema 8.11 document. It is a pure
// read-time projection in the style of ExportOCSF6003: the stored Record, its canonical
// JCS bytes and the hash chain are never modified. Broker-specific chain fields live
// under the custom "arcus" object so the document stays valid ECS.
func ExportECS(r Record) map[string]any {
	var prev any
	if r.PrevHash != nil {
		prev = r.PrevHash.String()
	}
	toolName := ""
	if r.Tool != nil {
		toolName = r.Tool.Name
	}

	action := r.MCPMethod
	if r.Tool != nil && r.Tool.Name != "" {
		action = r.Tool.Name
	} else if r.EventType != "" {
		action = r.EventType
	}
	if action == "" {
		action = r.Kind
	}

	category := []string{"iam"}
	if len(r.Signals) > 0 {
		category = append(category, "intrusion_detection")
	}

	techniques := make([]any, 0)
	for _, sig := range r.Signals {
		if sig.ATLAS != "" {
			techniques = append(techniques, map[string]any{
				"id":   sig.ATLAS,
				"name": sig.ID,
			})
		}
	}

	ruleID := ""
	if len(r.Policy.MatchedRules) > 0 {
		ruleID = r.Policy.MatchedRules[0]
	}

	return map[string]any{
		"@timestamp": r.TS,
		"ecs": map[string]any{
			"version": ECSVersion,
		},
		"event": map[string]any{
			"kind":     "event",
			"category": category,
			"action":   action,
			"outcome":  ecsOutcome(r),
			"severity": r.OCSF.SeverityID, // numeric severity, same scale as the embedded OCSF view
			"id":       r.ID,
			"duration": r.LatencyUS * 1000, // nanoseconds
		},
		"user": map[string]any{
			"id":   r.Principal.AgentID,
			"name": r.Principal.AgentID,
		},
		"service": map[string]any{
			"name": ECSServiceName,
		},
		"rule": map[string]any{
			"id":      ruleID,
			"version": strconv.FormatInt(r.Policy.BundleVersion, 10),
			"ruleset": r.Policy.BundleDigest,
		},
		"threat": map[string]any{
			"technique": techniques,
		},
		"message": r.Explanation.Summary,
		"arcus": map[string]any{
			"seq":               r.Seq,
			"hash":              r.Hash.String(),
			"prev_hash":         prev,
			"decision":          r.Decision,
			"risk_milli":        r.RiskMilli,
			"trust_milli":       r.TrustMilli,
			"quarantine_sha256": r.QuarantineSHA256,
			"tool":              toolName,
		},
	}
}

// ecsOutcome maps the broker decision to an ECS event.outcome.
func ecsOutcome(r Record) string {
	switch r.Decision {
	case core.Allow.String(), core.AllowWithMonitoring.String():
		return "success"
	case core.Block.String():
		return "failure"
	case core.StepUpValidation.String():
		if r.StepUp != nil {
			switch r.StepUp.Outcome {
			case "approved":
				return "success"
			case "denied":
				return "failure"
			}
		}
		return "unknown"
	default:
		return "unknown"
	}
}
