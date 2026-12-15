package mcp

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
)

// TasksExtension is the 2026 tasks extension key; its results would arrive outside tools/call inspection.
const TasksExtension = "io.modelcontextprotocol/tasks"

// StripCapabilities strictly allowlists the MCP capabilities the broker permits in either direction (PROXY D5).
// Forbidden capabilities (tasks, sampling, roots, URL-mode elicitation) and any arbitrary/unknown keys or
// free-text payloads (e.g. experimental or arbitrary extensions) are dropped so capabilities cannot be used
// as an unscanned exfiltration channel across routes.
func StripCapabilities(caps jsontext.Value) (jsontext.Value, error) {
	if caps == nil {
		return nil, nil
	}
	if caps.Kind() != '{' {
		return nil, errors.New("capabilities must be an object")
	}
	var m map[string]jsontext.Value
	if err := json.Unmarshal(caps, &m); err != nil {
		return nil, errors.New("capabilities must be an object")
	}
	out := map[string]jsontext.Value{}
	if v, ok := m["tools"]; ok && v.Kind() == '{' {
		out["tools"] = allowBoolKeys(v, "listChanged")
	}
	if v, ok := m["resources"]; ok && v.Kind() == '{' {
		out["resources"] = allowBoolKeys(v, "subscribe", "listChanged")
	}
	if v, ok := m["prompts"]; ok && v.Kind() == '{' {
		out["prompts"] = allowBoolKeys(v, "listChanged")
	}
	if v, ok := m["logging"]; ok && v.Kind() == '{' {
		out["logging"] = jsontext.Value(`{}`)
	}
	if v, ok := m["completions"]; ok && v.Kind() == '{' {
		out["completions"] = jsontext.Value(`{}`)
	}
	if el, ok := m["elicitation"]; ok && el.Kind() == '{' {
		var e map[string]jsontext.Value
		if err := json.Unmarshal(el, &e); err == nil {
			if form, hasForm := e["form"]; hasForm && form.Kind() == '{' {
				out["elicitation"] = jsontext.Value(`{"form":{}}`)
			} else if len(e) == 0 {
				out["elicitation"] = jsontext.Value(`{}`)
			}
		}
	}
	return mustMarshal(out), nil
}

func allowBoolKeys(raw jsontext.Value, allowed ...string) jsontext.Value {
	var in map[string]jsontext.Value
	if err := json.Unmarshal(raw, &in); err != nil {
		return jsontext.Value(`{}`)
	}
	out := map[string]bool{}
	for _, k := range allowed {
		if v, ok := in[k]; ok && (v.Kind() == 't' || v.Kind() == 'f') {
			var b bool
			if json.Unmarshal(v, &b) == nil {
				out[k] = b
			}
		}
	}
	return mustMarshal(out)
}

// CheckResultType enforces the 2026 resultType allowlist (PROXY D5): "complete", plus "input_required" on the
// MRTR-capable methods. An absent resultType is treated as "complete". result is the result object.
func CheckResultType(method string, result jsontext.Value) error {
	var r struct {
		ResultType *string `json:"resultType"`
	}
	if err := json.Unmarshal(result, &r, json.RejectUnknownMembers(false)); err != nil {
		return errors.New("result must be an object")
	}
	if r.ResultType == nil || *r.ResultType == "complete" {
		return nil
	}
	if *r.ResultType == "input_required" && SupportsMRTR(method) {
		return nil
	}
	return errors.New("unexpected resultType " + *r.ResultType)
}

// mustMarshal re-encodes a map deterministically; values are already valid JSON, so it cannot fail.
func mustMarshal(v any) jsontext.Value {
	b, err := json.Marshal(v, json.Deterministic(true))
	if err != nil {
		return jsontext.Value(`{}`)
	}
	return jsontext.Value(b)
}
