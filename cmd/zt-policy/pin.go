package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/aarush323/zscalerthon/internal/jsonrpc"
	"github.com/aarush323/zscalerthon/internal/mcp"
	"github.com/aarush323/zscalerthon/internal/pin"
	"github.com/aarush323/zscalerthon/internal/tlsutil"
)

// pinToolResult is the `tools/list` answer this command reads: only the names and definitions matter.
type pinToolResult struct {
	Tools      []json.RawMessage `json:"tools"`
	NextCursor string            `json:"nextCursor"`
}

// cmdPin prints the canonical definition hash of every upstream tool (or of the named one), so an operator can copy
// it into a signed `pins:` entry or a `tools.<name>.pin_sha256` (THREAT_MODEL TM-25).
//
// It never prints definition text: the description, schema and icons of an upstream tool are attacker-controlled and
// may themselves carry an injection. The output is the name, the hash and the shape, nothing else.
func cmdPin(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pin", flag.ContinueOnError)
	fs.SetOutput(stderr)
	upstream := fs.String("upstream", "", "upstream MCP URL (required unless --definition)")
	server := fs.String("server", "upstream", "upstream label a per-server pins: entry names (ZT_UPSTREAM_LABEL)")
	tool := fs.String("tool", "", "only this tool name (default: every tool)")
	definition := fs.String("definition", "", "hash a local definition JSON file instead of an upstream")
	asYAML := fs.Bool("yaml", false, "print pins: YAML entries ready to paste into a policy bundle")
	timeout := fs.Duration("timeout", 20*time.Second, "upstream request timeout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if (*upstream != "") == (*definition != "") {
		fmt.Fprintln(stderr, "usage: zt-policy pin (--upstream <url> | --definition <tool.json>) [--tool <name>] [--server <label>] [--yaml]")
		return 2
	}
	if *definition != "" {
		raw, err := os.ReadFile(*definition) // #nosec G304 G703 -- the operator names the definition file
		if err != nil {
			fmt.Fprintf(stderr, "read definition: %v\n", err)
			return 1
		}
		code, matched := printPin(stdout, stderr, raw, *tool, *server, *asYAML)
		if code == 0 && !matched && *tool != "" {
			fmt.Fprintf(stderr, "pin: the definition is not tool %q\n", *tool)
			return 1
		}
		return code
	}

	names, paginateErrs := listUpstream(*upstream, *timeout, stderr)
	if len(paginateErrs) > 0 {
		fmt.Fprintf(stderr, "pin: %d page error(s); only the definitions that arrived are hashed\n", len(paginateErrs))
	}
	entries, errs, found, icons := 0, 0, 0, 0
	for _, def := range names {
		code, matched := printPin(stdout, stderr, def, *tool, *server, *asYAML)
		if matched {
			found++
		}
		if code != 0 {
			errs++
			continue
		}
		if matched {
			entries++
		}
		if countIcons(def) {
			icons++
		}
	}
	if found == 0 && *tool != "" {
		fmt.Fprintf(stderr, "pin: tool %q is not in the upstream tool list\n", *tool)
		return 1
	}
	if errs > 0 {
		fmt.Fprintf(stderr, "pin: %d definition(s) could not be hashed\n", errs)
		return 1
	}
	fmt.Fprintf(stderr, "%d definition(s); approve one by copying its sha256 into pins.tools or tools.<name>.pin_sha256, then sign the bundle\n", entries)
	if icons > 0 {
		fmt.Fprintf(stderr, "%d definition(s) have an invalid icon src and stay blocked (PROXY D10)\n", icons)
	}
	return 0
}

// countIcons reports whether a definition has an icon-rule violation.
func countIcons(def []byte) bool { return len(pin.IconViolations(def)) > 0 }

// printPin hashes one definition and writes it. only=="" prints every tool; asYAML prints the ready-to-paste entry.
// It returns the exit code and whether the definition matched the --tool filter.
func printPin(stdout, stderr io.Writer, def []byte, only, server string, asYAML bool) (int, bool) {
	var meta struct {
		Name   string `json:"name"`
		Title  string `json:"title"`
		Input  any    `json:"inputSchema"`
		Output any    `json:"outputSchema"`
		Icons  []struct {
			Src string `json:"src"`
		} `json:"icons"`
	}
	if err := json.Unmarshal(def, &meta); err != nil || meta.Name == "" {
		fmt.Fprintf(stderr, "pin: a definition has no name or does not parse\n")
		return 1, false
	}
	if only != "" && meta.Name != only {
		return 0, false
	}
	hash, err := pin.Hash(def)
	if err != nil {
		fmt.Fprintf(stderr, "pin: %s: %v\n", meta.Name, err)
		return 1, true
	}
	bad := pin.IconViolations(def)
	if asYAML {
		fmt.Fprintf(stdout, "  - tool: %q\n    server: %q\n    sha256: %q\n", meta.Name, server, hash)
	} else {
		props := 0
		if m, ok := meta.Input.(map[string]any); ok {
			if p, ok := m["properties"].(map[string]any); ok {
				props = len(p)
			}
		}
		iconState := "none"
		if len(meta.Icons) > 0 {
			iconState = "valid"
			if len(bad) > 0 {
				iconState = "INVALID"
			}
		}
		fmt.Fprintf(stdout, "%s\t%s\tprops=%d\toutputSchema=%t\ticons=%s\n", meta.Name, hash, props, meta.Output != nil, iconState)
		if len(bad) > 0 {
			fmt.Fprintf(stderr, "pin: %s: %s (it stays blocked until the definition is fixed)\n", meta.Name, strings.Join(bad, "; "))
		}
	}
	return 0, true
}

// listUpstream walks every page of tools/list and returns the raw definitions. It tries the newest supported
// protocol version first, then the previous one, because a stateless-only server refuses the older version and a
// stateful-only server refuses the newer.
func listUpstream(rawURL string, timeout time.Duration, stderr io.Writer) ([][]byte, []error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		fmt.Fprintf(stderr, "pin: upstream must be an http or https URL, got %q\n", rawURL)
		return nil, []error{fmt.Errorf("invalid upstream URL %q", rawURL)}
	}
	client := &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if ca, cert, key := os.Getenv("ZT_UPSTREAM_CA_PATH"), os.Getenv("ZT_UPSTREAM_CERT_PATH"), os.Getenv("ZT_UPSTREAM_KEY_PATH"); ca != "" || cert != "" || key != "" {
		tlsCfg, terr := tlsutil.ClientConfig(ca, cert, key, "")
		if terr != nil {
			fmt.Fprintf(stderr, "pin: upstream TLS config: %v\n", terr)
			return nil, []error{terr}
		}
		client.Transport = &http.Transport{TLSClientConfig: tlsCfg}
	}
	var errs []error
	for _, version := range []string{mcp.V20260728, mcp.V20251125} {
		out, pageErrs := walkUpstream(client, rawURL, version)
		if len(out) > 0 {
			return out, pageErrs
		}
		errs = append(errs, pageErrs...)
		if len(pageErrs) == 0 {
			return nil, nil // the upstream answered with an empty tool list
		}
	}
	return nil, errs
}

// walkUpstream reads every page of tools/list under one protocol version.
func walkUpstream(client *http.Client, rawURL, version string) ([][]byte, []error) {
	era, err := mcp.EraOf(version)
	if err != nil {
		return nil, []error{err}
	}
	var out [][]byte
	var errs []error
	cursor := ""
	for page := 0; page < 32; page++ {
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		if era.Stateless { // the stateless era requires the client capabilities on every request
			params["_meta"] = map[string]any{
				"io.modelcontextprotocol/protocolVersion":    era.Version,
				"io.modelcontextprotocol/clientCapabilities": map[string]any{},
			}
		}
		body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": page + 1, "method": "tools/list", "params": params})
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, rawURL, strings.NewReader(string(body)))
		if err != nil {
			errs = append(errs, err)
			break
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set(mcp.HeaderProtocolVersion, era.Version)
		req.Header.Set(mcp.HeaderMethod, "tools/list")
		if tok := os.Getenv("ZT_UPSTREAM_TOKEN"); tok != "" { // optional: an authenticated upstream
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := client.Do(req)
		if err != nil {
			errs = append(errs, err)
			break
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		_ = resp.Body.Close()
		if readErr != nil {
			errs = append(errs, readErr)
			break
		}
		payload := raw
		if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
			payload = firstSSEData(raw)
		}
		var msg struct {
			Result *pinToolResult `json:"result"`
			Error  *jsonrpc.Error `json:"error"`
		}
		if err := json.Unmarshal(payload, &msg); err != nil {
			errs = append(errs, fmt.Errorf("decode tools/list: %w", err))
			break
		}
		if msg.Error != nil {
			errs = append(errs, fmt.Errorf("upstream error %d: %s", msg.Error.Code, msg.Error.Message))
			break
		}
		if msg.Result == nil {
			errs = append(errs, fmt.Errorf("tools/list returned no result"))
			break
		}
		for _, def := range msg.Result.Tools {
			out = append(out, def)
		}
		if msg.Result.NextCursor == "" || msg.Result.NextCursor == cursor {
			break
		}
		cursor = msg.Result.NextCursor
	}
	return out, errs
}

// firstSSEData returns the JSON payload of the first `data:` line of an SSE body.
func firstSSEData(raw []byte) []byte {
	for _, line := range strings.Split(string(raw), "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "data:"); ok {
			return []byte(strings.TrimSpace(rest))
		}
	}
	return raw
}
