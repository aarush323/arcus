package main

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/aarush323/zscalerthon/internal/pin"
)

type discoveredTool struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

type inventory struct {
	Server string           `json:"server"`
	Tools  []discoveredTool `json:"tools"`
}

func cmdDiscover(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("discover", flag.ContinueOnError)
	fs.SetOutput(stderr)
	file := fs.String("definition", "", "local JSON tool definition or complete tools/list result or response (required)")
	server := fs.String("server", "upstream", "server label for the JSON inventory")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *file == "" || strings.TrimSpace(*server) == "" || fs.NArg() != 0 {
		fs.Usage()
		return 2
	}
	raw, err := os.ReadFile(*file) // #nosec G304 G703 -- operator-selected local definition
	if err != nil {
		fmt.Fprintf(stderr, "discover: %v\n", err)
		return 1
	}
	tools, err := discoverTools(raw)
	if err != nil {
		fmt.Fprintf(stderr, "discover: %v\n", err)
		return 1
	}
	if err := json.MarshalWrite(stdout, inventory{*server, tools}); err != nil {
		fmt.Fprintf(stderr, "discover: write inventory: %v\n", err)
		return 1
	}
	return 0
}

// Validate the entire file before emitting anything. Never echo descriptions or schemas.
func discoverTools(raw []byte) ([]discoveredTool, error) {
	var doc map[string]jsontext.Value
	if json.Unmarshal(raw, &doc) != nil || doc["error"] != nil {
		return nil, errors.New("expected a tool definition or successful tools/list response")
	}
	defs := []jsontext.Value{raw}
	if doc["result"] != nil || doc["jsonrpc"] != nil || doc["tools"] != nil {
		if doc["result"] != nil || doc["jsonrpc"] != nil {
			raw = doc["result"]
		}
		var list struct {
			Tools      *[]jsontext.Value `json:"tools"`
			NextCursor string            `json:"nextCursor"`
		}
		if json.Unmarshal(raw, &list) != nil || list.Tools == nil {
			return nil, errors.New("expected a tools/list result with a tools array")
		}
		defs = *list.Tools
		if list.NextCursor != "" {
			return nil, errors.New("incomplete tools/list: combine all pages first")
		}
	}
	tools := make([]discoveredTool, 0, len(defs))
	seen := make(map[string]bool)
	for i, def := range defs {
		var tool struct {
			Name  string         `json:"name"`
			Input jsontext.Value `json:"inputSchema"`
		}
		if json.Unmarshal(def, &tool) != nil || strings.TrimSpace(tool.Name) == "" || tool.Input.Kind() != '{' {
			return nil, fmt.Errorf("tool %d requires a name and inputSchema object", i+1)
		}
		if seen[tool.Name] {
			return nil, fmt.Errorf("duplicate name at tool %d", i+1)
		}
		seen[tool.Name] = true
		hash, err := pin.Hash(def)
		if err != nil {
			return nil, fmt.Errorf("cannot hash tool %d", i+1)
		}
		tools = append(tools, discoveredTool{tool.Name, hash})
	}
	return tools, nil
}
