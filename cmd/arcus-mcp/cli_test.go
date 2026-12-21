package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

func TestHelpAndConfig(t *testing.T) {
	var out, stderr bytes.Buffer
	if cli([]string{"help"}, nil, &out, &stderr) != 0 || !strings.Contains(out.String(), "doctor") {
		t.Fatal("missing help")
	}
	for _, client := range []string{"claude", "cursor", "codex"} {
		out.Reset()
		args := []string{"config", "--client", client, "--url", "https://example.org/mcp/hr", "--ca", "a b", "--cert", "c", "--key", "k", "--token-file", "t"}
		if cli(args, nil, &out, &stderr) != 0 {
			t.Fatal(stderr.String())
		}
		path, _ := filepath.Abs("a b")
		if !strings.Contains(out.String(), path) || !strings.Contains(out.String(), "https://example.org/mcp/hr") {
			t.Fatal(out.String())
		}
		if client == "codex" {
			if !strings.HasPrefix(out.String(), "[mcp_servers.arcus]") {
				t.Fatal("missing table")
			}
		} else if !json.Valid(out.Bytes()) {
			t.Fatal("invalid JSON")
		}
	}
}

func TestDoctor(t *testing.T) {
	for _, deny := range []bool{false, true} {
		b := setup(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == "DELETE" {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			var req struct {
				Method string
				ID     int
				Params struct{ Cursor string }
			}
			if json.NewDecoder(r.Body).Decode(&req) != nil {
				t.Error("invalid request")
				return
			}
			w.Header().Set("Content-Type", "application/json")
			switch req.Method {
			case "initialize":
				w.Header().Set("Mcp-Session-Id", "doctor")
				fmt.Fprint(w, initReply)
			case "notifications/initialized":
				w.WriteHeader(http.StatusAccepted)
			case "tools/list":
				if deny {
					w.WriteHeader(http.StatusForbidden)
					fmt.Fprint(w, `{"jsonrpc":"2.0","id":2,"error":{"code":-123,"message":"secret"}}`)
					return
				}
				if req.Params.Cursor == "" {
					fmt.Fprint(w, `{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"secret"}],"nextCursor":"more"}}`)
					return
				}
				if req.Params.Cursor != "more" {
					t.Error("wrong cursor")
				}
				fmt.Fprint(w, `{"jsonrpc":"2.0","id":3,"result":{"tools":[{"name":"another"}]}}`)
			default:
				t.Error("unexpected RPC method")
			}
		})
		dir := filepath.Dir(b.tokenFile)
		args := []string{"doctor", "--json", "--url", b.endpoint, "--ca", filepath.Join(dir, "ca"), "--cert", filepath.Join(dir, "cert"), "--key", filepath.Join(dir, "key"), "--token-file", b.tokenFile}
		var out, stderr bytes.Buffer
		code := cli(args, nil, &out, &stderr)
		var report struct {
			OK              bool
			ProtocolVersion string
			ToolCount       int
			Error           string
		}
		if json.Unmarshal(out.Bytes(), &report) != nil || stderr.Len() != 0 || strings.Contains(out.String(), "secret") || strings.Contains(out.String(), "first") {
			t.Fatal("unsafe or invalid report")
		}
		if deny {
			if code == 0 || report.OK || report.Error == "" {
				t.Fatal("denial reported as success")
			}
		} else if code != 0 || !report.OK || report.ToolCount != 2 || report.ProtocolVersion != "2025-06-18" {
			t.Fatal(out.String())
		}
	}
}
