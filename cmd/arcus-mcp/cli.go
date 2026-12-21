package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
)

var release = "dev"

const usage = `Arcus MCP client bridge

Usage
  arcus-mcp [serve] CONNECTION
  arcus-mcp doctor [--json] CONNECTION
  arcus-mcp config --client claude|cursor|codex CONNECTION
  arcus-mcp version
  arcus-mcp help

CONNECTION requires all five flags
  --url URL           Approved HTTPS endpoint, including /mcp or /mcp/LABEL
  --ca FILE           Gateway CA bundle (PEM)
  --cert FILE         Client certificate (PEM)
  --key FILE          Client private key (PEM)
  --token-file FILE   Raw bearer token, reread for every request

serve bridges a stateful MCP client over stdio.
doctor initializes a session and counts visible tools without invoking them.
config prints a snippet with absolute paths. It makes no connections or edits.
`

func cli(args []string, in io.Reader, out, stderr io.Writer) int {
	cmd := "serve"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	if cmd == "help" || slices.Contains(args, "--help") || slices.Contains(args, "-h") {
		fmt.Fprint(out, usage)
		return 0
	}
	if cmd == "version" && len(args) == 0 {
		version := release
		if info, ok := debug.ReadBuildInfo(); release == "dev" && ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
			version = info.Main.Version
		}
		fmt.Fprintln(out, "arcus-mcp", version)
		return 0
	}
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(io.Discard) // Never echo rejected arguments.
	endpoint := fs.String("url", "", "")
	ca := fs.String("ca", "", "")
	cert := fs.String("cert", "", "")
	key := fs.String("key", "", "")
	token := fs.String("token-file", "", "")
	var client string
	var machine bool
	switch cmd {
	case "config":
		fs.StringVar(&client, "client", "", "")
	case "doctor":
		fs.BoolVar(&machine, "json", false, "")
	case "serve":
	default:
		fmt.Fprintln(stderr, "Unknown command. Run arcus-mcp help.")
		return 2
	}
	fail := func(err error, code int) int {
		if machine {
			_ = json.NewEncoder(out).Encode(map[string]any{"ok": false, "error": err.Error()})
		} else {
			fmt.Fprintln(stderr, "arcus-mcp:", err)
		}
		return code
	}
	if err := fs.Parse(args); err != nil {
		machine = cmd == "doctor" && (machine || slices.Contains(args, "--json"))
		return fail(errors.New("invalid flag. Run arcus-mcp help"), 2)
	}
	if fs.NArg() != 0 || !validEndpoint(*endpoint) || *ca == "" || *cert == "" || *key == "" || *token == "" {
		return fail(errors.New("expected an HTTPS URL and all connection flags. Run arcus-mcp help"), 2)
	}
	if cmd == "config" {
		if err := config(out, client, *endpoint, *ca, *cert, *key, *token); err != nil {
			return fail(err, 2)
		}
		return 0
	}
	b, err := connect(*endpoint, *ca, *cert, *key, *token)
	if err != nil {
		return fail(err, 1)
	}
	if cmd == "doctor" {
		count, err := b.doctor()
		if err != nil {
			return fail(err, 1)
		}
		if machine {
			_ = json.NewEncoder(out).Encode(map[string]any{"ok": true, "protocolVersion": b.version, "toolCount": count})
		} else {
			fmt.Fprintf(out, "Connected to Arcus. MCP %s, %d visible tools.\n", b.version, count)
		}
	} else if err := b.run(in, out); err != nil {
		return fail(err, 1)
	}
	return 0
}

func config(out io.Writer, client, endpoint, ca, cert, key, token string) error {
	exe, err := os.Executable()
	if err != nil {
		return errors.New("cannot locate arcus-mcp")
	}
	args := []string{"serve", "--url", endpoint, "--ca", ca, "--cert", cert, "--key", key, "--token-file", token}
	for i := 4; i < len(args); i += 2 {
		args[i], err = filepath.Abs(args[i])
		if err != nil {
			return errors.New("cannot resolve file path")
		}
	}
	switch client {
	case "claude", "cursor":
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"mcpServers": map[string]any{"arcus": map[string]any{"command": exe, "args": args}}})
	case "codex":
		// JSON string arrays use TOML-compatible quoting.
		command, _ := json.Marshal(exe)
		argv, _ := json.Marshal(args)
		_, err = fmt.Fprintf(out, "[mcp_servers.arcus]\ncommand = %s\nargs = %s\n", command, argv)
		return err
	default:
		return errors.New("choose --client claude, cursor or codex")
	}
}

func (b *bridge) doctor() (int, error) {
	defer b.closeSession()
	var reply bytes.Buffer
	if err := b.forward([]byte(`{"jsonrpc":"2.0","method":"initialize","id":1,"params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"arcus-mcp","version":"1"}}}`), &reply); err != nil {
		return 0, err
	}
	switch b.version {
	case "2025-11-25", "2025-06-18", "2025-03-26":
	default:
		return 0, errors.New("initialize refused or unsupported protocol version")
	}
	if err := b.forward([]byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`), io.Discard); err != nil {
		return 0, err
	}
	params := map[string]string{}
	count := 0
	for page := 0; page < 32; page++ {
		req, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": page + 2, "method": "tools/list", "params": params})
		reply.Reset()
		if err := b.forward(req, &reply); err != nil {
			return 0, err
		}
		// The matching reply follows any streamed notifications.
		lines := bytes.TrimSpace(reply.Bytes())
		var result struct {
			Result struct {
				Tools      []struct{ Name string }
				NextCursor string
			}
		}
		if json.Unmarshal(lines[bytes.LastIndexByte(lines, '\n')+1:], &result) != nil || result.Result.Tools == nil {
			return 0, errors.New("tools/list refused or malformed")
		}
		for _, tool := range result.Result.Tools {
			if tool.Name == "" {
				return 0, errors.New("invalid tool definition")
			}
		}
		count += len(result.Result.Tools)
		if result.Result.NextCursor == "" {
			return count, nil
		}
		params["cursor"] = result.Result.NextCursor
	}
	return 0, errors.New("tools/list exceeded 32 pages")
}
