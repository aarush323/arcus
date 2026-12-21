package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/aarush323/zscalerthon/internal/pin"
)

func TestDiscover(t *testing.T) {
	const one = `{"name":"read","inputSchema":{"type":"object"},"description":"untrusted"}`
	const two = `{"inputSchema":{},"name":"list"}`
	const list = `{"tools":[` + one + "," + two + `]}`
	path := filepath.Join(t.TempDir(), "tools.json")
	var out, diag bytes.Buffer
	invoke := func(input string, args ...string) int {
		t.Helper()
		out.Reset()
		diag.Reset()
		if err := os.WriteFile(path, []byte(input), 0600); err != nil {
			t.Fatal(err)
		}
		return run(append([]string{"discover", "--definition", path}, args...), &out, &diag)
	}
	want := []discoveredTool{{"read", pin.MustHash([]byte(one))}, {"list", pin.MustHash([]byte(two))}}
	for input, n := range map[string]int{one: 1, list: 2, `{"jsonrpc":"2.0","id":1,"result":` + list + `}`: 2, `{"tools":[]}`: 0} {
		if code := invoke(input, "--server", "acme"); code != 0 {
			t.Fatal(diag.String())
		}
		var got inventory
		if json.Unmarshal(out.Bytes(), &got) != nil || got.Server != "acme" || !reflect.DeepEqual(got.Tools, want[:n]) || bytes.Contains(out.Bytes(), []byte("untrusted")) {
			t.Fatal(out.String())
		}
	}
	for _, input := range []string{"{", "null", `{"name":"x"}`, `{"error":{}}`, `{"tools":null}`, `{"tools":[],"nextCursor":"more"}`, `{"tools":[` + one + "," + one + `]}`, `{"tools":[` + one + `,{}]}`} {
		if code := invoke(input); code != 1 || out.Len() != 0 || diag.Len() == 0 {
			t.Fatalf("input %s: code %d, stdout %s, stderr %s", input, code, out.String(), diag.String())
		}
	}
	if code := run([]string{"discover"}, &out, &diag); code != 2 {
		t.Fatalf("missing file argument: %d", code)
	}
}
