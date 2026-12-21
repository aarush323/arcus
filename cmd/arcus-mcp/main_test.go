package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func setup(t *testing.T, h http.HandlerFunc) *bridge {
	t.Helper()
	dir := t.TempDir()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	client := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(client)
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	caPath, certPath, keyPath, tokenPath := filepath.Join(dir, "ca"), filepath.Join(dir, "cert"), filepath.Join(dir, "key"), filepath.Join(dir, "token")
	writeFile(t, caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	writeFile(t, certPath, client)
	writeFile(t, keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}))
	writeFile(t, tokenPath, []byte("first\n"))
	b, err := connect(srv.URL+"/mcp/core", caPath, certPath, keyPath, tokenPath)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

const initRequest = `{"jsonrpc":"2.0","method":"initialize","id":1,"params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`
const initReply = `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"test","version":"1"}}}`

func TestSession(t *testing.T) {
	const notice = `{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}`
	const result = `{"jsonrpc":"2.0","id":"a","result":{"tools":[]}}`
	const denied = `{"jsonrpc":"2.0","id":3,"error":{"code":-32000,"message":"refused"}}`
	var count atomic.Int32
	var b *bridge
	ready := make(chan struct{})
	b = setup(t, func(w http.ResponseWriter, r *http.Request) {
		<-ready
		n := count.Add(1)
		token, session, version := "Bearer rotated", "session1", "2025-06-18"
		if n == 1 {
			token, session, version = "Bearer first", "", "2025-11-25"
		}
		if r.URL.Path != "/mcp/core" || r.Header.Get("Authorization") != token || r.Header.Get("Mcp-Session-Id") != session || r.Header.Get("Mcp-Protocol-Version") != version {
			t.Error("unexpected route or credentials/session headers")
		}
		if n != 5 && r.Method != "POST" {
			t.Error("expected POST")
		}
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			if err := os.WriteFile(b.tokenFile, []byte("rotated"), 0600); err != nil {
				t.Error(err)
			}
			w.Header().Set("Mcp-Session-Id", "session1")
			fmt.Fprint(w, initReply)
		case 2:
			w.WriteHeader(202)
		case 3:
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprintf(w, "data: %s\n\ndata: %s\n\n", notice, result)
		case 4:
			w.WriteHeader(403)
			fmt.Fprint(w, denied)
		case 5:
			if r.Method != "DELETE" {
				t.Error("missing cleanup")
			}
			w.WriteHeader(204)
		default:
			t.Error("extra request")
		}
	})
	close(ready)
	input := initRequest + "\n" + `{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":"a","method":"tools/list"}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"blocked"}}
`
	var output bytes.Buffer
	if err := b.run(strings.NewReader(input), &output); err != nil {
		t.Fatal(err)
	}
	if count.Load() != 5 || output.String() != strings.Join([]string{initReply, notice, result, denied, ""}, "\n") {
		t.Fatalf("unexpected exchange: %d requests, %s", count.Load(), output.String())
	}
}

func TestRejectInvalidResponse(t *testing.T) {
	for _, kind := range []string{"redirect", "missing-session", "oversize", "bad-id"} {
		t.Run(kind, func(t *testing.T) {
			var count atomic.Int32
			b := setup(t, func(w http.ResponseWriter, r *http.Request) {
				count.Add(1)
				w.Header().Set("Content-Type", "application/json")
				switch kind {
				case "redirect":
					http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
				case "missing-session":
					fmt.Fprint(w, initReply)
				case "oversize":
					fmt.Fprint(w, strings.Repeat(" ", maxResponse), initReply)
				case "bad-id":
					fmt.Fprint(w, `{"jsonrpc":"2.0","id":99,"result":{}}`)
				}
			})
			var output bytes.Buffer
			err := b.run(strings.NewReader(initRequest), &output)
			if err == nil || count.Load() != 1 || output.Len() != 0 {
				t.Fatal("expected one failed request with no output")
			}
		})
	}
}

func TestRejectPlaintext(t *testing.T) {
	if _, err := connect("http://localhost/mcp", "", "", "", "token"); err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatal("must require HTTPS")
	}
}
