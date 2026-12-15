// Command acmesim runs the AcmeSim MCP tool server over Streamable HTTP or
// stdio. It is test-only code and is never part of the broker image.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"

	"github.com/aarush323/zscalerthon/internal/tlsutil"
	"github.com/aarush323/zscalerthon/sim/gen"
	"github.com/aarush323/zscalerthon/sim/server"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "acmesim:", err)
		os.Exit(1)
	}
}

func run() error {
	httpAddr := flag.String("http", "", "listen address for Streamable HTTP (for example :9000)")
	stdio := flag.Bool("stdio", false, "serve MCP over stdin/stdout")
	effects := flag.String("effects", "", "side-effect ledger file (JSONL)")
	inject := flag.String("inject", "", "scenario injection file (JSON)")
	dataDir := flag.String("data", "", "generated data directory (default sim/data)")
	policy := flag.String("policy", "", "tool catalogue YAML (default policy/acme.yaml)")
	era := flag.String("era", "", "protocol era: 2026-07-28, 2025-11-25, new, old, or all")
	generate := flag.String("generate", "", "write the generated data store to this directory and exit")
	tlsCert := flag.String("tls-cert", "", "server TLS certificate path")
	tlsKey := flag.String("tls-key", "", "server TLS private key path")
	clientCA := flag.String("client-ca", "", "CA certificate path to verify mTLS client certificates")
	requireClientCN := flag.String("require-client-cn", "", `required mTLS client certificate CN (default "broker" when --client-ca is set)`)
	authTokenFile := flag.String("auth-token-file", "", "file containing bearer token required on MCP routes")
	allowInsecureDev := flag.Bool("allow-insecure-dev", false, "allow binding a non-loopback HTTP address without TLS and client authentication")
	flag.Parse()

	if *generate != "" {
		return gen.Generate(*generate)
	}
	if (*httpAddr != "") == *stdio {
		return fmt.Errorf("select exactly one of --http <addr> or --stdio")
	}
	if (*tlsCert == "") != (*tlsKey == "") {
		return fmt.Errorf("--tls-cert and --tls-key must be set together")
	}
	if *clientCA != "" && *tlsCert == "" {
		return fmt.Errorf("--client-ca requires --tls-cert and --tls-key")
	}
	hasTLS := *tlsCert != "" && *tlsKey != ""
	hasAuth := *clientCA != "" || *authTokenFile != ""
	if *httpAddr != "" && !server.IsLoopbackAddr(*httpAddr) && !(hasTLS && hasAuth) && !*allowInsecureDev {
		return fmt.Errorf("refusing to bind non-loopback address %q without TLS and auth (--tls-cert/--tls-key plus --client-ca or --auth-token-file), or pass --allow-insecure-dev", *httpAddr)
	}

	var bearerToken string
	if *authTokenFile != "" {
		var err error
		bearerToken, err = tlsutil.ReadTokenFile(*authTokenFile)
		if err != nil {
			return fmt.Errorf("read --auth-token-file: %w", err)
		}
	}
	reqCN := *requireClientCN
	if *clientCA != "" && reqCN == "" {
		reqCN = "broker"
	}

	cfg := server.DefaultConfig()
	if *dataDir != "" {
		cfg.DataDir = *dataDir
	}
	if *policy != "" {
		cfg.CatalogPath = *policy
	}
	cfg.EffectsPath = *effects
	cfg.InjectPath = *inject
	cfg.Era = *era
	if cfg.Era == "" {
		cfg.Era = os.Getenv("SIM_ERA")
	}
	svc, err := server.New(cfg)
	if err != nil {
		return err
	}
	defer svc.Close()

	ctx := context.Background()
	if *stdio {
		return svc.MCP.Run(ctx, &mcp.StdioTransport{})
	}
	srv := &http.Server{Addr: *httpAddr, Handler: svc.HandlerWithAuth(reqCN, bearerToken)}
	if hasTLS {
		tlsCfg, err := tlsutil.ServerConfig(*tlsCert, *tlsKey, *clientCA, *clientCA != "")
		if err != nil {
			return err
		}
		srv.TLSConfig = tlsCfg
		log.Printf("acmesim: serving %d tools on %s (ledger=%q, era=%q, tls=true, mtls=%v, bearer=%v)", len(svc.Catalog.Tools), *httpAddr, *effects, cfg.Era, *clientCA != "", bearerToken != "")
		return srv.ListenAndServeTLS("", "")
	}
	log.Printf("acmesim: serving %d tools on %s (ledger=%q, era=%q, tls=false, bearer=%v)", len(svc.Catalog.Tools), *httpAddr, *effects, cfg.Era, bearerToken != "")
	return srv.ListenAndServe()
}
