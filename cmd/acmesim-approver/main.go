// Command acmesim-approver runs the HTTP step-up approver stub used by
// AcmeSim scenarios and by broker STEP-UP tests.
package main

import (
	"crypto/ed25519"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"

	"github.com/aarush323/zscalerthon/internal/tlsutil"
	"github.com/aarush323/zscalerthon/sim/approver"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "acmesim-approver:", err)
		os.Exit(1)
	}
}

func run() error {
	addr := flag.String("addr", ":9001", "listen address")
	mode := flag.String("mode", approver.ModeApproveAll, "approve-all, deny-all or scripted")
	script := flag.String("script", "", "script JSON file for --mode scripted")
	signKey := flag.String("sign-key", "", "Ed25519 private key path for signing approval receipts (PKCS8 PEM, base64, or hex)")
	signPub := flag.String("sign-pub", "", "optional path to write the corresponding Ed25519 PKIX PEM public key")
	keyID := flag.String("key-id", "", "optional key ID recorded in signed approval receipts")
	tlsCert := flag.String("tls-cert", "", "server TLS certificate path")
	tlsKey := flag.String("tls-key", "", "server TLS private key path")
	clientCA := flag.String("client-ca", "", "CA certificate path to verify mTLS client certificates")
	requireClientCN := flag.String("require-client-cn", "", `required mTLS client certificate CN (default "broker" when --client-ca is set)`)
	flag.Parse()

	if (*tlsCert == "") != (*tlsKey == "") {
		return fmt.Errorf("--tls-cert and --tls-key must be set together")
	}
	if *clientCA != "" && *tlsCert == "" {
		return fmt.Errorf("--client-ca requires --tls-cert and --tls-key")
	}
	if *signPub != "" && *signKey == "" {
		return fmt.Errorf("--sign-pub requires --sign-key")
	}

	a, err := approver.New(*mode, *script)
	if err != nil {
		return err
	}
	if *signKey != "" {
		priv, err := approver.LoadPrivateKey(*signKey)
		if err != nil {
			return err
		}
		if err := a.SetSigningKey(*keyID, priv); err != nil {
			return err
		}
		if *signPub != "" {
			if err := approver.WritePublicKeyPEM(*signPub, priv.Public().(ed25519.PublicKey)); err != nil {
				return fmt.Errorf("write --sign-pub: %w", err)
			}
		}
	}

	reqCN := *requireClientCN
	if *clientCA != "" && reqCN == "" {
		reqCN = "broker"
	}
	srv := &http.Server{
		Addr:    *addr,
		Handler: a.HandlerWithAuth(reqCN),
	}
	if *tlsCert != "" {
		tlsCfg, err := tlsutil.ServerConfig(*tlsCert, *tlsKey, *clientCA, *clientCA != "")
		if err != nil {
			return err
		}
		srv.TLSConfig = tlsCfg
		log.Printf("acmesim-approver: %s mode on %s (tls=true, mtls=%v, signed=%v)", *mode, *addr, *clientCA != "", *signKey != "")
		return srv.ListenAndServeTLS("", "")
	}
	log.Printf("acmesim-approver: %s mode on %s (tls=false, signed=%v)", *mode, *addr, *signKey != "")
	return srv.ListenAndServe()
}
