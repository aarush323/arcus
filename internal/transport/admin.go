package transport

import (
	"crypto/tls"
	"net/http"

	"github.com/aarush323/zscalerthon/internal/tlsutil"
)

// NewAdminServer builds the read-only admin listener serving /healthz, /readyz, and /metrics (PROXY D17).
// ready is called on every /readyz request; metrics may be nil, in which case a placeholder 200 handler is used.
func NewAdminServer(addr string, ready func() bool, metrics http.Handler) *http.Server {
	return NewAdminServerWithAuth(addr, ready, metrics, nil, "")
}

// NewAdminServerWithAuth builds the read-only admin listener with optional TLS/mTLS and/or bearer token auth (ARC-03).
// When bearerToken is non-empty or tlsCfg has ClientCAs configured, /metrics and /readyz require either a valid
// bearer token (when configured) or a verified mTLS client certificate with CN "soc" or "admin" (when ClientCAs is configured).
// /healthz remains a minimal liveness endpoint returning {"status":"ok"}.
func NewAdminServerWithAuth(addr string, ready func() bool, metrics http.Handler, tlsCfg *tls.Config, bearerToken string) *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
	})
	var readyHandler http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if ready != nil && ready() {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ready"}` + "\n"))
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"status":"not_ready"}` + "\n"))
	})
	if metrics == nil {
		metrics = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				w.Header().Set("Allow", http.MethodGet)
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusOK)
		})
	}

	hasClientCA := tlsCfg != nil && tlsCfg.ClientCAs != nil
	if hasClientCA || bearerToken != "" {
		readyHandler = requireAdminAuth(hasClientCA, bearerToken, readyHandler)
		metrics = requireAdminAuth(hasClientCA, bearerToken, metrics)
	}
	mux.Handle("/readyz", readyHandler)
	mux.Handle("/metrics", metrics)

	return &http.Server{
		Addr:              addr,
		Handler:           mux,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: DefaultReadHeaderTimeout,
		IdleTimeout:       DefaultIdleTimeout,
		MaxHeaderBytes:    DefaultMaxHeaderBytes,
	}
}

func isAdminPeerCN(cn string) bool {
	return cn == "soc" || cn == "admin"
}

func requireAdminAuth(hasClientCA bool, bearerToken string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hasPeerCert := hasClientCA && r.TLS != nil && len(r.TLS.PeerCertificates) > 0
		if hasPeerCert && isAdminPeerCN(r.TLS.PeerCertificates[0].Subject.CommonName) {
			next.ServeHTTP(w, r)
			return
		}
		if bearerToken != "" && tlsutil.CheckBearer(r.Header.Get("Authorization"), bearerToken) {
			next.ServeHTTP(w, r)
			return
		}
		if hasPeerCert {
			http.Error(w, "client certificate unauthorized", http.StatusForbidden)
			return
		}
		if bearerToken != "" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="arcus"`)
		}
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	})
}
