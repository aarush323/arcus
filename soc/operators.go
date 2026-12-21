package soc

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/aarush323/zscalerthon/internal/tlsutil"
)

const (
	roleApprover = "approver"
	roleEditor   = "policy-editor"
	roleViewer   = "viewer"
)

// '+' separates identities in a four-eyes receipt.
var operatorID = regexp.MustCompile(`^[a-zA-Z0-9_.@-]+$`)

type operator struct {
	ID   string `json:"id"`
	Role string `json:"role"`
}

type operatorKey struct{}
type operatorIndex map[[sha256.Size]byte]operator

func loadOperators(opts Options) (operatorIndex, error) {
	if opts.OperatorsFile == "" {
		return nil, nil
	}
	if opts.AuthToken != "" || opts.AuthTokenPath != "" {
		return nil, errors.New("soc: operators and shared authentication are mutually exclusive")
	}
	if opts.TLSCertPath == "" {
		return nil, errors.New("soc: operators require TLS")
	}
	if opts.EnableApprover && opts.TLSClientCAPath == "" {
		return nil, errors.New("soc: operator approvals require a broker client CA")
	}
	f, err := os.Open(opts.OperatorsFile)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		return nil, errors.New("soc: operators file must be a regular file with mode 0600")
	}
	var entries []struct {
		operator
		TokenFile string `json:"token_file"`
	}
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if dec.Decode(&entries) != nil || dec.Decode(new(any)) != io.EOF || len(entries) == 0 {
		return nil, errors.New("soc: expected a non-empty JSON array of operators")
	}
	index := make(operatorIndex)
	ids := make(map[string]bool)
	for i, e := range entries {
		if !operatorID.MatchString(e.ID) || ids[e.ID] || !filepath.IsAbs(e.TokenFile) {
			return nil, fmt.Errorf("soc: operator %d requires a unique valid ID and absolute token path", i)
		}
		if e.Role != roleViewer && e.Role != roleApprover && e.Role != roleEditor {
			return nil, fmt.Errorf("soc: invalid role for %s", e.ID)
		}
		st, err := os.Stat(e.TokenFile)
		if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("soc: operator %s requires a private token file", e.ID)
		}
		tok, err := tlsutil.ReadTokenFile(e.TokenFile)
		if err != nil {
			return nil, fmt.Errorf("soc: token for %s: %w", e.ID, err)
		}
		digest := sha256.Sum256([]byte(tok))
		if _, exists := index[digest]; exists {
			return nil, errors.New("soc: duplicate operator token")
		}
		ids[e.ID] = true
		index[digest] = e.operator
	}
	return index, nil
}

func (s *Server) operatorAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, secret, basic := r.BasicAuth()
		if !basic {
			scheme, value, _ := strings.Cut(r.Header.Get("Authorization"), " ")
			if strings.EqualFold(scheme, "Bearer") {
				secret = strings.TrimSpace(value)
			}
		}
		actor, ok := s.operators[sha256.Sum256([]byte(secret))]
		if !ok || (basic && user != actor.ID) {
			w.Header().Set("WWW-Authenticate", `Basic realm="arcus-soc"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), operatorKey{}, actor)))
	})
}

func (s *Server) handleBrokerApproval(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 || r.TLS.VerifiedChains[0][0].Subject.CommonName != "broker" {
		http.Error(w, "verified broker certificate required", http.StatusForbidden)
		return
	}
	s.handleApprove(w, r)
}

func (s *Server) requireRole(role string, next http.HandlerFunc) http.HandlerFunc {
	if s.operators == nil {
		return next
	}
	return func(w http.ResponseWriter, r *http.Request) {
		actor, _ := r.Context().Value(operatorKey{}).(operator)
		if actor.Role != role {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func actorID(r *http.Request, legacy string) string {
	if actor, ok := r.Context().Value(operatorKey{}).(operator); ok {
		return actor.ID
	}
	return strings.TrimSpace(legacy)
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	actor, _ := r.Context().Value(operatorKey{}).(operator)
	mode := "local"
	if s.operators != nil {
		mode = "operators"
	} else if s.opts.AuthToken != "" {
		mode = "shared"
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, map[string]any{
		"mode": mode, "id": actor.ID, "role": actor.Role,
		"approvals":    s.approvals.enabled && (s.operators == nil || actor.Role == roleApprover),
		"policyEditor": s.policyEd.isEditable() && (s.operators == nil || actor.Role == roleEditor),
	})
}
