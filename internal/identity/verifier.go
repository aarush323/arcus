package identity

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/aarush323/zscalerthon/internal/config"
	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/gateway"
)

const (
	// DefaultClockSkew is the leeway applied to nbf and iat checks (PROXY D7).
	DefaultClockSkew = 30 * time.Second
	// ReplayAllowReuse allows bearer tokens to be reused across a task's calls (PROXY D7 default).
	ReplayAllowReuse = "allow_reuse"
	// ReplaySingleUse enforces single-use (iss, jti) tracking (PROXY D7).
	ReplaySingleUse = "single_use"
)

// forbiddenHeaders are JOSE header parameters that are always rejected (PROXY D7).
var forbiddenHeaders = []string{"jku", "x5u", "jwk"}

// Verifier implements gateway.Authenticator using local JWKS keys (PROXY D7).
type Verifier struct {
	cfg    config.Identity
	keys   atomic.Pointer[KeySet]
	replay *ReplayStore
	skew   time.Duration
}

// Option customises a Verifier (primarily for tests).
type Option func(*Verifier)

// WithReplayStore supplies a custom ReplayStore (e.g. smaller cap in tests).
func WithReplayStore(s *ReplayStore) Option {
	return func(v *Verifier) { v.replay = s }
}

// NewVerifier constructs a Verifier from config.Identity and a loaded KeySet.
func NewVerifier(cfg config.Identity, keys *KeySet, opts ...Option) (*Verifier, error) {
	if keys == nil || keys.Len() == 0 {
		return nil, errors.New("identity verifier requires a non-empty KeySet")
	}
	if cfg.Issuer == "" {
		return nil, errors.New("identity issuer is required")
	}
	if cfg.Audience == "" {
		return nil, errors.New("identity audience is required")
	}
	if cfg.Typ == "" {
		cfg.Typ = "at+jwt"
	}
	if cfg.MaxTTL <= 0 {
		cfg.MaxTTL = time.Hour
	}
	if cfg.ReplayMode == "" {
		cfg.ReplayMode = ReplayAllowReuse
	}
	if cfg.ReplayMode != ReplayAllowReuse && cfg.ReplayMode != ReplaySingleUse {
		return nil, fmt.Errorf("unsupported replay mode %q", cfg.ReplayMode)
	}
	if cfg.AgentClaim == "" {
		cfg.AgentClaim = "sub"
	}
	v := &Verifier{
		cfg:  cfg,
		skew: DefaultClockSkew,
	}
	v.keys.Store(keys)
	for _, opt := range opts {
		opt(v)
	}
	if v.cfg.ReplayMode == ReplaySingleUse && v.replay == nil {
		v.replay = NewReplayStore(DefaultReplayCap)
	}
	return v, nil
}

// NewVerifierFromConfig loads the JWKS file named in cfg.JWKSPath and constructs a Verifier.
func NewVerifierFromConfig(cfg config.Identity, opts ...Option) (*Verifier, error) {
	keys, err := LoadJWKS(cfg.JWKSPath)
	if err != nil {
		return nil, err
	}
	return NewVerifier(cfg, keys, opts...)
}

// Reload re-reads the configured JWKS file and atomically swaps the active KeySet. On an empty, malformed
// or unreadable file the active keys are left untouched and the error is returned.
func (v *Verifier) Reload() (int, error) {
	if v.cfg.JWKSPath == "" {
		return 0, errors.New("identity verifier has no configured JWKS path")
	}
	keys, err := LoadJWKS(v.cfg.JWKSPath)
	if err != nil {
		return 0, err
	}
	v.keys.Store(keys)
	return keys.Len(), nil
}

// Watch polls the configured JWKS file on interval (when > 0) and reloads on SIGHUP until ctx is cancelled.
// Changed files and SIGHUP are reported through onReload; unchanged files are skipped on the poll path.
func (v *Verifier) Watch(ctx context.Context, interval time.Duration, sighup <-chan os.Signal, onReload func(count int, err error)) error {
	var ticker *time.Ticker
	var tickCh <-chan time.Time
	if interval > 0 {
		ticker = time.NewTicker(interval)
		defer ticker.Stop()
		tickCh = ticker.C
	}
	lastStat, hasStat := statJWKS(v.cfg.JWKSPath)
	notify := func(count int, err error) {
		if onReload != nil {
			onReload(count, err)
		}
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case _, open := <-sighup:
			if !open {
				sighup = nil
				continue
			}
			count, err := v.Reload()
			if st, statOK := statJWKS(v.cfg.JWKSPath); statOK {
				lastStat, hasStat = st, true
			}
			notify(count, err)
		case <-tickCh:
			st, ok := statJWKS(v.cfg.JWKSPath)
			if !ok {
				continue
			}
			if hasStat && st == lastStat {
				continue
			}
			count, err := v.Reload()
			lastStat, hasStat = st, true
			notify(count, err)
		}
	}
}

// WatchSignals registers a real SIGHUP listener and calls Watch until ctx is cancelled.
func (v *Verifier) WatchSignals(ctx context.Context, interval time.Duration, onReload func(count int, err error)) error {
	ch := make(chan os.Signal, 4)
	signal.Notify(ch, syscall.SIGHUP)
	defer signal.Stop(ch)
	return v.Watch(ctx, interval, ch, onReload)
}

type jwksStatKey struct {
	modTime int64
	size    int64
	ino     uint64
}

func statJWKS(path string) (jwksStatKey, bool) {
	if path == "" {
		return jwksStatKey{}, false
	}
	fi, err := os.Stat(path)
	if err != nil {
		return jwksStatKey{}, false
	}
	k := jwksStatKey{modTime: fi.ModTime().UnixNano(), size: fi.Size()}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st != nil {
		k.ino = st.Ino
	}
	return k, true
}

// Verify validates a raw JWT at time now and returns the verified core.Principal.
// Every error wraps gateway.ErrIdentity with a reason suitable for auditing.
func (v *Verifier) Verify(ctx context.Context, rawToken string, now time.Time) (core.Principal, error) {
	if rawToken == "" {
		return core.Principal{}, fmt.Errorf("%w: missing token", gateway.ErrIdentity)
	}
	if now.IsZero() {
		now = time.Now()
	}

	var matchedKey Key
	claims := jwt.MapClaims{}

	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{AlgEdDSA, AlgRS256}),
		jwt.WithTimeFunc(func() time.Time { return now }),
		jwt.WithLeeway(v.skew),
		jwt.WithIssuer(v.cfg.Issuer),
		jwt.WithAudience(v.cfg.Audience),
		jwt.WithExpirationRequired(),
	)

	tok, err := parser.ParseWithClaims(rawToken, claims, func(t *jwt.Token) (any, error) {
		k, err := v.selectKey(t)
		if err != nil {
			return nil, err
		}
		matchedKey = k
		return k.PublicKey, nil
	})
	if err != nil {
		return core.Principal{}, classifyJWTError(err)
	}
	if tok == nil || !tok.Valid {
		return core.Principal{}, fmt.Errorf("%w: invalid token", gateway.ErrIdentity)
	}

	expTime, err := claims.GetExpirationTime()
	if err != nil || expTime == nil {
		return core.Principal{}, fmt.Errorf("%w: missing exp", gateway.ErrIdentity)
	}
	iatTime, err := claims.GetIssuedAt()
	if err != nil || iatTime == nil {
		return core.Principal{}, fmt.Errorf("%w: missing iat", gateway.ErrIdentity)
	}
	if iatTime.After(now.Add(v.skew)) {
		return core.Principal{}, fmt.Errorf("%w: token used before iat", gateway.ErrIdentity)
	}
	ttl := expTime.Sub(iatTime.Time)
	if ttl <= 0 || ttl > v.cfg.MaxTTL {
		return core.Principal{}, fmt.Errorf("%w: token lifetime exceeds max ttl", gateway.ErrIdentity)
	}

	agentID, ok := stringClaim(claims, v.cfg.AgentClaim)
	if !ok {
		return core.Principal{}, fmt.Errorf("%w: missing agent claim %q", gateway.ErrIdentity, v.cfg.AgentClaim)
	}

	actor, hasAct, err := extractDelegation(claims)
	if err != nil {
		return core.Principal{}, err
	}
	if hasAct {
		// PROXY D7: if RFC 8693 act is present and authorised by may_act, the policy principal is the top-level actor.
		agentID = actor
	}

	if err := v.verifySenderConstraint(ctx, claims); err != nil {
		return core.Principal{}, err
	}

	jti, _ := stringClaim(claims, "jti")
	if v.cfg.ReplayMode == ReplaySingleUse {
		// Keep the jti marked until exp+skew: the JWT parser still accepts the token during the leeway window.
		if err := v.replay.CheckAndMark(v.cfg.Issuer, jti, expTime.Time.Add(v.skew), now); err != nil {
			return core.Principal{}, err
		}
	}

	return core.Principal{
		AgentID: agentID,
		TokenID: jti,
		KeyID:   matchedKey.ID,
		Actor:   actor,
		Scope:   core.Scope{AgentID: agentID},
	}, nil
}

func (v *Verifier) selectKey(t *jwt.Token) (Key, error) {
	for _, h := range forbiddenHeaders {
		if _, present := t.Header[h]; present {
			return Key{}, fmt.Errorf("%w: forbidden header %q", gateway.ErrIdentity, h)
		}
	}
	typ, _ := t.Header["typ"].(string)
	if typ != v.cfg.Typ {
		return Key{}, fmt.Errorf("%w: wrong typ %q", gateway.ErrIdentity, typ)
	}
	kid, _ := t.Header["kid"].(string)
	if kid == "" {
		return Key{}, fmt.Errorf("%w: missing kid", gateway.ErrIdentity)
	}
	k, ok := v.keys.Load().Lookup(kid)
	if !ok {
		return Key{}, fmt.Errorf("%w: unknown key", gateway.ErrIdentity)
	}
	alg := t.Method.Alg()
	if alg != k.Alg {
		return Key{}, fmt.Errorf("%w: algorithm %q does not match key algorithm %q", gateway.ErrIdentity, alg, k.Alg)
	}
	return k, nil
}

// verifySenderConstraint enforces RFC 8705 cnf.x5t#S256 (or a mandatory client certificate when configured)
// against the verified TLS client certificate thumbprint carried on ctx.
func (v *Verifier) verifySenderConstraint(ctx context.Context, claims jwt.MapClaims) error {
	raw, present := claims["cnf"]
	if !present || raw == nil {
		if v.cfg.RequireClientCert {
			return fmt.Errorf("%w: token missing cnf.x5t#S256", gateway.ErrIdentity)
		}
		return nil
	}
	cnf, ok := raw.(map[string]any)
	if !ok {
		return fmt.Errorf("%w: malformed cnf claim", gateway.ErrIdentity)
	}
	rawThumb, ok := cnf["x5t#S256"]
	if !ok {
		return fmt.Errorf("%w: malformed cnf claim: missing x5t#S256", gateway.ErrIdentity)
	}
	expected, ok := rawThumb.(string)
	if !ok || expected == "" {
		return fmt.Errorf("%w: malformed cnf.x5t#S256", gateway.ErrIdentity)
	}
	actual := core.ClientCertThumbprint(ctx)
	if actual == "" {
		return fmt.Errorf("%w: client certificate required for cnf.x5t#S256", gateway.ErrIdentity)
	}
	if subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) != 1 {
		return fmt.Errorf("%w: client certificate does not match cnf.x5t#S256", gateway.ErrIdentity)
	}
	return nil
}

func classifyJWTError(err error) error {
	if errors.Is(err, gateway.ErrIdentity) {
		return err
	}
	switch {
	case errors.Is(err, jwt.ErrTokenExpired):
		return fmt.Errorf("%w: expired", gateway.ErrIdentity)
	case errors.Is(err, jwt.ErrTokenNotValidYet):
		return fmt.Errorf("%w: not valid yet", gateway.ErrIdentity)
	case errors.Is(err, jwt.ErrTokenInvalidIssuer):
		return fmt.Errorf("%w: wrong issuer", gateway.ErrIdentity)
	case errors.Is(err, jwt.ErrTokenInvalidAudience):
		return fmt.Errorf("%w: wrong audience", gateway.ErrIdentity)
	case errors.Is(err, jwt.ErrTokenSignatureInvalid), errors.Is(err, jwt.ErrEd25519Verification):
		return fmt.Errorf("%w: bad signature", gateway.ErrIdentity)
	case errors.Is(err, jwt.ErrTokenUnverifiable):
		return fmt.Errorf("%w: unverifiable token: %v", gateway.ErrIdentity, err)
	default:
		return fmt.Errorf("%w: %v", gateway.ErrIdentity, err)
	}
}

// extractDelegation validates RFC 8693 act + may_act claims.
// If act is absent, returns ("", false, nil).
// If act is present, may_act must authorise the top-level actor (act.sub), else an ErrIdentity error is returned.
func extractDelegation(claims jwt.MapClaims) (actor string, hasAct bool, err error) {
	rawAct, present := claims["act"]
	if !present {
		return "", false, nil
	}
	actObj, ok := rawAct.(map[string]any)
	if !ok {
		return "", false, fmt.Errorf("%w: malformed act claim", gateway.ErrIdentity)
	}
	actSub, ok := actObj["sub"].(string)
	if !ok || actSub == "" {
		return "", false, fmt.Errorf("%w: act claim missing sub", gateway.ErrIdentity)
	}
	rawMayAct, ok := claims["may_act"]
	if !ok {
		return "", false, fmt.Errorf("%w: act present without may_act", gateway.ErrIdentity)
	}
	if !mayActAuthorises(rawMayAct, actSub) {
		return "", false, fmt.Errorf("%w: actor not authorised by may_act", gateway.ErrIdentity)
	}
	return actSub, true, nil
}

func mayActAuthorises(raw any, actor string) bool {
	switch v := raw.(type) {
	case map[string]any:
		sub, _ := v["sub"].(string)
		return sub == actor
	case []any:
		for _, item := range v {
			if m, ok := item.(map[string]any); ok {
				if sub, _ := m["sub"].(string); sub == actor {
					return true
				}
			}
		}
	}
	return false
}

func stringClaim(claims jwt.MapClaims, name string) (string, bool) {
	raw, ok := claims[name]
	if !ok {
		return "", false
	}
	s, ok := raw.(string)
	return s, ok && s != ""
}
