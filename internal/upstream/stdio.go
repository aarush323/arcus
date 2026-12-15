package upstream

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/gateway"
	"github.com/aarush323/zscalerthon/internal/jsonrpc"
)

const (
	// DefaultStdioMaxLineBytes is the upstream stdio line cap (8 MiB, PROXY D15).
	DefaultStdioMaxLineBytes = 8 << 20
	// DefaultMaxSessionsPerPrincipal caps stateful stdio children per agent (PROXY D3).
	DefaultMaxSessionsPerPrincipal = 4
	// DefaultIdleTimeout stops idle stdio children after 10 minutes (PROXY D3).
	DefaultIdleTimeout = 10 * time.Minute
	// DefaultShutdownWaitStdin is the stdin-close grace period (PROXY D3).
	DefaultShutdownWaitStdin = 3 * time.Second
	// DefaultShutdownWaitTerm is the SIGTERM grace period before SIGKILL (PROXY D3).
	DefaultShutdownWaitTerm = 2 * time.Second
	// DefaultBackoffMin is the initial restart backoff (PROXY D3).
	DefaultBackoffMin = 1 * time.Second //nolint:revive // "Min" is minimum (pairs with DefaultBackoffMax), not minutes
	// DefaultBackoffMax is the maximum restart backoff (PROXY D3).
	DefaultBackoffMax = 30 * time.Second
	// DefaultStderrBytesPerSec caps logged stderr volume per child (64 KiB/s, PROXY D3).
	DefaultStderrBytesPerSec = 64 << 10
)

// StdioConfig configures the upstream stdio supervisor (PROXY D3, D15).
type StdioConfig struct {
	Cmd                     []string // argv executed without a shell
	EnvPassthrough          []string // env var names copied from BaseEnv (never ZT_*)
	BaseEnv                 []string // optional; defaults to os.Environ() when nil
	MaxLineBytes            int      // default 8 MiB
	MaxDepth                int      // default 64
	MaxSessionsPerPrincipal int      // default 4
	IdleTimeout             time.Duration
	ShutdownWaitStdin       time.Duration
	ShutdownWaitTerm        time.Duration
	BackoffMin              time.Duration
	BackoffMax              time.Duration
	StderrBytesPerSec       int
	Logger                  *slog.Logger
}

type childKey struct {
	agentID string
	session string
}

// StdioClient implements gateway.Upstream by supervising isolated stdio child processes
// per principal (stateless) or per (principal, session) (stateful) (PROXY D3).
type StdioClient struct {
	cfg      StdioConfig
	log      *slog.Logger
	env      []string
	mu       sync.Mutex
	children map[childKey]*stdioChild
	backoff  map[childKey]*restartState
	closed   bool
	stopCh   chan struct{}
	reapWG   sync.WaitGroup
}

type restartState struct {
	failures  int
	nextStart time.Time
}

// NewStdioClient validates cfg and returns a StdioClient.
func NewStdioClient(cfg StdioConfig) (*StdioClient, error) {
	if len(cfg.Cmd) == 0 || cfg.Cmd[0] == "" {
		return nil, errors.New("stdio upstream requires a non-empty argv command")
	}
	if cfg.MaxLineBytes <= 0 {
		cfg.MaxLineBytes = DefaultStdioMaxLineBytes
	}
	if cfg.MaxDepth <= 0 {
		cfg.MaxDepth = DefaultMaxDepth
	}
	if cfg.MaxSessionsPerPrincipal <= 0 {
		cfg.MaxSessionsPerPrincipal = DefaultMaxSessionsPerPrincipal
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = DefaultIdleTimeout
	}
	if cfg.ShutdownWaitStdin <= 0 {
		cfg.ShutdownWaitStdin = DefaultShutdownWaitStdin
	}
	if cfg.ShutdownWaitTerm <= 0 {
		cfg.ShutdownWaitTerm = DefaultShutdownWaitTerm
	}
	if cfg.BackoffMin <= 0 {
		cfg.BackoffMin = DefaultBackoffMin
	}
	if cfg.BackoffMax <= 0 {
		cfg.BackoffMax = DefaultBackoffMax
	}
	if cfg.StderrBytesPerSec <= 0 {
		cfg.StderrBytesPerSec = DefaultStderrBytesPerSec
	}
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	baseEnv := cfg.BaseEnv
	if baseEnv == nil {
		baseEnv = os.Environ() //nolint:forbidigo // not configuration: the child's environment, filtered to the EnvPassthrough allowlist by buildChildEnv
	}
	c := &StdioClient{
		cfg:      cfg,
		log:      log,
		env:      buildChildEnv(baseEnv, cfg.EnvPassthrough),
		children: make(map[childKey]*stdioChild),
		backoff:  make(map[childKey]*restartState),
		stopCh:   make(chan struct{}),
	}
	c.reapWG.Add(1)
	go c.reapIdleLoop()
	return c, nil
}

// buildChildEnv constructs the minimal child environment: PATH, HOME=/tmp, and only
// explicitly allowed passthrough variables. No ZT_* variable is ever inherited (PROXY D3).
func buildChildEnv(baseEnv, passthrough []string) []string {
	allowed := make(map[string]struct{}, len(passthrough))
	for _, name := range passthrough {
		if name == "" || name == "HOME" || strings.HasPrefix(name, "ZT_") {
			continue
		}
		allowed[name] = struct{}{}
	}
	var pathVal string
	extra := make([]string, 0, len(allowed))
	for _, kv := range baseEnv {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || strings.HasPrefix(k, "ZT_") {
			continue
		}
		if k == "PATH" {
			pathVal = v
			continue
		}
		if _, ok := allowed[k]; ok {
			extra = append(extra, k+"="+v)
		}
	}
	env := make([]string, 0, len(extra)+2)
	if pathVal != "" {
		env = append(env, "PATH="+pathVal)
	}
	env = append(env, "HOME=/tmp")
	env = append(env, extra...)
	return env
}

// Send forwards one request to the principal's isolated stdio child and waits for the matching response.
func (c *StdioClient) Send(ctx context.Context, req gateway.UpstreamRequest, onNotify func(*jsonrpc.Message) error) (gateway.UpstreamResponse, error) {
	if req.Msg == nil {
		return gateway.UpstreamResponse{}, fmt.Errorf("%w: nil request message", gateway.ErrUpstreamProtocol)
	}
	key := c.keyFor(req.Principal, req.Era, req.Session)
	child, err := c.getOrStart(ctx, key)
	if err != nil {
		return gateway.UpstreamResponse{}, err
	}
	resp, err := child.call(ctx, req.Msg, onNotify)
	if err == nil {
		c.resetBackoff(key)
	}
	return resp, err
}

// Notify sends a client→server notification to the principal's stdio child.
func (c *StdioClient) Notify(ctx context.Context, p core.Principal, era core.Era, session string, n *jsonrpc.Message) error {
	if n == nil {
		return nil
	}
	key := c.keyFor(p, era, session)
	child, err := c.getOrStart(ctx, key)
	if err != nil {
		return err
	}
	return child.writeMessage(n)
}

// CloseSession shuts down the child associated with (p, session).
func (c *StdioClient) CloseSession(_ context.Context, p core.Principal, session string) error {
	key := childKey{agentID: p.AgentID, session: session}
	c.mu.Lock()
	child := c.children[key]
	delete(c.children, key)
	c.mu.Unlock()
	if child != nil {
		child.shutdown()
	}
	return nil
}

// Close stops the idle reaper and shuts down all active stdio children following the spec sequence.
func (c *StdioClient) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	close(c.stopCh)
	children := make([]*stdioChild, 0, len(c.children))
	for k, ch := range c.children {
		children = append(children, ch)
		delete(c.children, k)
	}
	c.mu.Unlock()

	c.reapWG.Wait()
	var wg sync.WaitGroup
	for _, ch := range children {
		wg.Add(1)
		go func(ch *stdioChild) {
			defer wg.Done()
			ch.shutdown()
		}(ch)
	}
	wg.Wait()
	return nil
}

func (c *StdioClient) keyFor(p core.Principal, era core.Era, session string) childKey {
	if era.Stateless {
		return childKey{agentID: p.AgentID}
	}
	return childKey{agentID: p.AgentID, session: session}
}

func (c *StdioClient) getOrStart(ctx context.Context, key childKey) (*stdioChild, error) {
	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return nil, fmt.Errorf("%w: stdio client closed", gateway.ErrUpstreamUnavailable)
		}
		if ch, ok := c.children[key]; ok && !ch.isDead() {
			ch.touch()
			c.mu.Unlock()
			return ch, nil
		}
		// Check backoff before spawning a replacement child.
		var wait time.Duration
		if rs, ok := c.backoff[key]; ok && time.Now().Before(rs.nextStart) {
			wait = time.Until(rs.nextStart)
		}
		if wait > 0 {
			c.mu.Unlock()
			timer := time.NewTimer(wait)
			select {
			case <-timer.C:
				continue
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-c.stopCh:
				timer.Stop()
				return nil, fmt.Errorf("%w: stdio client closed", gateway.ErrUpstreamUnavailable)
			}
		}

		// Enforce max stateful sessions per principal.
		if key.session != "" && c.countPrincipalSessionsLocked(key.agentID) >= c.cfg.MaxSessionsPerPrincipal {
			c.mu.Unlock()
			return nil, fmt.Errorf("%w: principal %q reached max stdio sessions (%d)", gateway.ErrUpstreamUnavailable, key.agentID, c.cfg.MaxSessionsPerPrincipal)
		}

		ch, err := c.spawnChild(key)
		if err != nil {
			c.recordFailureLocked(key)
			c.mu.Unlock()
			return nil, fmt.Errorf("%w: start upstream child: %v", gateway.ErrUpstreamUnavailable, err)
		}
		c.children[key] = ch
		c.mu.Unlock()
		return ch, nil
	}
}

func (c *StdioClient) countPrincipalSessionsLocked(agentID string) int {
	n := 0
	for k, ch := range c.children {
		if k.agentID == agentID && !ch.isDead() {
			n++
		}
	}
	return n
}

func (c *StdioClient) onChildExit(key childKey, ch *stdioChild, framingErr bool) {
	c.mu.Lock()
	if c.children[key] == ch {
		delete(c.children, key)
	}
	if !c.closed {
		c.recordFailureLocked(key)
	}
	c.mu.Unlock()
	if framingErr {
		c.log.Warn("upstream_protocol_error", "agent", key.agentID, "session", key.session)
	}
}

func (c *StdioClient) recordFailureLocked(key childKey) {
	rs := c.backoff[key]
	if rs == nil {
		rs = &restartState{}
		c.backoff[key] = rs
	}
	rs.failures++
	delay := c.cfg.BackoffMin
	for i := 1; i < rs.failures && delay < c.cfg.BackoffMax; i++ {
		delay *= 2
		if delay > c.cfg.BackoffMax {
			delay = c.cfg.BackoffMax
		}
	}
	rs.nextStart = time.Now().Add(delay)
}

func (c *StdioClient) resetBackoff(key childKey) {
	c.mu.Lock()
	delete(c.backoff, key)
	c.mu.Unlock()
}

func (c *StdioClient) reapIdleLoop() {
	defer c.reapWG.Done()
	interval := c.cfg.IdleTimeout / 2
	if interval < 50*time.Millisecond {
		interval = 50 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-c.stopCh:
			return
		case now := <-ticker.C:
			var expired []*stdioChild
			c.mu.Lock()
			for k, ch := range c.children {
				if ch.idleSince(now) >= c.cfg.IdleTimeout {
					expired = append(expired, ch)
					delete(c.children, k)
				}
			}
			c.mu.Unlock()
			for _, ch := range expired {
				ch.shutdown()
			}
		}
	}
}

type callResult struct {
	resp gateway.UpstreamResponse
	err  error
}

type pendingCall struct {
	resCh    chan callResult
	onNotify func(*jsonrpc.Message) error
}

type stdioChild struct {
	parent  *StdioClient
	key     childKey
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	writeMu sync.Mutex

	mu       sync.Mutex
	pending  map[jsonrpc.ID]*pendingCall
	lastUsed time.Time
	dead     bool
	stopOnce sync.Once
	exited   chan struct{}
}

func (c *StdioClient) spawnChild(key childKey) (*stdioChild, error) {
	// G204: the upstream argv is the operator's configuration. noctx: the child outlives any one request; its
	// lifetime is the graceful stdin-close / SIGTERM / SIGKILL shutdown (PROXY D3), not a context.
	cmd := exec.Command(c.cfg.Cmd[0], c.cfg.Cmd[1:]...) //nolint:gosec,noctx // see the comment above
	cmd.Env = append([]string(nil), c.env...)

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}

	ch := &stdioChild{
		parent:   c,
		key:      key,
		cmd:      cmd,
		stdin:    stdin,
		pending:  make(map[jsonrpc.ID]*pendingCall),
		lastUsed: time.Now(),
		exited:   make(chan struct{}),
	}
	go ch.drainStderr(stderr)
	go ch.readLoop(stdout)
	return ch, nil
}

func (ch *stdioChild) touch() {
	ch.mu.Lock()
	ch.lastUsed = time.Now()
	ch.mu.Unlock()
}

func (ch *stdioChild) idleSince(now time.Time) time.Duration {
	ch.mu.Lock()
	defer ch.mu.Unlock()
	if len(ch.pending) > 0 {
		return 0
	}
	return now.Sub(ch.lastUsed)
}

func (ch *stdioChild) isDead() bool {
	ch.mu.Lock()
	defer ch.mu.Unlock()
	return ch.dead
}

func (ch *stdioChild) writeMessage(m *jsonrpc.Message) error {
	encoded := m.Encode()
	line := make([]byte, len(encoded)+1)
	copy(line, encoded)
	line[len(encoded)] = '\n'

	ch.writeMu.Lock()
	defer ch.writeMu.Unlock()
	_, err := ch.stdin.Write(line)
	return err
}

func (ch *stdioChild) call(ctx context.Context, req *jsonrpc.Message, onNotify func(*jsonrpc.Message) error) (gateway.UpstreamResponse, error) {
	pc := &pendingCall{
		resCh:    make(chan callResult, 1),
		onNotify: onNotify,
	}
	ch.mu.Lock()
	if ch.dead {
		ch.mu.Unlock()
		return gateway.UpstreamResponse{}, fmt.Errorf("%w: stdio child exited", gateway.ErrUpstreamUnavailable)
	}
	ch.pending[req.ID] = pc
	ch.lastUsed = time.Now()
	ch.mu.Unlock()

	if err := ch.writeMessage(req); err != nil {
		ch.mu.Lock()
		delete(ch.pending, req.ID)
		ch.mu.Unlock()
		return gateway.UpstreamResponse{}, fmt.Errorf("%w: write to stdio child: %v", gateway.ErrUpstreamUnavailable, err)
	}

	select {
	case res := <-pc.resCh:
		ch.touch()
		return res.resp, res.err
	case <-ctx.Done():
		ch.mu.Lock()
		delete(ch.pending, req.ID)
		ch.mu.Unlock()
		return gateway.UpstreamResponse{}, ctx.Err()
	}
}

func (ch *stdioChild) readLoop(stdout io.Reader) {
	br := bufio.NewReaderSize(stdout, 64<<10)
	var (
		failErr    error
		framingErr bool
	)

	for {
		line, tooLong, err := readBoundedStdioLine(br, ch.parent.cfg.MaxLineBytes)
		if tooLong {
			framingErr = true
			failErr = fmt.Errorf("%w: upstream stdio line exceeded %d bytes", gateway.ErrUpstreamProtocol, ch.parent.cfg.MaxLineBytes)
			break
		}
		if err != nil && !errors.Is(err, io.EOF) {
			failErr = fmt.Errorf("%w: read stdout: %v", gateway.ErrUpstreamUnavailable, err)
			break
		}
		line = bytes.TrimSuffix(line, []byte{'\r'})
		if len(bytes.TrimSpace(line)) > 0 {
			msg, perr := jsonrpc.Parse(line, jsonrpc.Limits{
				MaxBytes: ch.parent.cfg.MaxLineBytes,
				MaxDepth: ch.parent.cfg.MaxDepth,
			})
			if perr != nil {
				framingErr = true
				failErr = fmt.Errorf("%w: %v", gateway.ErrUpstreamProtocol, perr)
				break
			}
			ch.dispatch(msg, len(line))
		}
		if errors.Is(err, io.EOF) {
			failErr = fmt.Errorf("%w: stdio child closed stdout", gateway.ErrUpstreamUnavailable)
			break
		}
	}

	ch.failAllPending(failErr)
	ch.parent.onChildExit(ch.key, ch, framingErr)
	ch.shutdown()
}

func (ch *stdioChild) dispatch(msg *jsonrpc.Message, rawBytes int) {
	if msg.Kind == jsonrpc.KindResult || msg.Kind == jsonrpc.KindError {
		ch.mu.Lock()
		pc, ok := ch.pending[msg.ID]
		if ok {
			delete(ch.pending, msg.ID)
		}
		ch.mu.Unlock()
		if ok {
			pc.resCh <- callResult{
				resp: gateway.UpstreamResponse{Msg: msg, Bytes: rawBytes},
			}
		}
		return
	}

	// Notification: deliver to active in-flight calls that registered onNotify.
	ch.mu.Lock()
	active := make([]*pendingCall, 0, len(ch.pending))
	activeIDs := make([]jsonrpc.ID, 0, len(ch.pending))
	for id, pc := range ch.pending {
		if pc.onNotify != nil {
			active = append(active, pc)
			activeIDs = append(activeIDs, id)
		}
	}
	ch.mu.Unlock()

	for i, pc := range active {
		if err := pc.onNotify(msg); err != nil {
			ch.mu.Lock()
			if cur, ok := ch.pending[activeIDs[i]]; ok && cur == pc {
				delete(ch.pending, activeIDs[i])
			}
			ch.mu.Unlock()
			select {
			case pc.resCh <- callResult{err: err}:
			default:
			}
		}
	}
}

func (ch *stdioChild) failAllPending(err error) {
	ch.mu.Lock()
	ch.dead = true
	pending := ch.pending
	ch.pending = make(map[jsonrpc.ID]*pendingCall)
	ch.mu.Unlock()

	for _, pc := range pending {
		select {
		case pc.resCh <- callResult{err: err}:
		default:
		}
	}
}

// shutdown follows the MCP spec sequence (PROXY D3):
// close stdin -> wait 3s -> SIGTERM -> wait 2s -> SIGKILL.
func (ch *stdioChild) shutdown() {
	ch.stopOnce.Do(func() {
		ch.failAllPending(fmt.Errorf("%w: stdio child shutting down", gateway.ErrUpstreamUnavailable))

		ch.writeMu.Lock()
		_ = ch.stdin.Close()
		ch.writeMu.Unlock()

		waitDone := make(chan struct{})
		go func() {
			_ = ch.cmd.Wait()
			close(waitDone)
			close(ch.exited)
		}()

		stdinTimer := time.NewTimer(ch.parent.cfg.ShutdownWaitStdin)
		select {
		case <-waitDone:
			stdinTimer.Stop()
			return
		case <-stdinTimer.C:
		}

		if ch.cmd.Process != nil {
			_ = ch.cmd.Process.Signal(syscall.SIGTERM)
		}

		termTimer := time.NewTimer(ch.parent.cfg.ShutdownWaitTerm)
		select {
		case <-waitDone:
			termTimer.Stop()
			return
		case <-termTimer.C:
		}

		if ch.cmd.Process != nil {
			_ = ch.cmd.Process.Kill()
		}
		<-waitDone
	})
}

// stderrSecretPatterns redacts common credential formats from child stderr before logging (ARC-10).
var (
	reStderrBearer = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{4,}`)
	reStderrJWT    = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)
	reStderrTokens = regexp.MustCompile(`\b(?:sk-[A-Za-z0-9_-]{12,}|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{16,}|(?:AKIA|ASIA)[0-9A-Z]{16})\b`)
	reStderrKV     = regexp.MustCompile(`(?i)\b(password|passwd|pwd|token|secret|api_key|apikey|access_key|client_secret|authorization)\s*([=:])\s*(?:"[^"]*"|'[^']*'|[^\s,;]+)`)
)

func redactStderr(line string) string {
	s := reStderrBearer.ReplaceAllString(line, "Bearer [REDACTED]")
	s = reStderrJWT.ReplaceAllString(s, "[REDACTED]")
	s = reStderrTokens.ReplaceAllString(s, "[REDACTED]")
	s = reStderrKV.ReplaceAllString(s, "${1}${2}[REDACTED]")
	return s
}

// drainStderr continuously reads child stderr and logs lines prefixed with the child key,
// redacting secrets/tokens and capping at StderrBytesPerSec so noisy children cannot flood broker logs (PROXY D3, ARC-10).
func (ch *stdioChild) drainStderr(stderr io.Reader) {
	br := bufio.NewReaderSize(stderr, 8<<10)
	capPerSec := ch.parent.cfg.StderrBytesPerSec
	windowStart := time.Now()
	logged := 0

	for {
		line, err := br.ReadString('\n')
		if len(line) > 0 {
			now := time.Now()
			if now.Sub(windowStart) >= time.Second {
				windowStart = now
				logged = 0
			}
			if logged < capPerSec {
				raw := strings.TrimRight(line, "\r\n")
				if len(raw) > 64<<10 {
					raw = raw[:64<<10]
				}
				msg := redactStderr(raw)
				if len(msg) > capPerSec-logged {
					msg = msg[:capPerSec-logged]
				}
				logged += len(msg)
				ch.parent.log.Info("upstream stderr", "agent", ch.key.agentID, "session", ch.key.session, "line", msg)
			}
		}
		if err != nil {
			return
		}
	}
}

func readBoundedStdioLine(br *bufio.Reader, maxBytes int) (line []byte, tooLong bool, err error) {
	var buf []byte
	for {
		frag, rerr := br.ReadSlice('\n')
		hasNL := len(frag) > 0 && frag[len(frag)-1] == '\n'
		if hasNL {
			frag = frag[:len(frag)-1]
		}
		if !tooLong {
			if len(buf)+len(frag) > maxBytes {
				tooLong = true
				buf = nil
			} else if len(frag) > 0 {
				buf = append(buf, frag...)
			}
		}
		if rerr == nil {
			return buf, tooLong, nil
		}
		if errors.Is(rerr, bufio.ErrBufferFull) {
			continue
		}
		return buf, tooLong, rerr
	}
}
