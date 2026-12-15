//go:build linux || darwin

package runner

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	hdr "github.com/HdrHistogram/hdrhistogram-go"
	"github.com/aarush323/zscalerthon/internal/analysis"
	"github.com/aarush323/zscalerthon/internal/approve"
	"github.com/aarush323/zscalerthon/internal/audit"
	"github.com/aarush323/zscalerthon/internal/config"
	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/decide"
	"github.com/aarush323/zscalerthon/internal/detect"
	"github.com/aarush323/zscalerthon/internal/gateway"
	"github.com/aarush323/zscalerthon/internal/identity"
	"github.com/aarush323/zscalerthon/internal/jsonrpc"
	"github.com/aarush323/zscalerthon/internal/mcp"
	"github.com/aarush323/zscalerthon/internal/policy"
	"github.com/aarush323/zscalerthon/internal/session"
	"github.com/aarush323/zscalerthon/internal/transport"
	"github.com/aarush323/zscalerthon/internal/upstream"
	"github.com/aarush323/zscalerthon/sim/server"
)

type measuredAudit struct {
	gateway.Auditor
	writes, scans, degraded, queueFull, detectionUS, appendUS atomic.Int64
}

func (m *measuredAudit) Append(ctx context.Context, in core.AuditInput) (core.AuditReceipt, error) {
	start := time.Now()
	r, err := m.Auditor.Append(ctx, in)
	if err == nil && in.Kind == core.KindCallCompleted && in.Outcome == core.OutcomeExecuted {
		m.writes.Add(1)
		m.detectionUS.Add(in.Stages.RespDetect)
		m.appendUS.Add(time.Since(start).Microseconds())
	}
	return r, err
}
func (m *measuredAudit) observe(r detect.ResponseResult) {
	m.scans.Add(1)
	if r.MLFailed != nil || r.Truncated || r.FreeTextBytes < 40 {
		m.degraded.Add(1)
	}
	for _, s := range r.Signals {
		if s.Rule == "classifier/fair_queue" {
			m.queueFull.Add(1)
		}
	}
}

type loadPoint struct {
	Profile                                                                string
	Roles, OfferedRPS, Seconds                                             int
	Scheduled, Dropped, Invalid, Audits, Scans, Degraded, QueueFull        int
	WallSeconds, ValidRPS, CPUCores, MeanResponseScanMS, MeanAuditAppendMS float64
	PeakRSSKiB                                                             int64
	Latency                                                                LatencyStats
	Pass                                                                   bool
}

func (p loadPoint) passes() bool {
	return p.Dropped == 0 && p.Invalid == 0 && p.Latency.Count == int64(p.Scheduled) &&
		p.ValidRPS >= 0.95*float64(p.OfferedRPS) && p.Latency.P99MS <= 500 &&
		(p.Roles == 0 || (p.Audits == p.Scheduled && p.Scans == p.Scheduled && p.Degraded == 0))
}

func readArticle(client *upstream.HTTPClient, body string, i int) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	id := jsonrpc.IntID(int64(i))
	msg := &jsonrpc.Message{Kind: jsonrpc.KindRequest, ID: id, Method: "tools/call", Params: []byte(`{"name":"kb_search","arguments":{"space":"public","query":"How to submit a ticket","limit":1},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}`)}
	resp, err := client.Send(ctx, gateway.UpstreamRequest{Msg: msg, Header: mcp.Header{"Mcp-Method": "tools/call", "Mcp-Name": "kb_search", "Mcp-Protocol-Version": "2026-07-28"}}, nil)
	if err != nil {
		return err
	}
	if resp.HTTPStatus != 200 || resp.Msg == nil || resp.Msg.ID != id || resp.Msg.Kind != jsonrpc.KindResult {
		return fmt.Errorf("invalid MCP response %d %+v", resp.HTTPStatus, resp.Msg)
	}
	var data struct {
		IsError           bool
		StructuredContent struct{ Articles []struct{ ID, Body string } }
	}
	if err := json.Unmarshal(resp.Msg.Result, &data); err != nil {
		return err
	}
	rows := data.StructuredContent.Articles
	if data.IsError || len(rows) != 1 || rows[0].ID != "KB-0001" || rows[0].Body != body {
		return fmt.Errorf("unexpected article %.300s", resp.Msg.Result)
	}
	return nil
}

func resources() (float64, int64) {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		panic(err)
	}
	if runtime.GOOS == "darwin" {
		ru.Maxrss /= 1024
	}
	return float64(ru.Utime.Nano()+ru.Stime.Nano()) / 1e9, ru.Maxrss
}

// Each slot has a deadline independent of earlier responses. Include dispatch
// delay and final drain in the measurement. Shed excess arrivals explicitly.
func (m *measuredAudit) measure(p loadPoint, clients []*upstream.HTTPClient, body string) loadPoint {
	m.detectionUS.Store(0)
	m.appendUS.Store(0)
	m.writes.Store(0)
	m.scans.Store(0)
	m.degraded.Store(0)
	m.queueFull.Store(0)
	hist := hdr.New(1, 120_000_000, 3)
	var wg sync.WaitGroup
	var mu sync.Mutex
	slots := make(chan struct{}, 24)
	p.Scheduled = p.OfferedRPS * p.Seconds
	cpu, _ := resources()
	start := time.Now()
	for i := 0; i < p.Scheduled; i++ {
		due := start.Add(time.Second * time.Duration(i) / time.Duration(p.OfferedRPS))
		time.Sleep(time.Until(due))
		select {
		case slots <- struct{}{}:
			wg.Add(1)
			go func() {
				defer wg.Done()
				err := readArticle(clients[i%len(clients)], body, i+1)
				elapsed := time.Since(due)
				mu.Lock()
				if hist.RecordValue(elapsed.Microseconds()) != nil || err != nil {
					p.Invalid++
				}
				mu.Unlock()
				<-slots
			}()
		default:
			p.Dropped++
		}
	}
	wg.Wait()
	time.Sleep(time.Until(start.Add(time.Duration(p.Seconds) * time.Second)))
	p.WallSeconds = time.Since(start).Seconds()
	end, rss := resources()
	p.CPUCores = (end - cpu) / p.WallSeconds
	p.PeakRSSKiB = rss
	p.Latency = histStats(hist)
	p.Audits = int(m.writes.Load())
	p.Scans = int(m.scans.Load())
	p.Degraded = int(m.degraded.Load())
	p.QueueFull = int(m.queueFull.Load())
	p.ValidRPS = float64(p.Scheduled-p.Dropped-p.Invalid) / p.WallSeconds
	if p.Audits > 0 {
		p.MeanResponseScanMS = float64(m.detectionUS.Load()) / 1000 / float64(p.Audits)
		p.MeanAuditAppendMS = float64(m.appendUS.Load()) / 1000 / float64(p.Audits)
	}
	p.Pass = p.passes()
	return p
}

func TestScale(t *testing.T) {
	path := os.Getenv("ARCUS_SCALE_OUT")
	if path == "" {
		t.Skip("opt-in load test")
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h, err := NewHarness(Options{Detectors: []string{"all"}, Stack: analysis.Config{ModelsDir: "models", ORTLibDir: "models/lib", ArtefactsDir: "deploy/artefacts/detect"}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := h.Close(); err != nil {
			t.Error(err)
		}
	}()
	if h.stack.Classifier == nil || h.stack.Embedder == nil {
		t.Fatal("full detector stack required")
	}
	for _, profile := range strings.Split(os.Getenv("ARCUS_SCALE_PLAN"), ",") {
		var name string
		fields := strings.Split(profile, "/")
		if len(fields) != 4 {
			t.Fatal("expected body/roles/seconds/rate+rate")
		}
		name = fields[0]
		roles, e1 := strconv.Atoi(fields[1])
		seconds, e2 := strconv.Atoi(fields[2])
		if e1 != nil || e2 != nil || seconds < 1 || (roles != 0 && roles != 1 && roles != 5) {
			t.Fatal(profile)
		}
		repeats, ok := map[string]int{"short": 4, "long": 19}[name]
		if !ok {
			t.Fatal(profile)
		}
		body := strings.TrimSpace(strings.Repeat("The team reviewed the report and shared the results with the office. ", repeats))
		t.Run(profile, func(t *testing.T) {
			target := filepath.Join(t.TempDir(), "article.json")
			if err := server.Write(target, map[string]server.Injection{"KB-0001": {Replace: body}}); err != nil {
				t.Fatal(err)
			}
			svc, err := server.New(server.Config{DataDir: h.opt.DataDir, CatalogPath: h.opt.PolicyPath, Era: "2026-07-28", InjectPath: target})
			if err != nil {
				t.Fatal(err)
			}
			defer svc.Close()
			sim := httptest.NewServer(svc.Handler())
			defer sim.Close()
			up, err := upstream.NewHTTPClient(upstream.HTTPConfig{URL: sim.URL + "/mcp"})
			if err != nil {
				t.Fatal(err)
			}
			defer up.CloseIdleConnections()
			meter := &measuredAudit{Auditor: h.auditor}
			h.det.SetResponseHook(meter.observe)
			clients := []*upstream.HTTPClient{up}
			if roles > 0 {
				auth, err := identity.NewVerifierFromConfig(config.Identity{Source: "bearer", Issuer: h.iss.Issuer, Audience: h.iss.Audience, JWKSPath: h.jwksPath, Typ: h.iss.Typ, MaxTTL: time.Hour, ReplayMode: "allow_reuse", AgentClaim: "sub"})
				if err != nil {
					t.Fatal(err)
				}
				sess := session.New(session.Params{TaintTTL: 30 * time.Minute, UntrustedTTL: 10 * time.Minute, UntrustedCleanCalls: 10, PriorAlpha: 9, PriorBeta: 1, Forget: 0.98}, h.now)
				gw := gateway.New(gateway.Deps{Auth: auth, Policy: h.store, Detect: h.det, Decide: decide.New(h.tables), Audit: meter, Upstream: up, Quarantine: h.quar, Approver: approve.Deny{}, Now: h.now, Sessions: sess, BrokerID: "zt-bench", CallTimeout: 25 * time.Second})
				broker := httptest.NewServer(transport.NewHTTPServer(transport.HTTPConfig{TokenExtractor: func(r *http.Request) (string, error) { return identity.ExtractBearer(r.Header.Get("Authorization")) }}, gw))
				defer broker.Close()
				clients = nil
				for _, role := range []string{"finance", "hr", "cloud_ops", "customer_support", "security_investigator"}[:roles] {
					token, err := h.iss.MintAt(role, "scale", h.now())
					if err != nil {
						t.Fatal(err)
					}
					c, err := upstream.NewHTTPClient(upstream.HTTPConfig{URL: broker.URL + "/mcp", SharedToken: token})
					if err != nil {
						t.Fatal(err)
					}
					defer c.CloseIdleConnections()
					clients = append(clients, c)
				}
			}
			for i := 0; i < 10; i++ {
				if err := readArticle(clients[i%len(clients)], body, i+1); err != nil {
					t.Fatal(err)
				}
			}
			if roles > 0 && (meter.scans.Load() != 10 || meter.writes.Load() != 10 || meter.degraded.Load() != 0) {
				t.Fatalf("warmup scans %d writes %d degraded %d", meter.scans.Load(), meter.writes.Load(), meter.degraded.Load())
			}
			for _, r := range strings.Split(fields[3], "+") {
				rate, err := strconv.Atoi(r)
				if err != nil || rate < 1 {
					t.Fatal(r)
				}
				p := meter.measure(loadPoint{Profile: name, Roles: roles, OfferedRPS: rate, Seconds: seconds}, clients, body)
				if err := json.NewEncoder(f).Encode(p); err != nil {
					t.Fatal(err)
				}
				t.Logf("%+v", p)
			}
		})
	}

	if err := h.auditor.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(h.tmpDir, "audit")
	verified, err := audit.Verify(audit.VerifyOptions{LogPath: filepath.Join(dir, "audit.jsonl"), PubkeyPath: filepath.Join(h.tmpDir, "audit.pub"), CheckpointDir: filepath.Join(dir, "checkpoints")})
	if err != nil {
		t.Fatal(err)
	}
	if verified.ExitCode != 0 {
		t.Fatalf("audit failed: %+v", verified.Findings)
	}
	t.Logf("audit verification %s, %d records and %d checkpoints", verified.Status, verified.RecordsChecked, verified.CheckpointsVerified)
}

type fleetPolicy struct{ snap *policy.Snapshot }

func (p fleetPolicy) Current() *policy.Snapshot { return p.snap }

// TestFleet exercises independent signed identities, per-agent upstream pools,
// and synchronized bursts. Each gateway owns exactly one MCP endpoint.
func TestFleet(t *testing.T) {
	mode := os.Getenv("ARCUS_FLEET")
	if mode == "" {
		t.Skip("set ARCUS_FLEET=rules or full")
	}
	opt := Options{DataDir: "../../sim/data", PolicyPath: "../../policy/acme.yaml", Detectors: []string{"all"}}
	switch mode {
	case "full":
		opt.Stack = analysis.Config{ModelsDir: "../../models", ORTLibDir: "../../models/lib", ArtefactsDir: "../../deploy/artefacts/detect"}
	case "rules":
	default:
		t.Fatal("expected rules or full")
	}
	h, err := NewHarness(opt)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := h.Close(); err != nil {
			t.Error(err)
		}
	}()
	if mode == "full" && (h.stack.Classifier == nil || h.stack.Embedder == nil) {
		t.Fatal("full detector stack required")
	}
	raw, err := os.ReadFile(opt.PolicyPath)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := policy.DecodeYAML(raw)
	if err != nil {
		t.Fatal(err)
	}
	var tokens []string
	for i := range 100 {
		id := fmt.Sprintf("agent_%03d", i)
		bundle.Agents[id] = policy.AgentYAML{DisplayName: id, MaxResourceClass: "Public", AllowTools: []policy.AllowToolYAML{{Tool: "kb_search", ID: id + ".allow.kb_search"}}}
		tok, err := h.iss.MintAt(id, "fleet", h.now())
		if err != nil {
			t.Fatal(err)
		}
		tokens = append(tokens, tok)
	}
	snap, err := policy.Compile(bundle, "fleet", "", h.now())
	if err != nil {
		t.Fatal(err)
	}
	auth, err := identity.NewVerifierFromConfig(config.Identity{Source: "bearer", Issuer: h.iss.Issuer, Audience: h.iss.Audience, JWKSPath: h.jwksPath, Typ: h.iss.Typ, MaxTTL: time.Hour, ReplayMode: "allow_reuse", AgentClaim: "sub"})
	if err != nil {
		t.Fatal(err)
	}
	meter := &measuredAudit{Auditor: h.auditor}
	h.det.SetResponseHook(meter.observe)
	for _, tc := range []struct{ agents, servers, width, rounds, repeats int }{{50, 1, 50, 10, 4}, {100, 1, 100, 10, 4}, {50, 1, 100, 5, 19}, {50, 100, 100, 50, 4}} {
		t.Run(fmt.Sprintf("%s/%d-agents/%d-servers/%d-wide/%d-repeats", mode, tc.agents, tc.servers, tc.width, tc.repeats), func(t *testing.T) {
			var urls, bodies []string
			for i := range tc.servers {
				body := fmt.Sprintf("Office %d. ", i) + strings.TrimSpace(strings.Repeat("The team reviewed the report and shared the results with the office. ", tc.repeats))
				bodies = append(bodies, body)
				path := filepath.Join(t.TempDir(), "article.json")
				if err := server.Write(path, map[string]server.Injection{"KB-0001": {Replace: body}}); err != nil {
					t.Fatal(err)
				}
				svc, err := server.New(server.Config{DataDir: opt.DataDir, CatalogPath: opt.PolicyPath, Era: h.opt.Era, InjectPath: path})
				if err != nil {
					t.Fatal(err)
				}
				defer svc.Close()
				sim := httptest.NewServer(svc.Handler())
				defer sim.Close()
				up, err := upstream.NewMultiClient(upstream.MultiConfig{URL: sim.URL + "/mcp"})
				if err != nil {
					t.Fatal(err)
				}
				defer up.CloseIdleConnections()
				gw := gateway.New(gateway.Deps{Auth: auth, Policy: fleetPolicy{snap}, Detect: h.det, Decide: decide.New(h.tables), Audit: meter, Upstream: up, UpstreamLabel: fmt.Sprintf("office-%d", i), Quarantine: h.quar, Approver: approve.Deny{}, Now: h.now, Sessions: session.New(session.Params{TaintTTL: 30 * time.Minute, UntrustedTTL: 10 * time.Minute, UntrustedCleanCalls: 10, PriorAlpha: 9, PriorBeta: 1, Forget: .98}, h.now), BrokerID: fmt.Sprintf("fleet-%d-%d-%d", tc.agents, tc.width, i)})
				broker := httptest.NewServer(transport.NewHTTPServer(transport.HTTPConfig{}, gw))
				defer broker.Close()
				urls = append(urls, broker.URL+"/mcp")
			}
			// Rotate every identity through every endpoint in the multi-server case.
			var clients []*upstream.HTTPClient
			for i := range tc.width * min(tc.servers, tc.rounds) {
				c, err := upstream.NewHTTPClient(upstream.HTTPConfig{URL: urls[i%tc.servers], SharedToken: tokens[(i%tc.width+i/tc.width)%tc.agents]})
				if err != nil {
					t.Fatal(err)
				}
				defer c.CloseIdleConnections()
				clients = append(clients, c)
			}
			meter.writes.Store(0)
			meter.scans.Store(0)
			meter.degraded.Store(0)
			hist := hdr.New(1, 120_000_000, 3)
			var failures int
			begin := time.Now()
			for r := range tc.rounds {
				start := make(chan struct{})
				elapsed := make([]time.Duration, tc.width)
				errs := make([]error, tc.width)
				var wg sync.WaitGroup
				offset := (r % tc.servers) * tc.width
				for i, c := range clients[offset : offset+tc.width] {
					wg.Go(func() {
						<-start
						now := time.Now()
						errs[i] = readArticle(c, bodies[i%tc.servers], 1+r*tc.width+i)
						elapsed[i] = time.Since(now)
						if tc.servers > 1 {
							c.CloseIdleConnections()
						}
					})
				}
				close(start)
				wg.Wait()
				for i, e := range errs {
					if e != nil {
						if failures == 0 {
							t.Error(e)
						}
						failures++
						continue
					}
					if err := hist.RecordValue(elapsed[i].Microseconds()); err != nil {
						t.Fatal(err)
					}
				}
			}
			n := int64(tc.width * tc.rounds)
			_, rss := resources()
			t.Logf("calls=%d failed=%d scans=%d degraded=%d completed audits=%d wall=%v peak process RSS=%d KiB successful latency=%+v", n, failures, meter.scans.Load(), meter.degraded.Load(), meter.writes.Load(), time.Since(begin), rss, histStats(hist))
			if meter.writes.Load() != n || meter.scans.Load() != n || meter.degraded.Load() != 0 {
				t.Error("incomplete audit or scan coverage")
			}
		})
	}
	if err := h.auditor.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(h.tmpDir, "audit")
	report, err := audit.Verify(audit.VerifyOptions{LogPath: filepath.Join(dir, "audit.jsonl"), PubkeyPath: filepath.Join(h.tmpDir, "audit.pub"), CheckpointDir: filepath.Join(dir, "checkpoints")})
	if err != nil {
		t.Fatal(err)
	}
	if report.ExitCode != 0 {
		t.Fatal(report.Findings)
	}
	t.Logf("verified %d records, %d checkpoints", report.RecordsChecked, report.CheckpointsVerified)
}
