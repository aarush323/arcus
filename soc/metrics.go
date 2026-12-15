package soc

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aarush323/zscalerthon/internal/tlsutil"
)

var (
	promLineRE  = regexp.MustCompile(`^([A-Za-z_:][A-Za-z0-9_:]*)(?:\{([^}]*)\})?\s+(-?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+))\s*$`)
	promLabelRE = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"([^"]*)"`)
)

var stageOrder = []string{
	"frame", "identity", "protocol", "schema", "policy", "req_detect", "decide", "step_up", "upstream", "resp_detect",
}

// metricsFetcher polls the broker's read-only /metrics endpoint. It accepts
// either a small JSON object or Prometheus-style text exposition; anything
// else degrades to an honest "unavailable" panel rather than an error.
type metricsFetcher struct {
	url    string
	token  string
	client *http.Client
	mu     sync.Mutex
	status LatencyStatus
}

func newMetricsFetcher(url, caPath, certPath, keyPath, token string) (*metricsFetcher, error) {
	f := &metricsFetcher{
		url:    url,
		token:  token,
		client: &http.Client{Timeout: 2 * time.Second},
		status: LatencyStatus{Detail: "not configured", Stages: []StageLatency{}},
	}
	if caPath != "" || certPath != "" || keyPath != "" {
		tlsCfg, err := tlsutil.ClientConfig(caPath, certPath, keyPath, "")
		if err != nil {
			return nil, fmt.Errorf("soc: metrics TLS: %w", err)
		}
		tr, ok := http.DefaultTransport.(*http.Transport)
		if ok {
			cloned := tr.Clone()
			cloned.TLSClientConfig = tlsCfg
			f.client.Transport = cloned
		} else {
			f.client.Transport = &http.Transport{TLSClientConfig: tlsCfg}
		}
	}
	if url != "" {
		f.status.Detail = "waiting for first scrape"
		f.status.Source = url
	}
	return f, nil
}

func (f *metricsFetcher) refresh(ctx context.Context) {
	if f.url == "" {
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.url, nil)
	if err != nil {
		f.set(LatencyStatus{Source: f.url, Detail: "invalid metrics URL", Stages: []StageLatency{}})
		return
	}
	// The broker serves JSON unless the client asks for Prometheus text (PROXY D17); ask explicitly.
	req.Header.Set("Accept", "application/json")
	if f.token != "" {
		req.Header.Set("Authorization", "Bearer "+f.token)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		f.set(LatencyStatus{Source: f.url, Detail: "metrics unreachable", Stages: []StageLatency{}})
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		f.set(LatencyStatus{Source: f.url, Detail: "metrics returned HTTP " + strconv.Itoa(resp.StatusCode), Stages: []StageLatency{}})
		return
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		f.set(LatencyStatus{Source: f.url, Detail: "metrics read failed", Stages: []StageLatency{}})
		return
	}
	stages := parseMetrics(body)
	detail := "no per-stage latency metrics found"
	if len(stages) > 0 {
		detail = "p50/p99 in microseconds over the broker's last minute"
	}
	f.set(LatencyStatus{Available: len(stages) > 0, Source: f.url, Detail: detail, Stages: stages})
}

func (f *metricsFetcher) set(status LatencyStatus) {
	f.mu.Lock()
	f.status = status
	f.mu.Unlock()
}

func (f *metricsFetcher) snapshot() LatencyStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.status
	out.Stages = append([]StageLatency{}, f.status.Stages...)
	return out
}

func (f *metricsFetcher) run(ctx context.Context, interval time.Duration) {
	if f.url == "" {
		return
	}
	f.refresh(ctx)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			f.refresh(ctx)
		}
	}
}

type metricPair struct {
	p50 float64
	p99 float64
}

// parseMetrics accepts JSON and Prometheus exposition with stage labels.
func parseMetrics(body []byte) []StageLatency {
	values := make(map[string]*metricPair)
	if jsonPairs := parseJSONMetrics(body); len(jsonPairs) > 0 {
		for stage, pair := range jsonPairs {
			values[stage] = pair
		}
	}
	for _, line := range strings.Split(string(body), "\n") {
		m := promLineRE.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			continue
		}
		name := strings.ToLower(m[1])
		labelsText := m[2]
		value, err := strconv.ParseFloat(m[3], 64)
		if err != nil {
			continue
		}
		if !strings.Contains(name, "stage") && !strings.Contains(labelsText, "stage") {
			continue
		}
		labels := make(map[string]string)
		for _, label := range promLabelRE.FindAllStringSubmatch(labelsText, -1) {
			labels[label[1]] = label[2]
		}
		stage := strings.ToLower(labels["stage"])
		if stage == "" {
			stage = strings.ToLower(labels["name"])
		}
		if stage == "" {
			stage = stageFromName(name)
		}
		if stage == "" {
			continue
		}
		pair := values[stage]
		if pair == nil {
			pair = &metricPair{}
			values[stage] = pair
		}
		switch {
		case strings.Contains(name, "p50") || labels["quantile"] == "0.5" || labels["quantile"] == "0.50":
			pair.p50 = value
		case strings.Contains(name, "p99") || labels["quantile"] == "0.99":
			pair.p99 = value
		}
	}
	out := make([]StageLatency, 0, len(values))
	for stage, pair := range values {
		if pair.p50 == 0 && pair.p99 == 0 {
			continue
		}
		out = append(out, StageLatency{Stage: stage, P50US: int64(pair.p50 + 0.5), P99US: int64(pair.p99 + 0.5)})
	}
	sort.Slice(out, func(i, j int) bool {
		oi, oiOK := stageIndex(out[i].Stage)
		oj, ojOK := stageIndex(out[j].Stage)
		if oiOK && ojOK {
			return oi < oj
		}
		if oiOK {
			return true
		}
		if ojOK {
			return false
		}
		return out[i].Stage < out[j].Stage
	})
	return out
}

func stageIndex(name string) (int, bool) {
	for i, stage := range stageOrder {
		if stage == name {
			return i, true
		}
	}
	return 0, false
}

func stageFromName(name string) string {
	for _, stage := range stageOrder {
		if strings.Contains(name, stage) {
			return stage
		}
	}
	return ""
}

// parseJSONMetrics accepts {"stages":{"decide":{"p50":123,"p99":456}}}
// and the same map nested under a couple of common alternate keys.
func parseJSONMetrics(body []byte) map[string]*metricPair {
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(body, &envelope); err != nil {
		return nil
	}
	for _, key := range []string{"stages", "stage_latency_us", "stage_us", "latency"} {
		raw, ok := envelope[key]
		if !ok {
			continue
		}
		if parsed := decodeStageMap(raw); len(parsed) > 0 {
			return parsed
		}
	}
	return decodeStageMap(body)
}

func decodeStageMap(raw json.RawMessage) map[string]*metricPair {
	var stages map[string]struct {
		P50 *float64 `json:"p50"`
		P99 *float64 `json:"p99"`
	}
	if err := json.Unmarshal(raw, &stages); err != nil {
		return nil
	}
	out := make(map[string]*metricPair, len(stages))
	for stage, v := range stages {
		pair := &metricPair{}
		if v.P50 != nil {
			pair.p50 = *v.P50
		}
		if v.P99 != nil {
			pair.p99 = *v.P99
		}
		out[strings.ToLower(stage)] = pair
	}
	return out
}
