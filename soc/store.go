package soc

import (
	"sort"
	"sync"
	"time"

	"github.com/aarush323/zscalerthon/internal/audit"
	"github.com/aarush323/zscalerthon/internal/core"
)

const (
	maxRecords      = 20000
	maxFeedRows     = 600
	maxTrustPoints  = 120
	maxTrustAgents  = 12
	maxGridAgents   = 10
	maxGridFamilies = 8
	maxHistory      = 20
	maxQuarantine   = 30
	sseBuffer       = 128
	// unknownAgent labels threat-map cells for a record that names no agent, so a finding stays visible without
	// inventing a trust series or an outcome window for a principal that does not exist.
	unknownAgent = "unknown"
)

// store keeps a bounded in-memory copy of the redacted view of the log and
// fans new events out to SSE subscribers.
type store struct {
	mu      sync.Mutex
	records []audit.Record
	bySeq   map[int64]struct{}
	subs    map[chan Event]struct{}
}

func newStore() *store {
	return &store{
		bySeq: make(map[int64]struct{}),
		subs:  make(map[chan Event]struct{}),
	}
}

// add stores a record if its seq has not been seen and publishes the event.
func (s *store) add(r audit.Record) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.bySeq[r.Seq]; ok {
		return
	}
	s.bySeq[r.Seq] = struct{}{}
	s.records = append(s.records, r)
	if len(s.records) > maxRecords {
		old := s.records[0]
		delete(s.bySeq, old.Seq)
		s.records = s.records[1:]
	}
	ev := projectEvent(r)
	for ch := range s.subs {
		select {
		case ch <- ev:
		default:
			// Slow client: drop the oldest event rather than block the tailer.
			select {
			case <-ch:
			default:
			}
			select {
			case ch <- ev:
			default:
			}
		}
	}
}

func (s *store) subscribe() chan Event {
	ch := make(chan Event, sseBuffer)
	s.mu.Lock()
	s.subs[ch] = struct{}{}
	s.mu.Unlock()
	return ch
}

func (s *store) unsubscribe(ch chan Event) {
	s.mu.Lock()
	delete(s.subs, ch)
	s.mu.Unlock()
	close(ch)
}

func (s *store) record(seq int64) (audit.Record, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := len(s.records) - 1; i >= 0; i-- {
		if s.records[i].Seq == seq {
			return s.records[i], true
		}
	}
	return audit.Record{}, false
}

func (s *store) snapshot() []audit.Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]audit.Record, len(s.records))
	copy(out, s.records)
	return out
}

func (s *store) summary(integrity IntegrityStatus, latency LatencyStatus) Summary {
	recs := s.snapshot()
	now := time.Now().UnixMilli()
	nowTS := time.Now().UTC().Format(time.RFC3339)
	sum := Summary{
		GeneratedAt: nowTS,
		RecordCount: len(recs),
		Feed:        make([]Event, 0, maxFeedRows),
		Windows: []OutcomeWindow{
			newOutcomeWindow("5m"),
			newOutcomeWindow("60m"),
		},
		Trust: TrustSeries{
			Agents: []string{},
			Series: make(map[string][]TrustPoint),
			Bands:  map[string]int{"high": BandHigh, "normal": BandNormal, "low": BandLow},
		},
		ThreatMap: ThreatGrid{Families: []string{}, Agents: []string{}, Counts: [][]int{}, Total: 0},
		Policy: PolicyStatus{
			History: []PolicyReloadItem{},
		},
		Integrity:  integrity,
		Latency:    latency,
		Quarantine: []QuarantineItem{},
	}
	if len(recs) > 0 {
		sum.HeadSeq = recs[len(recs)-1].Seq
	}
	start := len(recs) - maxFeedRows
	if start < 0 {
		start = 0
	}
	for _, r := range recs[start:] {
		sum.Feed = append(sum.Feed, projectEvent(r))
	}

	trustByAgent := make(map[string][]TrustPoint)
	grid := make(map[string]map[string]int)
	gridAgentTotals := make(map[string]int)
	gridFamilyTotals := make(map[string]int)
	var reloads []PolicyReloadItem
	var quar []QuarantineItem

	for _, r := range recs {
		agent := r.Principal.AgentID
		// Only a record that belongs to an agent moves that agent's outcome mix or trust timeline. A record with no
		// principal (a startup policy_reload, say) would otherwise appear as a phantom "unknown" agent at 0.00, and
		// call_dispatched is the intent record of a call whose completion owns the final decision and trust score,
		// so counting both would double every non-read call.
		perAgent := agent != "" && r.Kind != string(core.KindCallDispatched)
		if perAgent {
			for wi, w := range []int64{5 * 60 * 1000, 60 * 60 * 1000} {
				if r.TimeMS >= now-w {
					counts := sum.Windows[wi].Agents[agent]
					counts.add(r.Decision)
					sum.Windows[wi].Agents[agent] = counts
					sum.Windows[wi].Total.add(r.Decision)
				}
			}
		}
		point := TrustPoint{
			Seq:      r.Seq,
			TS:       r.TS,
			Decision: r.Decision,
			Before:   r.TrustBeforeMilli,
			After:    r.TrustMilli,
			Moved:    r.TrustBeforeMilli != r.TrustMilli,
			Signals:  []string{},
		}
		// The threat map still counts every signal: a finding is worth seeing even when the record names no agent.
		gridAgent := agent
		if gridAgent == "" {
			gridAgent = unknownAgent
		}
		for _, sig := range r.Signals {
			name := sig.ID
			if name == "" {
				name = sig.Detector
			}
			if name != "" {
				point.Signals = append(point.Signals, name)
			}
			family := familyOf(sig)
			if grid[family] == nil {
				grid[family] = make(map[string]int)
			}
			grid[family][gridAgent]++
			gridAgentTotals[gridAgent]++
			gridFamilyTotals[family]++
			sum.ThreatMap.Total++
		}
		if perAgent {
			trustByAgent[agent] = append(trustByAgent[agent], point)
		}

		if (r.PolicyReload == nil || r.PolicyReload.Error == "") && r.Policy.BundleVersion > sum.Policy.Version {
			sum.Policy.Version = r.Policy.BundleVersion
			sum.Policy.Digest = r.Policy.BundleDigest
		}
		if r.PolicyReload != nil {
			item := PolicyReloadItem{
				Seq:             r.Seq,
				TS:              r.TS,
				OldVersion:      r.PolicyReload.OldVersion,
				NewVersion:      r.PolicyReload.NewVersion,
				OldDigest:       r.PolicyReload.OldDigest,
				NewDigest:       r.PolicyReload.NewDigest,
				Trigger:         r.PolicyReload.Trigger,
				DurationUS:      r.PolicyReload.DurationUS,
				PrivilegeChange: r.PolicyReload.PrivilegeChange,
				PrivilegeDiff:   nonNilStrings(r.PolicyReload.PrivilegeDiff),
				Error:           r.PolicyReload.Error,
			}
			reloads = append(reloads, item)
			sum.Policy.LastReloadTS = r.TS
			sum.Policy.LastReloadUS = r.PolicyReload.DurationUS
		}
		if r.QuarantineSHA256 != "" {
			reason := r.Explanation.Summary
			if reason == "" && len(r.Signals) > 0 {
				reason = r.Signals[0].EvidenceSummary
			}
			tool := ""
			if r.Tool != nil {
				tool = r.Tool.Name
			}
			quar = append(quar, QuarantineItem{
				Seq:    r.Seq,
				TS:     r.TS,
				Agent:  agent,
				Tool:   tool,
				SHA256: r.QuarantineSHA256,
				Reason: reason,
			})
		}
	}

	// Trust series: cap both agents and points so the SVG stays readable.
	agents := sortedKeys(trustByAgent)
	sort.SliceStable(agents, func(i, j int) bool { return len(trustByAgent[agents[i]]) > len(trustByAgent[agents[j]]) })
	if len(agents) > maxTrustAgents {
		agents = agents[:maxTrustAgents]
	}
	sort.Strings(agents)
	sum.Trust.Agents = agents
	for _, agent := range agents {
		points := trustByAgent[agent]
		if len(points) > maxTrustPoints {
			points = points[len(points)-maxTrustPoints:]
		}
		sum.Trust.Series[agent] = points
	}

	// Threat map: top families and agents by signal count.
	families := sortedKeys(gridFamilyTotals)
	sort.SliceStable(families, func(i, j int) bool { return gridFamilyTotals[families[i]] > gridFamilyTotals[families[j]] })
	if len(families) > maxGridFamilies {
		families = families[:maxGridFamilies]
	}
	sort.Strings(families)
	gridAgents := sortedKeys(gridAgentTotals)
	sort.SliceStable(gridAgents, func(i, j int) bool { return gridAgentTotals[gridAgents[i]] > gridAgentTotals[gridAgents[j]] })
	if len(gridAgents) > maxGridAgents {
		gridAgents = gridAgents[:maxGridAgents]
	}
	sort.Strings(gridAgents)
	sum.ThreatMap.Families = families
	sum.ThreatMap.Agents = gridAgents
	for _, family := range families {
		row := make([]int, len(gridAgents))
		for j, agent := range gridAgents {
			row[j] = grid[family][agent]
		}
		sum.ThreatMap.Counts = append(sum.ThreatMap.Counts, row)
	}

	if len(reloads) > maxHistory {
		reloads = reloads[len(reloads)-maxHistory:]
	}
	for i, j := 0, len(reloads)-1; i < j; i, j = i+1, j-1 {
		reloads[i], reloads[j] = reloads[j], reloads[i]
	}
	if reloads == nil {
		reloads = []PolicyReloadItem{}
	}
	sum.Policy.History = reloads
	if len(quar) > maxQuarantine {
		quar = quar[len(quar)-maxQuarantine:]
	}
	for i, j := 0, len(quar)-1; i < j; i, j = i+1, j-1 {
		quar[i], quar[j] = quar[j], quar[i]
	}
	if quar == nil {
		quar = []QuarantineItem{}
	}
	sum.Quarantine = quar
	return sum
}

func newOutcomeWindow(label string) OutcomeWindow {
	return OutcomeWindow{Label: label, Agents: make(map[string]OutcomeCounts)}
}

// stagePercentiles derives p50/p99 from the per-stage timings already present
// in recent audit records. It is used only as a fallback when a configured
// metrics endpoint has no stage metrics.
func (s *store) stagePercentiles(window time.Duration) []StageLatency {
	recs := s.snapshot()
	cutoff := time.Now().Add(-window).UnixMilli()
	values := make(map[string][]int64)
	for _, r := range recs {
		if r.TimeMS < cutoff {
			continue
		}
		stages := map[string]int64{
			"frame": r.StageUS.Frame, "identity": r.StageUS.Identity,
			"protocol": r.StageUS.Protocol, "schema": r.StageUS.Schema,
			"policy": r.StageUS.Policy, "req_detect": r.StageUS.ReqDetect,
			"decide": r.StageUS.Decide, "step_up": r.StageUS.StepUp,
			"upstream": r.StageUS.Upstream, "resp_detect": r.StageUS.RespDetect,
		}
		for name, us := range stages {
			if us > 0 {
				values[name] = append(values[name], us)
			}
		}
	}
	var out []StageLatency
	for _, name := range stageOrder {
		v := values[name]
		if len(v) == 0 {
			continue
		}
		sort.Slice(v, func(i, j int) bool { return v[i] < v[j] })
		out = append(out, StageLatency{
			Stage: name,
			P50US: v[(len(v)*50-1)/100],
			P99US: v[(len(v)*99-1)/100],
		})
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
