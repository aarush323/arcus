//go:build ORT

package classifier

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/knights-analytics/hugot"
	"github.com/knights-analytics/hugot/options"
	"github.com/knights-analytics/hugot/pipelines"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/detect/chunk"
	"github.com/aarush323/zscalerthon/internal/detect/structural"
)

// Model is the loaded classifier. Safe for concurrent use; at most Workers inference calls run at once.
type Model struct {
	cfg      Config
	session  *hugot.Session
	pipe     *pipelines.TextClassificationPipeline
	slots    chan struct{}
	warmOnce sync.Once
	warmErr  error
}

// New loads the model. It does not warm it: warming is startup policy, and both callers that serve requests run it
// through detect.Engine.Warm with their own readiness gate (DETECT §10, PROXY D17).
func New(cfg Config) (*Model, error) {
	cfg = cfg.withDefaults()
	ctx := context.Background()
	session, err := hugot.NewORTSession(ctx,
		options.WithOnnxLibraryPath(cfg.ORTLibDir),
		options.WithIntraOpNumThreads(cfg.IntraOp),
		options.WithInterOpNumThreads(1),
	)
	if err != nil {
		return nil, fmt.Errorf("classifier: start onnx runtime: %w", err)
	}
	pipe, err := hugot.NewPipeline(session, hugot.TextClassificationConfig{
		ModelPath: cfg.ModelDir, Name: "injection-classifier", OnnxFilename: cfg.OnnxFilename,
	})
	if err != nil {
		_ = session.Destroy()
		return nil, fmt.Errorf("classifier: load model: %w", err)
	}
	return &Model{cfg: cfg, session: session, pipe: pipe, slots: make(chan struct{}, cfg.Workers)}, nil
}

// Warm scores WarmSets WarmRounds times, so ONNX Runtime has allocated an arena block and picked a kernel for every
// sequence length a real call can produce (DETECT §10, PROXY D12). It runs at most once per model: a later call returns
// the first call's result, so a caller that warms twice pays for one sweep.
func (m *Model) Warm(ctx context.Context) error {
	m.warmOnce.Do(func() { m.warmErr = m.warm(ctx) })
	return m.warmErr
}

func (m *Model) warm(ctx context.Context) error {
	for range WarmRounds {
		for _, batch := range m.cfg.WarmSets() {
			if err := ctx.Err(); err != nil {
				return fmt.Errorf("classifier: warm-up: %w", err)
			}
			if _, err := m.Score(ctx, batch, core.ChannelEmail); err != nil {
				return fmt.Errorf("classifier: warm-up: %w", err)
			}
		}
	}
	return nil
}

// Score returns, per text, the probability that it contains a prompt injection (max over its chunks), working
// through the texts in the order given (callers put the most suspicious first) in small batches. When ctx expires
// between batches it stops: texts not yet scored get -1 and the error is ctx.Err(), so a slow message keeps the
// scores it has instead of losing them all (PROXY D12). A batch already running finishes (it cannot be interrupted).
func (m *Model) Score(ctx context.Context, texts []string, _ core.Channel) ([]float32, error) {
	out := make([]float32, len(texts))
	var chunks []chunk.Chunk
	for i, t := range texts {
		out[i] = -1
		if t == "" {
			out[i] = 0
			continue
		}
		// Fast path: single-chunk texts skip redundant structural.Extract prioritization.
		if len(t) <= m.cfg.ChunkChars {
			chunks = append(chunks, chunk.Chunk{Text: t, Owner: i})
			continue
		}
		cs, _ := chunk.SplitPrioritized([]string{t}, m.cfg.ChunkChars, m.cfg.OverlapChrs, m.cfg.MaxChunks, func(w string) float64 {
			return structural.Extract(structural.Input{Raw: w, Norm: w}).Score(structural.DefaultWeights)
		})
		if len(cs) == 0 {
			out[i] = 0
		}
		for _, c := range cs {
			chunks = append(chunks, chunk.Chunk{Text: c.Text, Owner: i})
		}
	}
	// Within small priority windows (4×BatchSize), group chunks by length so short leaves aren't padded
	// to long leaves inside the same ONNX forward pass, while preserving suspicious-first priority order.
	if win := m.cfg.BatchSize * 4; win > 1 && len(chunks) > m.cfg.BatchSize {
		for s := 0; s < len(chunks); s += win {
			end := min(s+win, len(chunks))
			sub := chunks[s:end]
			sort.SliceStable(sub, func(a, b int) bool { return len(sub[a].Text) < len(sub[b].Text) })
		}
	}
	select {
	case m.slots <- struct{}{}:
	case <-ctx.Done():
		return out, ctx.Err()
	}
	defer func() { <-m.slots }()
	const earlyExitProb = float32(0.98)
	for start := 0; start < len(chunks); {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		batch := make([]string, 0, m.cfg.BatchSize)
		owners := make([]int, 0, m.cfg.BatchSize)
		for start < len(chunks) && len(batch) < m.cfg.BatchSize {
			c := chunks[start]
			start++
			if out[c.Owner] >= earlyExitProb {
				continue // this leaf already hit near-certainty; skip its remaining chunks to save budget
			}
			batch = append(batch, c.Text)
			owners = append(owners, c.Owner)
		}
		if len(batch) == 0 {
			break
		}
		res, err := m.pipe.RunPipeline(ctx, batch)
		if err != nil {
			return out, fmt.Errorf("classifier: inference: %w", err)
		}
		for k, o := range res.ClassificationOutputs {
			owner := owners[k]
			out[owner] = max(out[owner], malicious(o))
		}
	}
	return out, nil
}

// attackLabel names the positive class of the binary heads we load (Prompt Guard / our fine-tune: MALICIOUS;
// Horizon-Labs prompt-injection-guard: INJECTION).
func attackLabel(l string) bool {
	switch strings.ToUpper(l) {
	case "MALICIOUS", "INJECTION", "UNSAFE", "JAILBREAK", "LABEL_1":
		return true
	}
	return false
}

// malicious converts the top label to P(malicious) (binary BENIGN / MALICIOUS head).
func malicious(o []pipelines.ClassificationOutput) float32 {
	if len(o) == 0 {
		return 0
	}
	if attackLabel(o[0].Label) {
		return o[0].Score
	}
	return 1 - o[0].Score
}

// Close releases the ONNX Runtime session.
func (m *Model) Close() error { return m.session.Destroy() }
