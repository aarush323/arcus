package detect

import (
	"fmt"
	"math"
	"slices"
	"sort"

	"github.com/aarush323/zscalerthon/internal/core"
)

// Head is the injection head over potion vectors (DETECT §5.2): 256 → hidden (ReLU) → 1 (sigmoid). Artefact
// embed_head.json, produced by cmd/zt-train.
type Head struct {
	W1 [][]float32 `json:"w1"` // hidden × dim
	B1 []float32   `json:"b1"`
	W2 []float32   `json:"w2"`
	B2 float32     `json:"b2"`
}

func (h *Head) validate(dim int) error {
	if len(h.W1) == 0 || len(h.B1) != len(h.W1) || len(h.W2) != len(h.W1) {
		return fmt.Errorf("embed_head.json: inconsistent layer sizes")
	}
	for _, row := range h.W1 {
		if len(row) != dim {
			return fmt.Errorf("embed_head.json: row width %d, embedder dim %d", len(row), dim)
		}
	}
	return nil
}

// Score returns the head's injection probability for one unit vector.
func (h *Head) Score(v []float32) float64 {
	z := float64(h.B2)
	n := len(v)
	for j, row := range h.W1 {
		a := h.B1[j]
		i := 0
		for ; i+3 < n; i += 4 {
			a += row[i]*v[i] + row[i+1]*v[i+1] + row[i+2]*v[i+2] + row[i+3]*v[i+3]
		}
		for ; i < n; i++ {
			a += row[i] * v[i]
		}
		if a > 0 {
			z += float64(h.W2[j]) * float64(a)
		}
	}
	return sigmoid(z)
}

// LogisticWeights is one stacking model over logit-transformed component scores.
type LogisticWeights struct {
	Bias       float64 `json:"bias"`
	Structural float64 `json:"structural"`
	Embedding  float64 `json:"embedding"`
	Classifier float64 `json:"classifier"`
}

// Stacker fuses per-leaf component scores (DETECT §5.5). WithClassifier applies to leaves the classifier scored;
// WithoutClassifier to leaves it did not (shorter than 40 chars, or the classifier unavailable or failed).
// Artefact fusion.json.
type Stacker struct {
	WithClassifier    LogisticWeights `json:"with_classifier"`
	WithoutClassifier LogisticWeights `json:"without_classifier"`
	// Calibration maps the raw fused probability onto the decide scale so its fixed thresholds sit at chosen benign
	// false-positive rates (fitted by cmd/zt-train on benign calibration leaves): ascending knots, applied by
	// piecewise-linear interpolation. Empty means the raw probability is used.
	Calibration []Knot `json:"calibration,omitempty"`
}

// Knot is one point of the monotone calibration map: a raw fused score and the decide-scale score it maps to.
type Knot struct {
	Raw float64 `json:"raw"`
	Out float64 `json:"out"`
}

// calibrate maps a raw score through the knots (clamped to the end knots).
func (s *Stacker) calibrate(p float64) float64 {
	k := s.Calibration
	if len(k) == 0 {
		return p
	}
	if p <= k[0].Raw {
		return k[0].Out
	}
	for i := 1; i < len(k); i++ {
		if p <= k[i].Raw {
			if k[i].Raw == k[i-1].Raw {
				return k[i].Out
			}
			t := (p - k[i-1].Raw) / (k[i].Raw - k[i-1].Raw)
			return k[i-1].Out + t*(k[i].Out-k[i-1].Out)
		}
	}
	return k[len(k)-1].Out
}

func (s *Stacker) validate() error {
	for i := 1; i < len(s.Calibration); i++ {
		a, b := s.Calibration[i-1], s.Calibration[i]
		if b.Raw < a.Raw || b.Out < a.Out {
			return fmt.Errorf("fusion.json: calibration knots must be ascending in raw and out")
		}
	}
	return nil
}

// Components are one leaf's injection evidence; negative means "not scored".
type Components struct {
	Structural, Embedding, Classifier float64
}

// Fuse returns the fused probability. With no stacker (untrained build) it is the interim noisy-OR of the scored
// components.
func (s *Stacker) Fuse(c Components) float64 {
	if s == nil {
		keep := 1.0
		for _, p := range []float64{c.Structural, c.Embedding, c.Classifier} {
			if p > 0 {
				keep *= 1 - p
			}
		}
		return 1 - keep
	}
	return s.calibrate(s.Raw(c))
}

// Raw is the uncalibrated stacked probability (the trainer fits the calibration on it).
func (s *Stacker) Raw(c Components) float64 {
	w := s.WithoutClassifier
	if c.Classifier >= 0 {
		w = s.WithClassifier
	}
	z := w.Bias + w.Structural*logit(max(c.Structural, 0)) + w.Embedding*logit(max(c.Embedding, 0))
	if c.Classifier >= 0 {
		z += w.Classifier * logit(c.Classifier)
	}
	return sigmoid(z)
}

// Conformal holds, per channel, the sorted fused scores of benign calibration leaves (DETECT §9). Artefact
// conformal.json: {"<channel>": [ascending scores], ...}; "other" is the fallback channel.
type Conformal map[core.Channel][]float64

func (c Conformal) validate() error {
	for ch, xs := range c {
		if len(xs) == 0 || !sort.Float64sAreSorted(xs) {
			return fmt.Errorf("conformal.json: channel %q must be a non-empty ascending list", ch)
		}
	}
	return nil
}

// PValue is the conformal p-value of a fused score: the share of benign calibration leaves of that channel scoring
// at least as high, (1 + #{b ≥ s}) / (n + 1). 1 when no table exists.
func (c Conformal) PValue(ch core.Channel, s float64) float32 {
	xs, ok := c[ch]
	if !ok {
		xs = c[core.ChannelOther]
	}
	if len(xs) == 0 {
		return 1
	}
	ge := len(xs) - sort.SearchFloat64s(xs, s)
	return float32(float64(1+ge) / float64(len(xs)+1))
}

// dominant names the strongest component for the signal ID and explanation.
func (c Components) dominant() core.SignalID {
	ids := []struct {
		p  float64
		id core.SignalID
	}{{c.Structural, "injection.structural"}, {c.Embedding, "injection.embedding"}, {c.Classifier, "injection.classifier"}}
	best := slices.MaxFunc(ids, func(a, b struct {
		p  float64
		id core.SignalID
	}) int {
		switch {
		case a.p < b.p:
			return -1
		case a.p > b.p:
			return 1
		}
		return 0
	})
	return best.id
}

func (c Components) note() string {
	f := func(p float64) string {
		if p < 0 {
			return "-"
		}
		return fmt.Sprintf("%.2f", p)
	}
	return "structural " + f(c.Structural) + ", embedding " + f(c.Embedding) + ", classifier " + f(c.Classifier)
}

func sigmoid(z float64) float64 { return 1 / (1 + math.Exp(-z)) }

func logit(p float64) float64 {
	p = min(max(p, 1e-4), 1-1e-4)
	return math.Log(p / (1 - p))
}
