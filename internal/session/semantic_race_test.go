package session

import (
	"sync"
	"testing"
	"time"

	"github.com/aarush323/zscalerthon/internal/core"
)

// TestNearestSemanticConcurrentRace exercises 50 concurrent goroutines calling Apply (mutating
// st.vectors past MaxVectors) and NearestSemantic (computing cosine similarity outside s.mu),
// verifying both race-freedom under -race and vector ownership immutability.
func TestNearestSemanticConcurrentRace(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	st := New(Params{TaintTTL: time.Hour, PriorAlpha: 9, PriorBeta: 1, Forget: 0.98}, func() time.Time { return now })
	scope := core.Scope{AgentID: "agent_01"}

	// Prove caller mutating their input vector after Apply does not mutate stored vectors.
	inputVec := []float32{1, 0, 0, 0}
	st.Apply(scope, core.SessionDelta{
		AddTaint: []core.TaintEntry{{
			SourceTool: "hr_employee_read",
			Class:      core.Confidential,
			Vectors:    [][]float32{inputVec},
		}},
	})
	inputVec[0] = 0
	inputVec[1] = 1
	sim, cls, ok := st.View(scope).Taint.NearestSemantic([]float32{1, 0, 0, 0})
	if !ok || cls != core.Confidential || sim < 0.99 {
		t.Fatalf("stored vector was mutated by caller: sim=%v cls=%v ok=%v", sim, cls, ok)
	}

	var wg sync.WaitGroup
	for g := range 50 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			v := []float32{float32(id%7 + 1), float32(id%5 + 1), 0.5, 0.25}
			for range 30 {
				st.Apply(scope, core.SessionDelta{
					AddTaint: []core.TaintEntry{{
						SourceTool: "hr_employee_read",
						Class:      core.Confidential,
						Vectors:    [][]float32{v},
					}},
				})
				_, _, _ = st.View(scope).Taint.NearestSemantic(v)
			}
		}(g)
	}
	wg.Wait()
}
