package detect

import (
	"container/list"
	"crypto/sha256"
	"sync"

	"github.com/aarush323/zscalerthon/internal/core"
)

// DefaultClassifierCacheSize bounds the deterministic leaf-score LRU cache (~256 KB at 4096 entries).
// The classifier is a pure function of (channel, normalized leaf text), so repeated tool responses
// (list_invoices, list_vendors, boilerplate docs, repeated messages) avoid redundant ONNX inference
// with zero accuracy change.
const DefaultClassifierCacheSize = 4096

type scoreCacheKey struct {
	channel core.Channel
	digest  [32]byte
}

type scoreCacheEntry struct {
	key   scoreCacheKey
	score float32
}

// scoreCache is a bounded thread-safe LRU cache of deterministic classifier probabilities.
type scoreCache struct {
	mu    sync.Mutex
	cap   int
	items map[scoreCacheKey]*list.Element
	order *list.List
}

func newScoreCache(capacity int) *scoreCache {
	if capacity <= 0 {
		return nil
	}
	return &scoreCache{
		cap:   capacity,
		items: make(map[scoreCacheKey]*list.Element, min(capacity, 256)),
		order: list.New(),
	}
}

func makeScoreCacheKey(ch core.Channel, text string) scoreCacheKey {
	return scoreCacheKey{channel: ch, digest: sha256.Sum256([]byte(text))}
}

func (c *scoreCache) get(k scoreCacheKey) (float32, bool) {
	if c == nil {
		return -1, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[k]; ok {
		c.order.MoveToFront(el)
		return el.Value.(*scoreCacheEntry).score, true
	}
	return -1, false
}

func (c *scoreCache) put(k scoreCacheKey, score float32) {
	if c == nil || score < 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[k]; ok {
		el.Value.(*scoreCacheEntry).score = score
		c.order.MoveToFront(el)
		return
	}
	el := c.order.PushFront(&scoreCacheEntry{key: k, score: score})
	c.items[k] = el
	for c.order.Len() > c.cap {
		back := c.order.Back()
		if back == nil {
			break
		}
		c.order.Remove(back)
		delete(c.items, back.Value.(*scoreCacheEntry).key)
	}
}

func isASCIIString(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// needsClassifier implements the optional two-stage Potion-first cascade.
// When cascadeThreshold <= 0 or no embedding head is loaded, every eligible leaf is sent to the ONNX classifier.
// When enabled, a plain ASCII leaf that is cleanly benign under BOTH structural and Potion-8M embedding head
// (neither evasive nor tripwired) skips ONNX and fuses through Stacker.WithoutClassifier.
func (e *Engine) needsClassifier(c Components, trip, evasive bool, text string) bool {
	if e.cascadeThreshold <= 0 || e.head == nil || e.embedder == nil {
		return true
	}
	if trip || evasive || c.Embedding < 0 || !isASCIIString(text) {
		return true
	}
	return c.Structural >= e.cascadeThreshold || c.Embedding >= e.cascadeThreshold
}
