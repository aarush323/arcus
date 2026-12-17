// Package embed is a pure-Go implementation of minishlab/potion-base-8M (model2vec static embeddings, DETECT §5.2,
// §7): BERT-uncased WordPiece tokens → rows of a [vocab × 256] float32 table → mean → L2 normalise. It reproduces
// the reference `model2vec` encoder (unknown tokens dropped, at most 512 tokens per text) and is checked against
// golden vectors from it.
package embed

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
)

// MaxTokens matches model2vec's default max_length.
const MaxTokens = 512

// Model is safe for concurrent use.
type Model struct {
	tok  *wordPiece
	dim  int
	rows []float32 // vocab × dim, row-major
}

// Load reads tokenizer.json and model.safetensors from dir.
func Load(dir string) (*Model, error) {
	tok, err := loadWordPiece(filepath.Join(dir, "tokenizer.json"))
	if err != nil {
		return nil, err
	}
	rows, vocab, dim, err := loadEmbeddings(filepath.Join(dir, "model.safetensors"))
	if err != nil {
		return nil, err
	}
	for _, id := range tok.vocab {
		if int(id) >= vocab || id < 0 {
			return nil, fmt.Errorf("embed: token id %d outside embedding table of %d rows", id, vocab)
		}
	}
	return &Model{tok: tok, dim: dim, rows: rows}, nil
}

// Dim is the vector width (256 for potion-base-8M).
func (m *Model) Dim() int { return m.dim }

// Embed returns one unit vector per text (a zero vector for a text with no known tokens). It implements
// detect.Embedder.
func (m *Model) Embed(texts []string) [][]float32 {
	out := make([][]float32, len(texts))
	ids := make([]int32, 0, 256)
	for i, t := range texts {
		ids = m.tokens(t, ids[:0])
		out[i] = m.pool(ids)
	}
	return out
}

func (m *Model) tokens(text string, ids []int32) []int32 {
	// model2vec cuts the string before tokenising (max_length × median token length); 512 × 8 bytes is a superset
	// that keeps tokenisation linear on huge inputs without changing the first 512 tokens of ordinary text.
	if len(text) > MaxTokens*8 {
		text = text[:MaxTokens*8]
	}
	all := m.tok.encode(text, ids)
	kept := all[:0]
	for _, id := range all {
		if id != m.tok.unk {
			kept = append(kept, id)
			if len(kept) == MaxTokens {
				break
			}
		}
	}
	return kept
}

func (m *Model) pool(ids []int32) []float32 {
	dim := m.dim
	v := make([]float32, dim)
	if len(ids) == 0 {
		return v
	}
	// Stack-allocated accumulator for the standard 256-dim potion-base-8M model (0 extra heap allocs).
	var stackAcc [256]float64
	var acc []float64
	if dim == len(stackAcc) {
		acc = stackAcc[:]
	} else {
		acc = make([]float64, dim)
	}
	for _, id := range ids {
		row := m.rows[int(id)*dim : int(id+1)*dim]
		for j, x := range row {
			acc[j] += float64(x)
		}
	}
	invLen := 1.0 / float64(len(ids))
	var sq float64
	for j := range acc {
		a := acc[j] * invLen
		acc[j] = a
		sq += a * a
	}
	n := math.Sqrt(sq)
	if n == 0 {
		return v
	}
	invN := 1.0 / n
	for j := range acc {
		v[j] = float32(acc[j] * invN)
	}
	return v
}

// loadEmbeddings reads the single F32 tensor "embeddings" from a safetensors file (8-byte little-endian header
// length, JSON header, raw little-endian data).
func loadEmbeddings(path string) ([]float32, int, int, error) {
	f, err := os.Open(path) // #nosec G304 G703 -- model directory from the operator's configuration
	if err != nil {
		return nil, 0, 0, err
	}
	defer func() { _ = f.Close() }()
	var hlen uint64
	if err := binary.Read(f, binary.LittleEndian, &hlen); err != nil {
		return nil, 0, 0, fmt.Errorf("embed: safetensors header: %w", err)
	}
	if hlen > 1<<20 {
		return nil, 0, 0, fmt.Errorf("embed: safetensors header of %d bytes", hlen)
	}
	hdr := make([]byte, hlen)
	if _, err := io.ReadFull(f, hdr); err != nil {
		return nil, 0, 0, err
	}
	var tensors map[string]json.RawMessage
	if err := json.Unmarshal(hdr, &tensors); err != nil {
		return nil, 0, 0, fmt.Errorf("embed: safetensors header: %w", err)
	}
	var t struct {
		Dtype   string   `json:"dtype"`
		Shape   []int    `json:"shape"`
		Offsets [2]int64 `json:"data_offsets"`
	}
	raw, ok := tensors["embeddings"]
	if !ok {
		return nil, 0, 0, fmt.Errorf("embed: no \"embeddings\" tensor")
	}
	if err := json.Unmarshal(raw, &t); err != nil {
		return nil, 0, 0, err
	}
	if t.Dtype != "F32" || len(t.Shape) != 2 || t.Shape[0] <= 0 || t.Shape[1] <= 0 || t.Shape[1] > 4096 {
		return nil, 0, 0, fmt.Errorf("embed: unsupported embeddings tensor %s %v", t.Dtype, t.Shape)
	}
	n := int64(t.Shape[0]) * int64(t.Shape[1])
	if t.Offsets[1]-t.Offsets[0] != n*4 {
		return nil, 0, 0, fmt.Errorf("embed: tensor byte length %d does not match shape %v", t.Offsets[1]-t.Offsets[0], t.Shape)
	}
	if _, err := f.Seek(8+int64(hlen)+t.Offsets[0], io.SeekStart); err != nil {
		return nil, 0, 0, err
	}
	data := make([]float32, n)
	if err := binary.Read(f, binary.LittleEndian, data); err != nil {
		return nil, 0, 0, fmt.Errorf("embed: tensor data: %w", err)
	}
	for _, x := range data {
		if math.IsNaN(float64(x)) || math.IsInf(float64(x), 0) {
			return nil, 0, 0, fmt.Errorf("embed: non-finite value in embeddings")
		}
	}
	return data, t.Shape[0], t.Shape[1], nil
}
