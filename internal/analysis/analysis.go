// Package analysis builds the detection and decision stack (DETECT §10, DECISIONS §1) from its on-disk inputs:
// models, learned artefacts and decide tables. It is the one constructor shared by the broker, the bench harness
// and the trainer's evaluation, so every measurement runs the configuration that ships.
package analysis

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/aarush323/zscalerthon/internal/decide"
	"github.com/aarush323/zscalerthon/internal/detect"
	"github.com/aarush323/zscalerthon/internal/detect/classifier"
	"github.com/aarush323/zscalerthon/internal/detect/embed"
)

// Config locates the stack's inputs. Empty paths mean "not provided": that component runs with its built-in
// starting values (logged), never silently with a half-read file.
type Config struct {
	ModelsDir               string        // pg2-22m/ and potion-base-8m/
	ORTLibDir               string        // libonnxruntime.so
	ArtefactsDir            string        // DETECT §9 JSON artefacts
	TablesPath              string        // decide tables.json
	Detectors               []string      // ZT_DETECTORS semantics
	ClassifierWorkers       int           // concurrent ONNX classifier evaluations (0 -> classifier default 2)
	ClassifierIntraOp       int           // ONNX intra-op threads per evaluation (0 -> classifier default 2)
	ClassifierBudget        time.Duration // per-response classifier timeout budget (0 -> detect default 700ms)
	ClassifierCascadeThresh float64       // >0: Potion-first cascade threshold (skip ONNX on cleanly benign ASCII leaves)
	RequireClassifier       bool          // fail closed when classifier is requested but ORT is unavailable
}

// Stack is the built detection and decision configuration.
type Stack struct {
	Detect     *detect.Engine
	Tables     decide.Tables
	Classifier detect.Classifier // nil when not loaded
	Embedder   *embed.Model      // nil when not loaded
	Digests    map[string]string // artefact name → SHA-256 or "default", recorded in every audit record
	close      func()
}

// Close drains any in-flight detector work and releases the classifier session.
func (s *Stack) Close() {
	if s.Detect != nil {
		s.Detect.Close()
	}
	if s.close != nil {
		s.close()
	}
}

// Build loads models, artefacts and tables and constructs the engine.
func Build(cfg Config, log *slog.Logger) (*Stack, error) {
	st := &Stack{Digests: map[string]string{}}
	tables, digest, err := loadTables(cfg.TablesPath, log)
	if err != nil {
		return nil, err
	}
	st.Tables, st.Digests["decide_tables"] = tables, digest

	if wants(cfg.Detectors, "classifier") && cfg.ModelsDir != "" {
		mDir, onnxFile, mLabel := resolveClassifierModel(cfg.ModelsDir)
		workers, intra := cfg.ClassifierWorkers, cfg.ClassifierIntraOp
		if workers <= 0 {
			workers = 2
		}
		if intra <= 0 {
			intra = 2
		}
		if cpus := runtime.NumCPU(); workers*intra > cpus {
			log.Warn("classifier workers*intra_op exceeds host CPUs; may contend under burst load",
				"workers", workers, "intra_op", intra, "cpus", cpus)
		}
		m, err := classifier.New(classifier.Config{
			ModelDir:     mDir,
			OnnxFilename: onnxFile,
			ORTLibDir:    cfg.ORTLibDir,
			Workers:      cfg.ClassifierWorkers,
			IntraOp:      cfg.ClassifierIntraOp,
		})
		switch {
		case errors.Is(err, classifier.ErrUnavailable):
			if cfg.RequireClassifier {
				return nil, fmt.Errorf("classifier required in strict mode: %w", err)
			}
			log.Warn("injection classifier unavailable in this build; running without it")
		case err != nil:
			return nil, fmt.Errorf("classifier: %w", err)
		default:
			st.Classifier, st.close = m, func() { _ = m.Close() }
			// TM-40 S1: the audit record names the weights by SHA-256, with the label beside them for humans.
			if d, err := fileDigest(filepath.Join(mDir, onnxFile)); err == nil {
				st.Digests["classifier"] = d
				st.Digests["classifier_label"] = mLabel
			} else {
				st.Digests["classifier"] = mLabel // unreadable weights: the name is still better than nothing
			}
			log.Info("injection classifier loaded", "model", mLabel, "workers", workers, "intra_op", intra, "sha256", st.Digests["classifier"])
		}
	}
	if cfg.RequireClassifier && st.Classifier == nil {
		st.Close()
		return nil, errors.New("classifier required in strict mode but was not loaded (check ZT_DETECTORS, ZT_MODELS_DIR, and ORT runtime)")
	}
	if (wants(cfg.Detectors, "taint") || wants(cfg.Detectors, "embedding")) && cfg.ModelsDir != "" {
		dir := filepath.Join(cfg.ModelsDir, "potion-base-8m")
		if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
			log.Warn("potion-base-8M not found; semantic taint and the embedding head are disabled", "dir", dir)
		} else {
			m, err := embed.Load(dir)
			if err != nil {
				st.Close()
				return nil, fmt.Errorf("embedder: %w", err)
			}
			st.Embedder = m
			// TM-40 S1: the embedding weights are hashed like the classifier's.
			if d, err := fileDigest(filepath.Join(dir, "model.safetensors")); err == nil {
				st.Digests["embedder"] = d
				st.Digests["embedder_label"] = "potion-base-8m"
			} else {
				st.Digests["embedder"] = "potion-base-8m"
			}
			log.Info("embedding model loaded", "model", "potion-base-8M", "dim", m.Dim(), "sha256", st.Digests["embedder"])
		}
	}

	arts := detect.Artefacts{SemanticTau: detect.DefaultSemanticTau} // zero Weights select structural.DefaultWeights
	if cfg.ArtefactsDir != "" {
		if arts, err = detect.LoadArtefacts(cfg.ArtefactsDir); err != nil {
			st.Close()
			return nil, err
		}
	}
	for k, v := range arts.Digests {
		st.Digests[k] = v
	}
	opt := detect.Options{Classifier: st.Classifier, SemanticTau: arts.SemanticTau, Weights: arts.Weights,
		Stacker: arts.Stacker, Conformal: arts.Conformal, ClassifierBudget: cfg.ClassifierBudget,
		CascadeThreshold: cfg.ClassifierCascadeThresh, Detectors: cfg.Detectors}
	if st.Embedder != nil {
		opt.Embedder, opt.Head = st.Embedder, arts.Head
	} else if arts.Head != nil {
		log.Warn("embedding head present but no embedder loaded; head disabled")
	}
	if arts.Stacker == nil {
		log.Warn("no trained fusion (fusion.json); injection evidence is combined with the interim noisy-OR")
	}
	st.Detect, err = detect.New(opt)
	if err != nil {
		st.Close()
		return nil, fmt.Errorf("detectors: %w", err)
	}
	return st, nil
}

// fileDigest is the SHA-256 of a file's bytes, or an error naming the path; callers fall back to the model label
// when a model file cannot be read (TM-40 S1).
func fileDigest(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// resolveClassifierModel locates the classifier directory under modelsDir, preferring models/classifier/
// (bake-off winner) over models/pg2-22m/, and selecting model.quant.onnx when present or model.onnx otherwise.
func resolveClassifierModel(modelsDir string) (dir, onnxFile, label string) {
	// One shipped classifier (DETECT §5.3): the bake-off winner, a fine-tune of bge-small-en-v1.5, FP32 export (the
	// INT8 export failed the parity gate). An INT8 file, if one passes the gate later, takes precedence.
	d := filepath.Join(modelsDir, "classifier")
	if _, err := os.Stat(filepath.Join(d, "model.quant.onnx")); err == nil {
		return d, "model.quant.onnx", "bge-small-en-v1.5-ft-int8"
	}
	return d, "model.onnx", "bge-small-en-v1.5-ft-fp32"
}

// wants reports whether the ZT_DETECTORS list enables a family (empty or "all" enables all).
func wants(list []string, family string) bool {
	if len(list) == 0 {
		return true
	}
	for _, d := range list {
		if d == "all" || d == family {
			return true
		}
	}
	return false
}

func loadTables(path string, log *slog.Logger) (decide.Tables, string, error) {
	if path == "" {
		log.Warn("no decide tables path configured (ZT_DECIDE_TABLES_PATH unset); using built-in default thresholds",
			"digest", "default")
		return decide.DefaultTables(), "default", nil
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- path comes from the operator's configuration
	if errors.Is(err, fs.ErrNotExist) {
		// Fail-open is deliberate (the broker still decides, just with uncalibrated thresholds), so it must be
		// loud: a missing calibration file looks the same in every other log line as a loaded one.
		log.Warn("decide tables file missing; using built-in default thresholds until it appears",
			"path", path, "digest", "default")
		return decide.DefaultTables(), "default", nil
	}
	if err != nil {
		return decide.Tables{}, "", fmt.Errorf("decide tables: %w", err)
	}
	t, err := decide.ParseTables(raw)
	if err != nil {
		return decide.Tables{}, "", fmt.Errorf("decide tables: %w", err)
	}
	sum := sha256.Sum256(raw)
	return t, hex.EncodeToString(sum[:]), nil
}
