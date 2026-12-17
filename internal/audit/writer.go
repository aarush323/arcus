package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aarush323/zscalerthon/internal/core"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

const (
	defaultQueueCap           = 512
	defaultCheckpointRecords  = 100
	defaultCheckpointInterval = 5 * time.Second
	defaultFlushRecords       = 32
	defaultFlushWait          = 250 * time.Microsecond
	defaultRotateBytes        = 64 << 20
)

var (
	// ErrWriterClosed is returned when Append is called after Close.
	ErrWriterClosed = errors.New("audit writer is closed")
	// ErrWriterUnhealthy is returned when the writer has failed a write/sync and flipped unhealthy.
	ErrWriterUnhealthy = errors.New("audit writer is unhealthy")

	reRotatedSegment = regexp.MustCompile(`^audit-(\d{12})-(\d{12})\.jsonl$`)
)

// WriterConfig configures the single-writer tamper-evident audit log (AUDIT D5, D10).
// All settings are passed in as a struct; internal/audit never calls os.Getenv.
type WriterConfig struct {
	Path                 string
	KeyPath              string
	CheckpointDir        string
	CheckpointRecords    int
	CheckpointInterval   time.Duration
	FlushRecords         int
	FlushWait            time.Duration
	RotateBytes          int64
	AnchorDir            string
	WitnessAnchorReadDir string
	WitnessSock          string
	WitnessPubkeyPath    string
	WitnessFailOpen      bool
	Format               string // "native" | "sandbox"
	SandboxAuditPath     string
	IncludeRedactedArgs  bool
	BrokerID             string
	ProductVersion       string
	Clock                func() time.Time
	Adapter              SandboxAdapter
	Logger               *slog.Logger
}

func (c *WriterConfig) withDefaults() error {
	if c.Path == "" {
		return errors.New("audit Path is required")
	}
	if c.KeyPath == "" {
		return errors.New("audit KeyPath is required")
	}
	if c.CheckpointDir == "" {
		c.CheckpointDir = filepath.Join(filepath.Dir(c.Path), "checkpoints")
	}
	if c.CheckpointRecords <= 0 {
		c.CheckpointRecords = defaultCheckpointRecords
	}
	if c.CheckpointInterval <= 0 {
		c.CheckpointInterval = defaultCheckpointInterval
	}
	if c.FlushRecords <= 0 {
		c.FlushRecords = defaultFlushRecords
	}
	if c.FlushWait < 0 {
		c.FlushWait = defaultFlushWait
	}
	if c.RotateBytes <= 0 {
		c.RotateBytes = defaultRotateBytes
	}
	if c.BrokerID == "" {
		c.BrokerID = "broker"
	}
	if c.ProductVersion == "" {
		c.ProductVersion = DefaultProductVersion
	}
	if c.Clock == nil {
		c.Clock = time.Now
	}
	if c.Adapter == nil {
		c.Adapter = NoopAdapter{}
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	return nil
}

type appendReq struct {
	in        core.AuditInput
	done      chan appendResp
	started   atomic.Bool
	cancelled atomic.Bool
}

type appendResp struct {
	receipt core.AuditReceipt
	err     error
}

type keyReloadReq struct {
	done chan error
}

// Writer owns the active audit.jsonl file descriptor, sequence number, hash chain head,
// and RFC 6962 Merkle frontier in a single writer goroutine (AUDIT D5, PROXY D13).
type Writer struct {
	cfg              WriterConfig
	signer           note.Signer
	witness          *WitnessClient
	witnessVerifiers note.Verifiers
	anchor           *DirAnchor

	file       *os.File
	mirrorFile *os.File
	merkle     *MerkleTree

	seq                    int64
	segmentFirstSeq        int64
	lastHash               Hash
	fileSize               int64
	recordsSinceCheckpoint int
	lastCheckpointSize     int64
	lastWitnessedSize      int64
	lastWitnessFailEventAt time.Time

	ch        chan *appendReq
	reloadCh  chan keyReloadReq
	stopCh    chan struct{}
	stoppedCh chan struct{}

	maxPolicyVersion atomic.Int64
	maxPolicyMu      sync.RWMutex
	maxPolicyDigest  string

	healthy        atomic.Bool
	witnessHealthy atomic.Bool
	closed         atomic.Bool
	closeMu        sync.Mutex
}

// Open opens or creates the audit log, verifies existing segments, recovers a partial
// trailing line if present (AUDIT D5), and starts the single writer goroutine.
func Open(cfg WriterConfig) (*Writer, error) {
	if err := cfg.withDefaults(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(cfg.Path), 0o750); err != nil {
		return nil, fmt.Errorf("mkdir audit dir: %w", err)
	}
	if err := os.MkdirAll(cfg.CheckpointDir, 0o750); err != nil {
		return nil, fmt.Errorf("mkdir checkpoint dir: %w", err)
	}
	signer, err := LoadSigner(cfg.KeyPath)
	if err != nil {
		return nil, err
	}

	w := &Writer{
		cfg:       cfg,
		signer:    signer,
		merkle:    NewMerkleTree(),
		ch:        make(chan *appendReq, defaultQueueCap),
		reloadCh:  make(chan keyReloadReq, 1),
		stopCh:    make(chan struct{}),
		stoppedCh: make(chan struct{}),
	}
	if cfg.WitnessSock != "" {
		w.witness = &WitnessClient{SocketPath: cfg.WitnessSock, Clock: cfg.Clock}
	}
	if cfg.AnchorDir != "" {
		w.anchor = &DirAnchor{Dir: cfg.AnchorDir}
	}
	if cfg.WitnessPubkeyPath != "" {
		v, err := LoadVerifiers(cfg.WitnessPubkeyPath)
		if err != nil {
			return nil, fmt.Errorf("load witness verifier keyring: %w", err)
		}
		w.witnessVerifiers = v
	}

	truncatedBytes, err := w.recoverExisting()
	if err != nil {
		return nil, err
	}
	if err := w.restoreLastWitnessedSize(); err != nil {
		return nil, err
	}

	sidecarPath := filepath.Join(cfg.CheckpointDir, "tree.hashes")
	if err := w.merkle.OpenMerkleSidecar(sidecarPath); err != nil {
		return nil, err
	}

	f, err := os.OpenFile(cfg.Path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o640) // #nosec G302 -- AUDIT.md mode 0640: the SOC reader group tails the log
	if err != nil {
		_ = w.merkle.Close()
		return nil, fmt.Errorf("open audit log %s: %w", cfg.Path, err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		_ = w.merkle.Close()
		return nil, fmt.Errorf("stat audit log %s: %w", cfg.Path, err)
	}
	w.file = f
	w.fileSize = info.Size()

	if cfg.SandboxAuditPath != "" {
		mf, err := os.OpenFile(cfg.SandboxAuditPath, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o640) // #nosec G302 -- AUDIT.md mode 0640: the SOC reader group tails the log
		if err != nil {
			_ = w.file.Close()
			_ = w.merkle.Close()
			return nil, fmt.Errorf("open sandbox mirror %s: %w", cfg.SandboxAuditPath, err)
		}
		w.mirrorFile = mf
	}

	w.healthy.Store(true)
	w.witnessHealthy.Store(true)
	go w.run()

	if truncatedBytes > 0 {
		w.cfg.Logger.Warn("audit tail recovered after partial write",
			"path", cfg.Path,
			"truncated_bytes", truncatedBytes,
			"recovered_seq", w.seq,
		)
		_, err := w.Append(context.Background(), core.AuditInput{
			Kind:      core.KindMCPEvent,
			EventType: "audit_tail_recovered",
			At:        w.cfg.Clock(),
			Verdict: &core.Verdict{
				Outcome: core.AllowWithMonitoring,
				Operator: core.OperatorExplanation{
					Summary:    fmt.Sprintf("recovered partial trailing audit line (%d truncated bytes)", truncatedBytes),
					TemplateID: "audit_tail_recovered",
				},
			},
		})
		if err != nil {
			_ = w.Close(context.Background())
			return nil, fmt.Errorf("append audit_tail_recovered: %w", err)
		}
	}

	return w, nil
}

// Healthy reports whether the audit writer is healthy (PROXY D13 /readyz).
// When a witness is configured, a witness failure flips this false until a checkpoint is cosigned again.
func (w *Writer) Healthy() bool {
	return w.healthy.Load() && w.witnessHealthy.Load() && !w.closed.Load()
}

// MaxPolicyVersion returns the highest bundle version from a successful policy_reload
// record observed at runtime or recovered from the existing audit log.
func (w *Writer) MaxPolicyVersion() int64 {
	return w.maxPolicyVersion.Load()
}

// MaxPolicyDigest returns the bundle digest recorded alongside MaxPolicyVersion on the
// latest successful policy_reload record.
func (w *Writer) MaxPolicyDigest() string {
	w.maxPolicyMu.RLock()
	defer w.maxPolicyMu.RUnlock()
	return w.maxPolicyDigest
}

func (w *Writer) observePolicyVersion(rec Record) {
	if rec.Kind != string(core.KindPolicyReload) || rec.PolicyReload == nil || rec.PolicyReload.Error != "" || rec.Policy.BundleVersion <= 0 {
		return
	}
	v := rec.Policy.BundleVersion
	digest := rec.Policy.BundleDigest
	if digest == "" {
		digest = rec.PolicyReload.NewDigest
	}
	w.maxPolicyMu.Lock()
	defer w.maxPolicyMu.Unlock()
	cur := w.maxPolicyVersion.Load()
	if v < cur {
		return
	}
	if v == cur && w.maxPolicyDigest != "" && (digest == "" || digest == w.maxPolicyDigest) {
		return
	}
	w.maxPolicyVersion.Store(v)
	w.maxPolicyDigest = digest
}

// Append enqueues an audit record and blocks until it is durable (fdatasync'd)
// or ctx expires (AUDIT D5, PROXY D13).
func (w *Writer) Append(ctx context.Context, in core.AuditInput) (core.AuditReceipt, error) {
	if w.closed.Load() {
		return core.AuditReceipt{}, ErrWriterClosed
	}
	if !w.healthy.Load() {
		return core.AuditReceipt{}, ErrWriterUnhealthy
	}
	if err := ctx.Err(); err != nil {
		return core.AuditReceipt{}, err
	}

	req := &appendReq{
		in:   in,
		done: make(chan appendResp, 1),
	}

	select {
	case w.ch <- req:
	case <-w.stopCh:
		return core.AuditReceipt{}, ErrWriterClosed
	case <-ctx.Done():
		return core.AuditReceipt{}, ctx.Err()
	}

	select {
	case resp := <-req.done:
		return resp.receipt, resp.err
	case <-ctx.Done():
		// Cancel only if the writer has not yet picked up the record (PROXY D13).
		if !req.started.Load() {
			req.cancelled.Store(true)
			return core.AuditReceipt{}, ctx.Err()
		}
		resp := <-req.done
		return resp.receipt, resp.err
	}
}

// ReloadKey reloads the Ed25519 signer from KeyPath for key rotation (AUDIT D4).
func (w *Writer) ReloadKey() error {
	if w.closed.Load() {
		return ErrWriterClosed
	}
	req := keyReloadReq{done: make(chan error, 1)}
	select {
	case w.reloadCh <- req:
	case <-w.stopCh:
		return ErrWriterClosed
	}
	return <-req.done
}

// Close flushes all queued records, signs and persists a final checkpoint, and closes files.
func (w *Writer) Close(ctx context.Context) error {
	w.closeMu.Lock()
	defer w.closeMu.Unlock()

	if w.closed.Swap(true) {
		return nil
	}
	close(w.stopCh)

	select {
	case <-w.stoppedCh:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (w *Writer) run() {
	defer close(w.stoppedCh)
	defer func() {
		if w.file != nil {
			_ = w.file.Close()
		}
		if w.mirrorFile != nil {
			_ = w.mirrorFile.Close()
		}
		_ = w.merkle.Close()
	}()

	ticker := time.NewTicker(w.cfg.CheckpointInterval)
	defer ticker.Stop()

	for {
		select {
		case req := <-w.ch:
			batch := w.collectBatch(req)
			w.processBatch(batch)
		case rreq := <-w.reloadCh:
			s, err := LoadSigner(w.cfg.KeyPath)
			if err == nil {
				w.signer = s
			}
			rreq.done <- err
		case <-ticker.C:
			if w.healthy.Load() && (w.recordsSinceCheckpoint > 0 || (w.witness != nil && !w.witnessHealthy.Load() && w.seq > 0)) {
				w.emitCheckpoint(context.Background())
			}
		case <-w.stopCh:
			w.drainAndShutdown()
			return
		}
	}
}

func (w *Writer) drainAndShutdown() {
	for {
		var batch []*appendReq
		for len(batch) < w.cfg.FlushRecords {
			select {
			case req := <-w.ch:
				batch = append(batch, req)
			default:
				goto flush
			}
		}
	flush:
		if len(batch) == 0 {
			break
		}
		w.processBatch(batch)
	}
	if w.healthy.Load() && w.seq > 0 && w.seq > w.lastCheckpointSize {
		w.emitCheckpoint(context.Background())
	}
}

// collectBatch implements smart group commit (AUDIT D5):
//   - Low concurrency (0 queued after first): returns [first] immediately with zero sleep.
//   - High concurrency (>0 queued): drains up to FlushRecords, waiting at most FlushWait.
func (w *Writer) collectBatch(first *appendReq) []*appendReq {
	batch := []*appendReq{first}
	if w.cfg.FlushRecords <= 1 || len(w.ch) == 0 {
		return batch
	}

	// Drain immediately available items.
	for len(batch) < w.cfg.FlushRecords {
		select {
		case req := <-w.ch:
			batch = append(batch, req)
		default:
			goto maybeWait
		}
	}
	return batch

maybeWait:
	if w.cfg.FlushWait <= 0 {
		return batch
	}
	timer := time.NewTimer(w.cfg.FlushWait)
	defer timer.Stop()
	for len(batch) < w.cfg.FlushRecords {
		select {
		case req := <-w.ch:
			batch = append(batch, req)
		case <-timer.C:
			return batch
		case <-w.stopCh:
			return batch
		}
	}
	return batch
}

type preparedRecord struct {
	req        *appendReq
	rec        Record
	line       []byte
	mirrorLine []byte
}

func (w *Writer) processBatch(batch []*appendReq) {
	if !w.healthy.Load() {
		for _, req := range batch {
			req.done <- appendResp{err: ErrWriterUnhealthy}
		}
		return
	}

	prepared := make([]preparedRecord, 0, len(batch))
	var buf bytes.Buffer
	var mirrorBuf bytes.Buffer

	// Tentatively advance seq/hash only for valid records; rollback if write fails.
	nextSeq := w.seq
	nextPrev := w.lastHash

	for _, req := range batch {
		if req.cancelled.Load() {
			continue
		}
		req.started.Store(true)
		if req.cancelled.Load() {
			continue
		}

		seq := nextSeq + 1
		var prevPtr *Hash
		if seq > 1 {
			p := nextPrev
			prevPtr = &p
		}

		rec, line, mirrorLine, err := w.prepareOne(req.in, seq, prevPtr, nextPrev)
		if err != nil {
			// Validation error affects only this caller; writer remains healthy.
			req.done <- appendResp{err: err}
			continue
		}

		buf.Write(line)
		if len(mirrorLine) > 0 {
			mirrorBuf.Write(mirrorLine)
		}
		prepared = append(prepared, preparedRecord{
			req:        req,
			rec:        rec,
			line:       line,
			mirrorLine: mirrorLine,
		})
		nextSeq = seq
		nextPrev = rec.Hash
	}

	if len(prepared) == 0 {
		return
	}

	if err := w.writeAndSync(buf.Bytes(), mirrorBuf.Bytes()); err != nil {
		w.healthy.Store(false)
		w.cfg.Logger.Error("audit write/fdatasync failed; marking writer unhealthy", "error", err)
		for _, p := range prepared {
			p.req.done <- appendResp{err: err}
		}
		return
	}

	// Commit in-memory state after durable fdatasync.
	for _, p := range prepared {
		if w.segmentFirstSeq == 0 {
			w.segmentFirstSeq = p.rec.Seq
		}
		w.seq = p.rec.Seq
		w.lastHash = p.rec.Hash
		if _, _, err := w.merkle.Append(p.rec.Hash); err != nil {
			w.healthy.Store(false)
			p.req.done <- appendResp{err: err}
			continue
		}
		w.recordsSinceCheckpoint++
		w.observePolicyVersion(p.rec)
		p.req.done <- appendResp{
			receipt: core.AuditReceipt{
				Seq:        p.rec.Seq,
				DecisionID: p.rec.DecisionID,
				Hash:       p.rec.Hash,
			},
		}
	}
	w.fileSize += int64(buf.Len())

	// Check rotation and checkpoint triggers after acking callers.
	if w.cfg.RotateBytes > 0 && w.fileSize >= w.cfg.RotateBytes {
		if err := w.rotateSegment(); err != nil {
			w.healthy.Store(false)
			w.cfg.Logger.Error("audit rotation failed; marking writer unhealthy", "error", err)
		}
	} else if w.recordsSinceCheckpoint >= w.cfg.CheckpointRecords {
		w.emitCheckpoint(context.Background())
	}
}

func (w *Writer) prepareOne(in core.AuditInput, seq int64, prevPtr *Hash, prevHash Hash) (Record, []byte, []byte, error) {
	rec, err := BuildRecord(
		in,
		seq,
		prevPtr,
		w.cfg.Clock(),
		w.cfg.BrokerID,
		w.cfg.ProductVersion,
		w.cfg.IncludeRedactedArgs,
	)
	if err != nil {
		return Record{}, nil, nil, err
	}
	return w.finalizeRecord(rec, prevHash)
}

func (w *Writer) finalizeRecord(rec Record, prevHash Hash) (Record, []byte, []byte, error) {
	canon, err := CanonicalWithAdapter(rec, w.cfg.Adapter)
	if err != nil {
		return Record{}, nil, nil, err
	}
	rec.Hash = ChainCanonical(prevHash, canon)

	line, err := encodeRecordLine(canon, rec.Hash)
	if err != nil {
		return Record{}, nil, nil, err
	}
	if len(line)-1 > MaxRecordBytes {
		return Record{}, nil, nil, fmt.Errorf("audit record seq %d exceeds MaxRecordBytes (%d > %d)", rec.Seq, len(line)-1, MaxRecordBytes)
	}

	var mirrorLine []byte
	if w.mirrorFile != nil && w.cfg.Adapter != nil {
		ml, err := w.cfg.Adapter.MirrorLine(rec)
		if err != nil {
			return Record{}, nil, nil, fmt.Errorf("sandbox mirror line: %w", err)
		}
		if len(ml) > 0 {
			if ml[len(ml)-1] != '\n' {
				ml = append(ml, '\n')
			}
			mirrorLine = ml
		}
	}
	return rec, line, mirrorLine, nil
}

// encodeRecordLine injects `"hash":"<64hex>"` into the canonical JSON object and appends '\n'.
func encodeRecordLine(canon []byte, h Hash) ([]byte, error) {
	if len(canon) < 2 || canon[len(canon)-1] != '}' {
		return nil, errors.New("canonical record is not a JSON object")
	}
	hashField := `,"hash":"` + h.String() + `"}`
	out := make([]byte, 0, len(canon)+len(hashField)+1)
	out = append(out, canon[:len(canon)-1]...)
	out = append(out, hashField...)
	out = append(out, '\n')
	return out, nil
}

func (w *Writer) writeAndSync(data, mirrorData []byte) error {
	if _, err := w.file.Write(data); err != nil {
		return fmt.Errorf("write audit log: %w", err)
	}
	if err := fdatasync(w.file); err != nil {
		return fmt.Errorf("fdatasync audit log: %w", err)
	}
	if w.mirrorFile != nil && len(mirrorData) > 0 {
		if _, err := w.mirrorFile.Write(mirrorData); err != nil {
			return fmt.Errorf("write sandbox mirror: %w", err)
		}
		if err := fdatasync(w.mirrorFile); err != nil {
			return fmt.Errorf("fdatasync sandbox mirror: %w", err)
		}
	}
	return nil
}

func (w *Writer) emitCheckpoint(ctx context.Context) {
	if w.seq == 0 {
		return
	}
	root, err := w.merkle.Root()
	if err != nil {
		w.cfg.Logger.Error("compute merkle root for checkpoint failed", "error", err)
		return
	}
	origin := CheckpointOrigin(w.cfg.BrokerID)
	signed, err := SignCheckpoint(origin, w.seq, root, w.lastHash, w.signer)
	if err != nil {
		w.cfg.Logger.Error("sign checkpoint failed", "error", err)
		return
	}

	witnessFailed := false
	var witnessErr error
	if w.witness != nil {
		// Reconcile lastWitnessedSize from verified on-disk checkpoints/anchors when recovering from an
		// earlier witness failure, in case the witness persisted a checkpoint before its socket reply was lost.
		if !w.witnessHealthy.Load() {
			w.reconcileWitnessedSize()
		}
		var proof tlog.TreeProof
		if w.lastWitnessedSize > 0 && w.lastWitnessedSize < w.seq {
			proof, err = w.merkle.ProveConsistency(w.seq, w.lastWitnessedSize)
			if err != nil {
				witnessFailed = true
				witnessErr = err
			}
		}
		if !witnessFailed {
			cosig, err := w.witness.Submit(ctx, signed, w.lastWitnessedSize, proof)
			if err != nil {
				witnessFailed = true
				witnessErr = err
			} else {
				cosigned := AppendCosignature(signed, cosig)
				if w.cfg.WitnessPubkeyPath != "" {
					if verr := verifyWitnessCosignature(cosigned, w.witnessVerifiers); verr != nil {
						witnessFailed = true
						witnessErr = verr
					}
				}
				if !witnessFailed {
					signed = cosigned
					w.lastWitnessedSize = w.seq
					w.witnessHealthy.Store(true)
					w.lastWitnessFailEventAt = time.Time{}
				}
			}
		}
	}
	if witnessFailed && !w.cfg.WitnessFailOpen {
		wasHealthy := w.witnessHealthy.Swap(false)
		w.cfg.Logger.Error("witness unavailable; refusing to persist uncosigned checkpoint", "error", witnessErr)
		now := w.cfg.Clock()
		if wasHealthy || w.lastWitnessFailEventAt.IsZero() || now.Sub(w.lastWitnessFailEventAt) >= time.Minute {
			w.appendInternalEvent("witness_unavailable", fmt.Sprintf("witness unavailable: %v", witnessErr))
			w.lastWitnessFailEventAt = now
		}
		w.recordsSinceCheckpoint = 0
		return
	}

	if _, err := WriteCheckpointAtomic(w.cfg.CheckpointDir, w.seq, signed); err != nil {
		w.cfg.Logger.Error("persist checkpoint failed", "error", err)
		return
	}
	if w.anchor != nil {
		if err := w.anchor.Save(w.seq, signed); err != nil {
			w.cfg.Logger.Error("persist anchor checkpoint failed", "error", err)
		}
	}
	if err := w.merkle.Sync(); err != nil {
		w.cfg.Logger.Warn("sync merkle sidecar failed", "error", err)
	}
	w.lastCheckpointSize = w.seq
	w.recordsSinceCheckpoint = 0

	if witnessFailed {
		w.cfg.Logger.Error("witness unavailable; checkpoint persisted without cosignature", "error", witnessErr)
		w.appendInternalEvent("witness_unavailable", fmt.Sprintf("witness unavailable: %v", witnessErr))
	}
}

func verifyWitnessCosignature(raw []byte, witnessVerifiers note.Verifiers) error {
	if witnessVerifiers == nil {
		return errors.New("witness verifier keyring not configured")
	}
	n, err := note.Open(raw, witnessVerifiers)
	if err != nil {
		return fmt.Errorf("verify witness cosignature: %w", err)
	}
	if len(n.Sigs) == 0 {
		return errors.New("witness cosignature not verified: no trusted witness signature")
	}
	if _, err := ParseCheckpointBody(n.Text); err != nil {
		return fmt.Errorf("verify cosigned checkpoint body: %w", err)
	}
	return nil
}

// appendInternalEvent appends a lifecycle mcp_event directly from the writer goroutine.
func (w *Writer) appendInternalEvent(eventType, summary string) {
	seq := w.seq + 1
	var prevPtr *Hash
	if seq > 1 {
		p := w.lastHash
		prevPtr = &p
	}
	rec, line, mirrorLine, err := w.prepareOne(core.AuditInput{
		Kind:      core.KindMCPEvent,
		EventType: eventType,
		At:        w.cfg.Clock(),
		Verdict: &core.Verdict{
			Outcome: core.AllowWithMonitoring,
			Operator: core.OperatorExplanation{
				Summary:    summary,
				TemplateID: eventType,
			},
		},
	}, seq, prevPtr, w.lastHash)
	if err != nil {
		return
	}
	if err := w.writeAndSync(line, mirrorLine); err != nil {
		w.healthy.Store(false)
		return
	}
	if w.segmentFirstSeq == 0 {
		w.segmentFirstSeq = rec.Seq
	}
	w.seq = rec.Seq
	w.lastHash = rec.Hash
	_, _, _ = w.merkle.Append(rec.Hash)
	w.fileSize += int64(len(line))
	w.recordsSinceCheckpoint++
}

// rotateSegment performs log rotation without breaking the chain (AUDIT D5).
func (w *Writer) rotateSegment() error {
	if err := fdatasync(w.file); err != nil {
		return fmt.Errorf("fdatasync before rotate: %w", err)
	}
	w.emitCheckpoint(context.Background())

	if err := w.file.Close(); err != nil {
		return fmt.Errorf("close before rotate: %w", err)
	}
	w.file = nil

	prevDigest, err := sha256File(w.cfg.Path)
	if err != nil {
		return fmt.Errorf("hash rotated segment: %w", err)
	}

	dir := filepath.Dir(w.cfg.Path)
	firstSeq := w.segmentFirstSeq
	if firstSeq == 0 {
		firstSeq = 1
	}
	lastSeq := w.seq
	rotatedName := fmt.Sprintf("audit-%012d-%012d.jsonl", firstSeq, lastSeq)
	rotatedPath := filepath.Join(dir, rotatedName)

	if err := os.Rename(w.cfg.Path, rotatedPath); err != nil {
		return fmt.Errorf("rename rotated segment: %w", err)
	}
	if err := syncDir(dir); err != nil {
		return err
	}

	newFile, err := os.OpenFile(w.cfg.Path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|os.O_APPEND, 0o640) // #nosec G302 -- AUDIT.md §rotation mode 0640: the SOC reader group tails the log
	if err != nil {
		return fmt.Errorf("open new audit segment: %w", err)
	}
	w.file = newFile
	w.fileSize = 0

	// Write the kind:"rotate" record binding the previous segment.
	rotSeq := w.seq + 1
	prev := w.lastHash
	rec, err := BuildRecord(
		core.AuditInput{
			Kind: core.KindRotate,
			At:   w.cfg.Clock(),
		},
		rotSeq,
		&prev,
		w.cfg.Clock(),
		w.cfg.BrokerID,
		w.cfg.ProductVersion,
		w.cfg.IncludeRedactedArgs,
	)
	if err != nil {
		return fmt.Errorf("build rotate record: %w", err)
	}
	rec.Rotate = &RotateRef{
		PrevFile:       rotatedName,
		PrevFileSHA256: prevDigest,
		PrevLastSeq:    lastSeq,
	}
	rec.OCSF = BuildOCSF(rec, w.cfg.ProductVersion)

	rec, line, mirrorLine, err := w.finalizeRecord(rec, prev)
	if err != nil {
		return fmt.Errorf("finalize rotate record: %w", err)
	}
	if err := w.writeAndSync(line, mirrorLine); err != nil {
		return fmt.Errorf("write rotate record: %w", err)
	}
	if err := syncDir(dir); err != nil {
		return err
	}

	w.segmentFirstSeq = rec.Seq
	w.seq = rec.Seq
	w.lastHash = rec.Hash
	if _, _, err := w.merkle.Append(rec.Hash); err != nil {
		return fmt.Errorf("merkle append rotate record: %w", err)
	}
	w.fileSize = int64(len(line))
	w.recordsSinceCheckpoint++
	return nil
}

// recoverExisting scans rotated segments and the active audit.jsonl on startup,
// verifying the chain and truncating a partial last line of the active file if needed (AUDIT D5).
func (w *Writer) recoverExisting() (int64, error) {
	dir := filepath.Dir(w.cfg.Path)
	rotated, err := listRotatedSegments(dir)
	if err != nil {
		return 0, err
	}

	// Verify all rotated segments strictly (no partial tail allowed in archived segments).
	for _, segPath := range rotated {
		data, err := os.ReadFile(segPath)
		if err != nil {
			return 0, fmt.Errorf("read rotated segment %s: %w", segPath, err)
		}
		if err := w.replaySegmentStrict(segPath, data); err != nil {
			return 0, err
		}
	}

	// Load active file if it exists.
	data, err := os.ReadFile(w.cfg.Path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("read active audit log %s: %w", w.cfg.Path, err)
	}
	if len(data) == 0 {
		return 0, nil
	}

	truncatedBytes, err := w.replayActiveWithRecovery(data)
	if err != nil {
		return 0, err
	}

	// Discover latest checkpoint size if checkpoints exist.
	w.lastCheckpointSize = findLatestCheckpointSize(w.cfg.CheckpointDir)
	return truncatedBytes, nil
}

func (w *Writer) replaySegmentStrict(path string, data []byte) error {
	lineNum := 0
	return forEachLine(data, MaxRecordBytes, func(line []byte) error {
		lineNum++
		rec, err := parseAndVerifyLine(line, w.seq+1, w.lastHash)
		if err != nil {
			return fmt.Errorf("%s:%d: %w", path, lineNum, err)
		}
		w.seq = rec.Seq
		w.lastHash = rec.Hash
		w.observePolicyVersion(rec)
		_, _, err = w.merkle.Append(rec.Hash)
		return err
	})
}

func (w *Writer) replayActiveWithRecovery(data []byte) (int64, error) {
	var offset int64
	lineNum := 0
	var activeFirstSeq int64

	for int(offset) < len(data) {
		lineNum++
		rest := data[offset:]
		nl := bytes.IndexByte(rest, '\n')
		if nl < 0 {
			// Unterminated final line: truncate back to offset.
			if err := truncateFile(w.cfg.Path, offset); err != nil {
				return 0, err
			}
			w.segmentFirstSeq = activeFirstSeq
			return int64(len(data)) - offset, nil
		}

		isLastLine := int(offset)+nl+1 == len(data)
		line := rest[:nl]
		if len(line) > MaxRecordBytes {
			if isLastLine {
				if err := truncateFile(w.cfg.Path, offset); err != nil {
					return 0, err
				}
				w.segmentFirstSeq = activeFirstSeq
				return int64(len(data)) - offset, nil
			}
			return 0, fmt.Errorf("%s:%d: line exceeds MaxRecordBytes", w.cfg.Path, lineNum)
		}

		rec, err := parseAndVerifyLine(line, w.seq+1, w.lastHash)
		if err != nil {
			if isLastLine {
				// Corrupt final line (crash mid-write): truncate to lastValidOffset.
				if err := truncateFile(w.cfg.Path, offset); err != nil {
					return 0, err
				}
				w.segmentFirstSeq = activeFirstSeq
				return int64(len(data)) - offset, nil
			}
			// Corruption before the final line is fatal (fail-closed, AUDIT D5).
			return 0, fmt.Errorf("%s:%d: %w", w.cfg.Path, lineNum, err)
		}

		if activeFirstSeq == 0 {
			activeFirstSeq = rec.Seq
		}
		w.seq = rec.Seq
		w.lastHash = rec.Hash
		w.observePolicyVersion(rec)
		if _, _, err := w.merkle.Append(rec.Hash); err != nil {
			return 0, err
		}
		offset += int64(nl + 1)
	}

	w.segmentFirstSeq = activeFirstSeq
	return 0, nil
}

func parseAndVerifyLine(line []byte, wantSeq int64, prevHash Hash) (Record, error) {
	canon, err := CanonicalRaw(line)
	if err != nil {
		return Record{}, fmt.Errorf("strict canonical check: %w", err)
	}
	var rec Record
	if err := decodeStrictRecord(line, &rec); err != nil {
		return Record{}, fmt.Errorf("decode record: %w", err)
	}
	if rec.Seq != wantSeq {
		return Record{}, fmt.Errorf("expected seq %d, got %d", wantSeq, rec.Seq)
	}
	if wantSeq == 1 {
		if rec.PrevHash != nil {
			return Record{}, errors.New("genesis record has non-null prev_hash")
		}
	} else {
		if rec.PrevHash == nil || *rec.PrevHash != prevHash {
			return Record{}, fmt.Errorf("prev_hash mismatch at seq %d", wantSeq)
		}
	}
	expected := ChainCanonical(prevHash, canon)
	if rec.Hash != expected {
		return Record{}, fmt.Errorf("hash mismatch at seq %d: expected %s, got %s", wantSeq, expected, rec.Hash)
	}
	return rec, nil
}

func decodeStrictRecord(line []byte, rec *Record) error {
	dec := json.NewDecoder(bytes.NewReader(line))
	if err := dec.Decode(rec); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after JSON record")
	}
	return nil
}

func truncateFile(path string, size int64) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return fmt.Errorf("open for truncate %s: %w", path, err)
	}
	defer f.Close()
	if err := f.Truncate(size); err != nil {
		return fmt.Errorf("truncate %s to %d: %w", path, size, err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync after truncate %s: %w", path, err)
	}
	return nil
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func listRotatedSegments(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read audit dir %s: %w", dir, err)
	}
	type seg struct {
		first int64
		path  string
	}
	var segs []seg
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		m := reRotatedSegment.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		first, _ := strconv.ParseInt(m[1], 10, 64)
		segs = append(segs, seg{first: first, path: filepath.Join(dir, e.Name())})
	}
	slices.SortFunc(segs, func(a, b seg) int {
		if a.first < b.first {
			return -1
		}
		if a.first > b.first {
			return 1
		}
		return strings.Compare(a.path, b.path)
	})
	out := make([]string, len(segs))
	for i, s := range segs {
		out[i] = s.path
	}
	return out, nil
}

func findLatestCheckpointSize(dir string) int64 {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	var maxSeq int64
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".ckpt") || e.Name() == "latest.ckpt" {
			continue
		}
		stem := strings.TrimSuffix(e.Name(), ".ckpt")
		if n, err := strconv.ParseInt(stem, 10, 64); err == nil && n > maxSeq {
			maxSeq = n
		}
	}
	return maxSeq
}

// restoreLastWitnessedSize finds the newest cosigned checkpoint on disk so a restarted
// broker resumes consistency proofs from the witness's last witnessed tree size.
func (w *Writer) restoreLastWitnessedSize() error {
	w.lastWitnessedSize = w.latestVerifiedWitnessedSize()
	return nil
}

// reconcileWitnessedSize advances lastWitnessedSize from verified on-disk checkpoints/anchors
// when recovering after a lost witness reply; it never moves backward or past w.seq.
func (w *Writer) reconcileWitnessedSize() {
	if latest := w.latestVerifiedWitnessedSize(); latest > w.lastWitnessedSize && latest <= w.seq {
		w.lastWitnessedSize = latest
	}
}

func (w *Writer) latestVerifiedWitnessedSize() int64 {
	dirs := make([]string, 0, 3)
	addDir := func(dir string) {
		if dir == "" {
			return
		}
		if slices.Contains(dirs, dir) {
			return
		}
		dirs = append(dirs, dir)
	}
	addDir(w.cfg.CheckpointDir)
	addDir(w.cfg.AnchorDir)
	addDir(w.cfg.WitnessAnchorReadDir)
	return findLatestWitnessedCheckpointSize(dirs, w.witnessVerifiers)
}

func findLatestWitnessedCheckpointSize(dirs []string, witnessVerifiers note.Verifiers) int64 {
	var maxSize int64
	for _, dir := range dirs {
		// Fast path: check latest.ckpt first before scanning historical checkpoint files.
		if raw, err := os.ReadFile(filepath.Join(dir, "latest.ckpt")); err == nil {
			if cp, ok := parseCosignedCheckpoint(raw, witnessVerifiers); ok && cp.Size > maxSize {
				maxSize = cp.Size
			}
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		// Collect numeric checkpoint files and verify newest-first so recovery is O(1) in the normal case.
		type numbered struct {
			name string
			seq  int64
		}
		var nums []numbered
		var others []string
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".ckpt") || e.Name() == "latest.ckpt" {
				continue
			}
			stem := strings.TrimSuffix(e.Name(), ".ckpt")
			if n, err := strconv.ParseInt(stem, 10, 64); err == nil {
				nums = append(nums, numbered{name: e.Name(), seq: n})
			} else {
				others = append(others, e.Name())
			}
		}
		slices.SortFunc(nums, func(a, b numbered) int {
			if a.seq > b.seq {
				return -1
			}
			if a.seq < b.seq {
				return 1
			}
			return 0
		})
		for _, n := range nums {
			if n.seq <= maxSize {
				break // remaining checkpoints are strictly older than what we already verified
			}
			raw, err := os.ReadFile(filepath.Join(dir, n.name))
			if err != nil {
				continue
			}
			if cp, ok := parseCosignedCheckpoint(raw, witnessVerifiers); ok && cp.Size > maxSize {
				maxSize = cp.Size
				break
			}
		}
		for _, name := range others {
			raw, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				continue
			}
			if cp, ok := parseCosignedCheckpoint(raw, witnessVerifiers); ok && cp.Size > maxSize {
				maxSize = cp.Size
			}
		}
	}
	return maxSize
}

// parseCosignedCheckpoint parses a checkpoint only when its C2SP note carries a broker
// signature plus a witness cosignature (cryptographically verified when a witness keyring is set).
func parseCosignedCheckpoint(raw []byte, witnessVerifiers note.Verifiers) (Checkpoint, bool) {
	verifiers := witnessVerifiers
	if verifiers == nil {
		verifiers = note.VerifierList()
	}
	n, err := note.Open(raw, verifiers)
	if err != nil {
		var unv *note.UnverifiedNoteError
		if !errors.As(err, &unv) || unv.Note == nil {
			return Checkpoint{}, false
		}
		n = unv.Note
	}
	if len(n.Sigs)+len(n.UnverifiedSigs) < 2 {
		return Checkpoint{}, false
	}
	if witnessVerifiers != nil && len(n.Sigs) == 0 {
		return Checkpoint{}, false
	}
	cp, err := ParseCheckpointBody(n.Text)
	if err != nil {
		return Checkpoint{}, false
	}
	return cp, true
}

// forEachLine iterates every newline-terminated line of data (adapted from Heimdall logfile.go).
func forEachLine(data []byte, maxLine int, fn func([]byte) error) error {
	for len(data) > 0 {
		end := bytes.IndexByte(data, '\n')
		if end < 0 {
			return errors.New("file does not end with a newline")
		}
		if end > maxLine {
			return fmt.Errorf("line length %d exceeds limit %d", end, maxLine)
		}
		if err := fn(data[:end]); err != nil {
			return err
		}
		data = data[end+1:]
	}
	return nil
}
