package policy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/aarush323/zscalerthon/internal/core"
)

// RollbackRingSize is the number of previous valid snapshots retained in memory (POLICY §5.5).
const RollbackRingSize = 3

// Reload trigger names written to core.PolicyReloadRecord.Trigger.
const (
	TriggerStartup  = "startup"
	TriggerSIGHUP   = "sighup"
	TriggerPoll     = "poll"
	TriggerManual   = "manual"
	TriggerRollback = "rollback"
)

// StoreConfig configures the policy Store loader and live-reload triggers.
type StoreConfig struct {
	Path             string
	PubkeyPath       string
	PollInterval     time.Duration
	AllowUnsigned    bool
	MinVersion       int64  // persisted minimum bundle version recovered from the audit log
	MinVersionDigest string // persisted digest for MinVersion (prevents same-version substitution across restarts)
	OnReload         func(core.PolicyReloadRecord)
	Now              func() time.Time // optional clock injection for tests
}

// Store holds the active immutable *Snapshot behind an atomic.Pointer and manages
// serialized validate-before-swap live reloads and an N=3 rollback ring.
type Store struct {
	cfg     StoreConfig
	current atomic.Pointer[Snapshot]

	mu              sync.Mutex
	ring            [RollbackRingSize]*Snapshot // index 0 = most recent previous snapshot
	ringLen         int
	lastStat        fileStatKey
	hasLastStat     bool
	lastPubStat     fileStatKey
	hasLastPubStat  bool
	lastFileSHA256  [32]byte
	hasLastFileHash bool
}

type fileStatKey struct {
	modTime int64
	size    int64
	ino     uint64
}

// NewStore creates a Store and performs the initial startup load.
// On failure, returns the PolicyReloadRecord (with Error set) and the error.
func NewStore(cfg StoreConfig) (*Store, core.PolicyReloadRecord, error) {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	s := &Store{cfg: cfg}
	rec, err := s.Reload(TriggerStartup)
	if err != nil {
		return nil, rec, err
	}
	return s, rec, nil
}

// NewStoreFromSnapshot creates an in-memory Store pre-populated with snap (useful for tests).
func NewStoreFromSnapshot(snap *Snapshot, cfg StoreConfig) *Store {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	s := &Store{cfg: cfg}
	if snap != nil {
		s.current.Store(snap)
	}
	return s
}

// Current returns the currently active immutable *Snapshot via a single atomic load.
func (s *Store) Current() *Snapshot {
	return s.current.Load()
}

// Reload reads the configured policy file and executes the 7-step validate-before-swap pipeline.
// Every attempt (success or failure) emits a core.PolicyReloadRecord.
func (s *Store) Reload(trigger string) (core.PolicyReloadRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	start := s.now()
	raw, fi, err := readCappedFile(s.cfg.Path, MaxBundleBytes)
	if err != nil {
		rec := s.failRecord(trigger, start, "", 0, "", err)
		s.notify(rec)
		return rec, err
	}

	s.lastStat = statKeyOf(fi)
	s.hasLastStat = true
	s.lastFileSHA256 = sha256.Sum256(raw)
	s.hasLastFileHash = true

	var keyring map[string]ed25519.PublicKey
	if s.cfg.PubkeyPath != "" {
		kraw, kfi, kerr := readCappedFile(s.cfg.PubkeyPath, MaxBundleBytes)
		if kerr != nil {
			err := fmt.Errorf("read policy keyring %q: %w", s.cfg.PubkeyPath, kerr)
			rec := s.failRecord(trigger, start, "", 0, "", err)
			s.notify(rec)
			return rec, err
		}
		s.lastPubStat = statKeyOf(kfi)
		s.hasLastPubStat = true
		keyring, kerr = ParseKeyring(kraw)
		if kerr != nil {
			err := fmt.Errorf("parse policy keyring %q: %w", s.cfg.PubkeyPath, kerr)
			rec := s.failRecord(trigger, start, "", 0, "", err)
			s.notify(rec)
			return rec, err
		}
	}

	return s.applyBytesLocked(raw, keyring, trigger, start)
}

// ReloadBytes executes the validate-before-swap pipeline on in-memory bundle bytes
// (DSSE envelope or raw YAML when AllowUnsigned is true).
func (s *Store) ReloadBytes(raw []byte, keyring map[string]ed25519.PublicKey, trigger string) (core.PolicyReloadRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.applyBytesLocked(raw, keyring, trigger, s.now())
}

func (s *Store) applyBytesLocked(raw []byte, keyring map[string]ed25519.PublicKey, trigger string, start time.Time) (core.PolicyReloadRecord, error) {
	if len(raw) > MaxBundleBytes {
		err := fmt.Errorf("policy bundle exceeds %d bytes", MaxBundleBytes)
		rec := s.failRecord(trigger, start, "", 0, "", err)
		s.notify(rec)
		return rec, err
	}

	// Step 2: Verify DSSE signature (fail-closed unless AllowUnsigned is true).
	yamlBytes, signerKeyID, err := s.unwrapPayload(raw, keyring)
	if err != nil {
		rec := s.failRecord(trigger, start, "", 0, "", err)
		s.notify(rec)
		return rec, err
	}

	digestArr := sha256.Sum256(yamlBytes)
	newDigest := hex.EncodeToString(digestArr[:])

	// Step 3/4: Strict YAML decode.
	bundle, err := DecodeYAML(yamlBytes)
	if err != nil {
		rec := s.failRecord(trigger, start, newDigest, 0, signerKeyID, err)
		s.notify(rec)
		return rec, err
	}

	old := s.current.Load()
	// Monotonic bundle_version check on live reload (old != nil).
	if old != nil && bundle.BundleVersion <= old.BundleVersion {
		err := errors.Join(ErrStalePolicyVersion,
			fmt.Errorf("bundle_version %d must be strictly greater than active version %d", bundle.BundleVersion, old.BundleVersion))
		rec := s.failRecord(trigger, start, newDigest, bundle.BundleVersion, signerKeyID, err)
		s.notify(rec)
		return rec, err
	}
	// Anti-rollback across restarts: the audit log is the durable version floor.
	if old == nil && s.cfg.MinVersion > 0 && bundle.BundleVersion < s.cfg.MinVersion {
		err := errors.Join(ErrStalePolicyVersion,
			fmt.Errorf("bundle_version %d is below persisted minimum version %d", bundle.BundleVersion, s.cfg.MinVersion))
		rec := s.failRecord(trigger, start, newDigest, bundle.BundleVersion, signerKeyID, err)
		s.notify(rec)
		return rec, err
	}
	if old == nil && s.cfg.MinVersion > 0 && bundle.BundleVersion == s.cfg.MinVersion &&
		s.cfg.MinVersionDigest != "" && newDigest != s.cfg.MinVersionDigest {
		err := errors.Join(ErrStalePolicyVersion,
			fmt.Errorf("bundle_version %d digest %s does not match persisted digest %s", bundle.BundleVersion, newDigest, s.cfg.MinVersionDigest))
		rec := s.failRecord(trigger, start, newDigest, bundle.BundleVersion, signerKeyID, err)
		s.notify(rec)
		return rec, err
	}

	// Step 5: Semantic validation, lint L01-L10, and compilation into immutable Snapshot.
	next, err := Compile(bundle, newDigest, signerKeyID, s.now())
	if err != nil {
		rec := s.failRecord(trigger, start, newDigest, bundle.BundleVersion, signerKeyID, err)
		s.notify(rec)
		return rec, err
	}

	// Step 6: Privilege diff.
	privChange, privDiff := PrivilegeUnchanged, []string(nil)
	if old != nil {
		privChange, privDiff = DiffPrivilege(old, next)
	}

	// Step 7: Push previous snapshot onto N=3 rollback ring and atomically swap.
	if old != nil {
		s.pushRollbackLocked(old)
	}
	s.current.Store(next)

	rec := core.PolicyReloadRecord{
		NewVersion:      next.BundleVersion,
		NewDigest:       next.BundleDigest,
		SignerKeyID:     signerKeyID,
		Trigger:         trigger,
		DurationUS:      s.now().Sub(start).Microseconds(),
		PrivilegeChange: privChange,
		PrivilegeDiff:   privDiff,
	}
	if old != nil {
		rec.OldVersion = old.BundleVersion
		rec.OldDigest = old.BundleDigest
	}
	s.notify(rec)
	return rec, nil
}

func (s *Store) unwrapPayload(raw []byte, keyring map[string]ed25519.PublicKey) ([]byte, string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, "", invalidf("policy bundle is empty")
	}

	isJSON := trimmed[0] == '{'
	if !s.cfg.AllowUnsigned {
		if len(keyring) == 0 {
			return nil, "", errors.Join(ErrUnsignedPolicy, errors.New("trusted keyring is required when unsigned policies are disallowed"))
		}
		if !isJSON {
			return nil, "", errors.Join(ErrUnsignedPolicy, errors.New("policy file is not a signed DSSE JSON envelope"))
		}
		var env Envelope
		if err := json.Unmarshal(trimmed, &env); err != nil {
			return nil, "", errors.Join(ErrSignatureInvalid, fmt.Errorf("decode DSSE envelope: %w", err))
		}
		return Verify(env, keyring)
	}

	// AllowUnsigned == true (local tests only): if it's a DSSE JSON envelope, verify if keyring is provided,
	// otherwise decode payload; if it's raw YAML, pass through directly.
	if isJSON {
		var env Envelope
		if err := json.Unmarshal(trimmed, &env); err == nil && env.PayloadType != "" {
			if len(keyring) > 0 {
				return Verify(env, keyring)
			}
			// No keyring provided in AllowUnsigned test mode: refuse if payload type mismatches.
			if env.PayloadType != PayloadTypePolicy {
				return nil, "", errors.Join(ErrSignatureInvalid, fmt.Errorf("unexpected payloadType %q", env.PayloadType))
			}
		}
	}
	return raw, "", nil
}

// Rollback reverts the active snapshot to the most recent valid snapshot in the N=3 rollback ring.
func (s *Store) Rollback() (*Snapshot, core.PolicyReloadRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	start := s.now()
	if s.ringLen == 0 {
		err := errors.New("no previous snapshot available for rollback")
		rec := s.failRecord(TriggerRollback, start, "", 0, "", err)
		s.notify(rec)
		return nil, rec, err
	}

	old := s.current.Load()
	prev := s.ring[0]
	for i := 0; i < s.ringLen-1; i++ {
		s.ring[i] = s.ring[i+1]
	}
	s.ring[s.ringLen-1] = nil
	s.ringLen--

	privChange, privDiff := DiffPrivilege(old, prev)
	s.current.Store(prev)

	rec := core.PolicyReloadRecord{
		NewVersion:      prev.BundleVersion,
		NewDigest:       prev.BundleDigest,
		SignerKeyID:     prev.SignerKeyID,
		Trigger:         TriggerRollback,
		DurationUS:      s.now().Sub(start).Microseconds(),
		PrivilegeChange: privChange,
		PrivilegeDiff:   privDiff,
	}
	if old != nil {
		rec.OldVersion = old.BundleVersion
		rec.OldDigest = old.BundleDigest
	}
	s.notify(rec)
	return prev, rec, nil
}

// History returns the retained previous valid snapshots in newest-first order (up to N=3).
func (s *Store) History() []*Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*Snapshot, s.ringLen)
	copy(out, s.ring[:s.ringLen])
	return out
}

func (s *Store) pushRollbackLocked(snap *Snapshot) {
	// Shift right and insert at 0.
	limit := s.ringLen
	if limit >= RollbackRingSize {
		limit = RollbackRingSize - 1
	}
	for i := limit; i > 0; i-- {
		s.ring[i] = s.ring[i-1]
	}
	s.ring[0] = snap
	if s.ringLen < RollbackRingSize {
		s.ringLen++
	}
}

// Watch runs the serialized reload worker listening on sighup (injected for testability)
// and the stat poller (if PollInterval > 0) until ctx is cancelled.
func (s *Store) Watch(ctx context.Context, sighup <-chan os.Signal) error {
	var ticker *time.Ticker
	var tickCh <-chan time.Time
	if s.cfg.PollInterval > 0 {
		ticker = time.NewTicker(s.cfg.PollInterval)
		defer ticker.Stop()
		tickCh = ticker.C
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-sighup:
			_, _ = s.Reload(TriggerSIGHUP)
		case <-tickCh:
			s.pollOnce()
		}
	}
}

// WatchSignals registers a real SIGHUP listener and calls Watch until ctx is cancelled.
func (s *Store) WatchSignals(ctx context.Context) error {
	ch := make(chan os.Signal, 4)
	signal.Notify(ch, syscall.SIGHUP)
	defer signal.Stop(ch)
	return s.Watch(ctx, ch)
}

func (s *Store) pollOnce() {
	fi, err := os.Stat(s.cfg.Path)
	if err != nil {
		return
	}
	key := statKeyOf(fi)

	var pubKey fileStatKey
	hasPub := s.cfg.PubkeyPath != ""
	if hasPub {
		pfi, err := os.Stat(s.cfg.PubkeyPath)
		if err != nil {
			return
		}
		pubKey = statKeyOf(pfi)
	}

	s.mu.Lock()
	unchanged := s.hasLastStat && s.lastStat == key
	pubUnchanged := !hasPub || (s.hasLastPubStat && s.lastPubStat == pubKey)
	s.mu.Unlock()
	if unchanged && pubUnchanged {
		return
	}

	if unchanged {
		// A keyring-only edit must reload even though the bundle file did not move.
		_, _ = s.Reload(TriggerPoll)
		return
	}

	raw, _, err := readCappedFile(s.cfg.Path, MaxBundleBytes)
	if err != nil {
		return
	}
	sum := sha256.Sum256(raw)

	s.mu.Lock()
	sameHash := s.hasLastFileHash && s.lastFileSHA256 == sum
	if sameHash {
		s.lastStat = key
		s.hasLastStat = true
	}
	s.mu.Unlock()
	if sameHash && pubUnchanged {
		return
	}

	_, _ = s.Reload(TriggerPoll)
}

func (s *Store) failRecord(trigger string, start time.Time, newDigest string, newVer int64, signerKeyID string, err error) core.PolicyReloadRecord {
	rec := core.PolicyReloadRecord{
		NewVersion:      newVer,
		NewDigest:       newDigest,
		SignerKeyID:     signerKeyID,
		Trigger:         trigger,
		DurationUS:      s.now().Sub(start).Microseconds(),
		PrivilegeChange: PrivilegeUnchanged,
		Error:           err.Error(),
	}
	if old := s.current.Load(); old != nil {
		rec.OldVersion = old.BundleVersion
		rec.OldDigest = old.BundleDigest
	}
	return rec
}

func (s *Store) notify(rec core.PolicyReloadRecord) {
	if s.cfg.OnReload != nil {
		s.cfg.OnReload(rec)
	}
}

func (s *Store) now() time.Time {
	if s.cfg.Now != nil {
		return s.cfg.Now()
	}
	return time.Now()
}

func readCappedFile(path string, maxBytes int64) ([]byte, os.FileInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if fi.Size() > maxBytes {
		return nil, fi, fmt.Errorf("file %q size %d exceeds maximum %d bytes", path, fi.Size(), maxBytes)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fi, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, fi, fmt.Errorf("file %q exceeds maximum %d bytes", path, maxBytes)
	}
	return raw, fi, nil
}

func statKeyOf(fi os.FileInfo) fileStatKey {
	k := fileStatKey{
		modTime: fi.ModTime().UnixNano(),
		size:    fi.Size(),
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st != nil {
		k.ino = st.Ino
	}
	return k
}
