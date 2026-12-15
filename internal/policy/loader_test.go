package policy_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/aarush323/zscalerthon/internal/audit"
	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/policy"
)

func signBundleToFile(t *testing.T, path string, yamlBytes []byte, keyID string, priv ed25519.PrivateKey) {
	t.Helper()
	env, err := policy.Sign(yamlBytes, keyID, priv)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	b, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("Marshal env: %v", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		t.Fatalf("write tmp: %v", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatalf("rename: %v", err)
	}
}

func TestStoreUnsignedRejectedWhenSigningRequired(t *testing.T) {
	dir := t.TempDir()
	polPath := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(polPath, []byte(minimalValidYAML()), 0o644); err != nil {
		t.Fatal(err)
	}
	// Missing keyring + AllowUnsigned=false -> rejected.
	_, rec, err := policy.NewStore(policy.StoreConfig{
		Path:          polPath,
		AllowUnsigned: false,
	})
	if !errors.Is(err, policy.ErrUnsignedPolicy) {
		t.Fatalf("expected ErrUnsignedPolicy, got %v", err)
	}
	if rec.Error == "" || rec.Trigger != policy.TriggerStartup {
		t.Fatalf("expected failed startup record, got %+v", rec)
	}

	// Valid keyring + raw unsigned YAML -> rejected.
	pub, _, _ := policy.GenerateKeypair()
	krBytes, _ := policy.MarshalKeyring(map[string]ed25519.PublicKey{"k1": pub})
	krPath := filepath.Join(dir, "keyring.json")
	if err := os.WriteFile(krPath, krBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, err = policy.NewStore(policy.StoreConfig{
		Path:          polPath,
		PubkeyPath:    krPath,
		AllowUnsigned: false,
	})
	if !errors.Is(err, policy.ErrUnsignedPolicy) {
		t.Fatalf("expected ErrUnsignedPolicy for raw YAML with keyring, got %v", err)
	}
}

func TestStoreStaleAndEqualVersionRejectedAndRollbackRing(t *testing.T) {
	dir := t.TempDir()
	pub, priv, err := policy.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	krBytes, _ := policy.MarshalKeyring(map[string]ed25519.PublicKey{"k1": pub})
	krPath := filepath.Join(dir, "keyring.json")
	if err := os.WriteFile(krPath, krBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	polPath := filepath.Join(dir, "bundle.dsse.json")
	baseYAML := minimalValidYAML()

	makeVersion := func(v int64) []byte {
		return []byte(strings.Replace(baseYAML, "bundle_version: 1", fmt.Sprintf("bundle_version: %d", v), 1))
	}

	signBundleToFile(t, polPath, makeVersion(2), "k1", priv)

	var records []core.PolicyReloadRecord
	store, rec, err := policy.NewStore(policy.StoreConfig{
		Path:       polPath,
		PubkeyPath: krPath,
		OnReload:   func(r core.PolicyReloadRecord) { records = append(records, r) },
	})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if rec.NewVersion != 2 || rec.SignerKeyID != "k1" || rec.Error != "" {
		t.Fatalf("unexpected startup record: %+v", rec)
	}

	// Equal version (2) -> rejected.
	signBundleToFile(t, polPath, makeVersion(2), "k1", priv)
	recEq, err := store.Reload(policy.TriggerSIGHUP)
	if !errors.Is(err, policy.ErrStalePolicyVersion) {
		t.Fatalf("expected ErrStalePolicyVersion for equal version, got %v", err)
	}
	if recEq.OldVersion != 2 || recEq.Error == "" || store.Current().BundleVersion != 2 {
		t.Fatalf("equal version should not swap: rec=%+v active=%d", recEq, store.Current().BundleVersion)
	}

	// Lower version (1) -> rejected.
	signBundleToFile(t, polPath, makeVersion(1), "k1", priv)
	if _, err := store.Reload(policy.TriggerSIGHUP); !errors.Is(err, policy.ErrStalePolicyVersion) {
		t.Fatalf("expected ErrStalePolicyVersion for lower version, got %v", err)
	}

	// Reload versions 3, 4, 5, 6 to test N=3 rollback ring.
	for _, v := range []int64{3, 4, 5, 6} {
		signBundleToFile(t, polPath, makeVersion(v), "k1", priv)
		r, err := store.Reload(policy.TriggerSIGHUP)
		if err != nil {
			t.Fatalf("reload v%d: %v", v, err)
		}
		if r.NewVersion != v || r.OldVersion != v-1 {
			t.Fatalf("unexpected reload record for v%d: %+v", v, r)
		}
	}
	hist := store.History()
	if len(hist) != 3 || hist[0].BundleVersion != 5 || hist[1].BundleVersion != 4 || hist[2].BundleVersion != 3 {
		t.Fatalf("expected rollback ring [5, 4, 3], got len=%d", len(hist))
	}

	// Rollback restores v5.
	prev, rbRec, err := store.Rollback()
	if err != nil || prev.BundleVersion != 5 || store.Current().BundleVersion != 5 || rbRec.Trigger != policy.TriggerRollback {
		t.Fatalf("unexpected rollback: prev=%v rec=%+v err=%v", prev, rbRec, err)
	}
}

func TestStorePersistentAntiRollbackAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	auditSkey, _, err := audit.GenerateKeypair("zerotrust-broker-k1")
	if err != nil {
		t.Fatal(err)
	}
	auditKeyPath := filepath.Join(dir, "audit.key")
	if err := os.WriteFile(auditKeyPath, []byte(auditSkey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "audit.jsonl")
	ckptDir := filepath.Join(dir, "checkpoints")
	auditCfg := audit.WriterConfig{
		Path:              logPath,
		KeyPath:           auditKeyPath,
		CheckpointDir:     ckptDir,
		CheckpointRecords: 100,
		BrokerID:          "broker-policy-test",
	}
	auditor, err := audit.Open(auditCfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []int64{3, 5} {
		if _, err := auditor.Append(context.Background(), core.AuditInput{
			Kind:          core.KindPolicyReload,
			EventType:     "policy_reloaded",
			PolicyVersion: v,
			PolicyDigest:  strings.Repeat("c", 64),
			PolicyReload: &core.PolicyReloadRecord{
				NewVersion: v,
				NewDigest:  strings.Repeat("c", 64),
				Trigger:    policy.TriggerStartup,
			},
		}); err != nil {
			t.Fatal(err)
		}
	}
	// A failed higher-version reload must not raise the floor.
	if _, err := auditor.Append(context.Background(), core.AuditInput{
		Kind:          core.KindPolicyReload,
		EventType:     "policy_reload_failed",
		PolicyVersion: 9,
		PolicyDigest:  strings.Repeat("d", 64),
		PolicyReload: &core.PolicyReloadRecord{
			NewVersion: 9,
			NewDigest:  strings.Repeat("d", 64),
			Trigger:    policy.TriggerSIGHUP,
			Error:      "bundle invalid",
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := auditor.Close(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Simulated broker restart: reopen the existing audit log and recover the version floor.
	restartedAuditor, err := audit.Open(auditCfg)
	if err != nil {
		t.Fatalf("reopen audit log: %v", err)
	}
	minVersion := restartedAuditor.MaxPolicyVersion()
	if minVersion != 5 {
		t.Fatalf("recovered MaxPolicyVersion = %d, want 5", minVersion)
	}

	pub, priv, err := policy.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	krBytes, _ := policy.MarshalKeyring(map[string]ed25519.PublicKey{"k1": pub})
	krPath := filepath.Join(dir, "keyring.json")
	if err := os.WriteFile(krPath, krBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	polPath := filepath.Join(dir, "bundle.dsse.json")
	baseYAML := minimalValidYAML()
	makeVersion := func(v int64) []byte {
		return []byte(strings.Replace(baseYAML, "bundle_version: 1", fmt.Sprintf("bundle_version: %d", v), 1))
	}

	// Older valid signed bundle (< recovered N) must fail closed.
	for _, v := range []int64{4, 3} {
		signBundleToFile(t, polPath, makeVersion(v), "k1", priv)
		_, rec, err := policy.NewStore(policy.StoreConfig{
			Path:       polPath,
			PubkeyPath: krPath,
			MinVersion: minVersion,
		})
		if !errors.Is(err, policy.ErrStalePolicyVersion) {
			restartedAuditor.Close(context.Background())
			t.Fatalf("bundle v%d: expected ErrStalePolicyVersion, got %v", v, err)
		}
		if rec.Error == "" {
			restartedAuditor.Close(context.Background())
			t.Fatalf("bundle v%d: expected failed reload record", v)
		}
	}
	// Current persisted version N succeeds.
	signBundleToFile(t, polPath, makeVersion(5), "k1", priv)
	store, rec, err := policy.NewStore(policy.StoreConfig{
		Path:       polPath,
		PubkeyPath: krPath,
		MinVersion: minVersion,
	})
	if err != nil {
		restartedAuditor.Close(context.Background())
		t.Fatalf("bundle v5 should load: %v", err)
	}
	if store.Current().BundleVersion != 5 || rec.NewVersion != 5 {
		restartedAuditor.Close(context.Background())
		t.Fatalf("unexpected active bundle: %d rec=%+v", store.Current().BundleVersion, rec)
	}
	// Newer signed version (> N) also succeeds.
	signBundleToFile(t, polPath, makeVersion(6), "k1", priv)
	if _, err := store.Reload(policy.TriggerSIGHUP); err != nil {
		restartedAuditor.Close(context.Background())
		t.Fatalf("bundle v6 reload should succeed: %v", err)
	}
	if err := restartedAuditor.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestStoreStartupSameVersionDigestBinding(t *testing.T) {
	dir := t.TempDir()
	pub, priv, err := policy.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	krBytes, _ := policy.MarshalKeyring(map[string]ed25519.PublicKey{"k1": pub})
	krPath := filepath.Join(dir, "keyring.json")
	if err := os.WriteFile(krPath, krBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	polPath := filepath.Join(dir, "bundle.dsse.json")

	yamlA := []byte(strings.Replace(minimalValidYAML(), "bundle_version: 1", "bundle_version: 5", 1))
	yamlB := []byte(strings.Replace(string(yamlA), `description: "Minimal valid test policy"`, `description: "Substituted same-version policy"`, 1))
	sumA := sha256.Sum256(yamlA)
	digestA := hex.EncodeToString(sumA[:])
	sumB := sha256.Sum256(yamlB)
	digestB := hex.EncodeToString(sumB[:])
	if digestA == digestB {
		t.Fatal("test bundles unexpectedly have the same digest")
	}

	// Matching persisted digest at MinVersion loads normally.
	signBundleToFile(t, polPath, yamlA, "k1", priv)
	store, rec, err := policy.NewStore(policy.StoreConfig{
		Path:             polPath,
		PubkeyPath:       krPath,
		MinVersion:       5,
		MinVersionDigest: digestA,
	})
	if err != nil {
		t.Fatalf("matching digest startup failed: %v", err)
	}
	if store.Current().BundleVersion != 5 || rec.NewDigest != digestA {
		t.Fatalf("unexpected active snapshot/record: v=%d rec=%+v", store.Current().BundleVersion, rec)
	}

	// Same bundle_version with a different digest must be rejected on startup.
	signBundleToFile(t, polPath, yamlB, "k1", priv)
	_, rec, err = policy.NewStore(policy.StoreConfig{
		Path:             polPath,
		PubkeyPath:       krPath,
		MinVersion:       5,
		MinVersionDigest: digestA,
	})
	if !errors.Is(err, policy.ErrStalePolicyVersion) {
		t.Fatalf("same-version substituted bundle: expected ErrStalePolicyVersion, got %v", err)
	}
	if rec.Error == "" || rec.NewVersion != 5 || rec.NewDigest != digestB {
		t.Fatalf("unexpected failure record: %+v", rec)
	}
}

func TestStoreWatchSIGHUPAndStatPoller(t *testing.T) {
	dir := t.TempDir()
	pub, priv, err := policy.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	krBytes, _ := policy.MarshalKeyring(map[string]ed25519.PublicKey{"k1": pub})
	krPath := filepath.Join(dir, "keyring.json")
	if err := os.WriteFile(krPath, krBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	polPath := filepath.Join(dir, "bundle.dsse.json")
	baseYAML := minimalValidYAML()
	makeVersion := func(v int64) []byte {
		return []byte(strings.Replace(baseYAML, "bundle_version: 1", fmt.Sprintf("bundle_version: %d", v), 1))
	}

	signBundleToFile(t, polPath, makeVersion(1), "k1", priv)

	reloaded := make(chan core.PolicyReloadRecord, 8)
	store, _, err := policy.NewStore(policy.StoreConfig{
		Path:         polPath,
		PubkeyPath:   krPath,
		PollInterval: 15 * time.Millisecond,
		OnReload:     func(r core.PolicyReloadRecord) { reloaded <- r },
	})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	<-reloaded // drain startup

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sighup := make(chan os.Signal, 2)
	done := make(chan error, 1)
	go func() { done <- store.Watch(ctx, sighup) }()

	// 1. Trigger via injected SIGHUP channel.
	signBundleToFile(t, polPath, makeVersion(2), "k1", priv)
	sighup <- syscall.SIGHUP
	select {
	case r := <-reloaded:
		if r.NewVersion != 2 || r.Trigger != policy.TriggerSIGHUP || r.Error != "" {
			t.Fatalf("unexpected sighup reload record: %+v", r)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for SIGHUP reload")
	}

	// 2. Trigger via stat poller (atomic rename of v3).
	signBundleToFile(t, polPath, makeVersion(3), "k1", priv)
	select {
	case r := <-reloaded:
		if r.NewVersion != 3 || r.Trigger != policy.TriggerPoll || r.Error != "" {
			t.Fatalf("unexpected poll reload record: %+v", r)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for poll reload")
	}

	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

// TestLiveReloadUnderLoad runs 64 concurrent evaluator goroutines while applying 100
// signed live reloads (v1 -> v101). Asserts zero errors, zero mixed-version decisions
// (odd versions ALLOW amount=500, even versions BLOCK amount=500), and p99 < 50 ms.
func TestLiveReloadUnderLoad(t *testing.T) {
	_, rawAcme := loadAcmeSnapshot(t)
	pub, priv, err := policy.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	keyring := map[string]ed25519.PublicKey{"k1": pub}

	// Pre-sign 101 bundles (v1..v101): odd versions have max_num=10000 (ALLOW 500),
	// even versions have max_num=100 (BLOCK 500).
	const totalReloads = 100
	envelopes := make([][]byte, totalReloads+1)
	for v := 1; v <= totalReloads+1; v++ {
		y := strings.Replace(string(rawAcme), "bundle_version: 1", fmt.Sprintf("bundle_version: %d", v), 1)
		if v%2 == 0 {
			y = strings.Replace(y, "max_num: 10000", "max_num: 100", 1)
		}
		env, err := policy.Sign([]byte(y), "k1", priv)
		if err != nil {
			t.Fatalf("sign v%d: %v", v, err)
		}
		b, err := json.Marshal(env)
		if err != nil {
			t.Fatalf("marshal v%d: %v", v, err)
		}
		envelopes[v-1] = b
	}

	store := policy.NewStoreFromSnapshot(nil, policy.StoreConfig{AllowUnsigned: false})
	if _, err := store.ReloadBytes(envelopes[0], keyring, policy.TriggerStartup); err != nil {
		t.Fatalf("startup v1: %v", err)
	}

	const workers = 64
	var (
		stopFlag   atomic.Bool
		evalCount  atomic.Int64
		mixedCount atomic.Int64
		wg         sync.WaitGroup
	)

	req := policy.EvalRequest{
		AgentID:  "finance",
		ToolName: "payment_transfer",
		Args:     map[string]any{"vendor_id": "V-102", "amount": 500, "new_payee": false},
		Now:      time.Date(2026, 11, 30, 14, 0, 0, 0, time.UTC),
	}

	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for !stopFlag.Load() {
				snap := store.Current()
				res := snap.Evaluate(req)
				evalCount.Add(1)
				want := core.Allow
				if res.BundleVersion%2 == 0 {
					want = core.Block
				}
				if res.Outcome != want || res.BundleVersion != snap.BundleVersion {
					mixedCount.Add(1)
				}
				// Pace workers slightly (~64k req/s ceiling) so 64 tight loops do not starve
				// the reload goroutine under -race instrumentation.
				time.Sleep(500 * time.Microsecond)
			}
		}()
	}

	durations := make([]time.Duration, 0, totalReloads)
	for i := 1; i <= totalReloads; i++ {
		t0 := time.Now()
		rec, err := store.ReloadBytes(envelopes[i], keyring, policy.TriggerSIGHUP)
		d := time.Since(t0)
		if err != nil {
			stopFlag.Store(true)
			wg.Wait()
			t.Fatalf("reload %d failed: %v", i+1, err)
		}
		if rec.NewVersion != int64(i+1) {
			stopFlag.Store(true)
			wg.Wait()
			t.Fatalf("expected version %d, got %d", i+1, rec.NewVersion)
		}
		durations = append(durations, d)
	}

	stopFlag.Store(true)
	wg.Wait()

	if mixedCount.Load() != 0 {
		t.Fatalf("detected %d mixed-version decisions out of %d evaluations", mixedCount.Load(), evalCount.Load())
	}

	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
	p50 := durations[(len(durations)*50-1)/100]
	p99 := durations[(len(durations)*99-1)/100]
	t.Logf("LiveReloadUnderLoad: 64 workers, %d reloads, %d evals, 0 mixed, p50=%s, p99=%s (race=%v)",
		totalReloads, evalCount.Load(), p50, p99, raceEnabled)
	if !raceEnabled && p99 >= 50*time.Millisecond {
		t.Fatalf("reload p99 %s >= 50ms target", p99)
	}
}

// TestStorePollerReloadsOnKeyringOnlyChange: editing only the policy keyring (without touching the bundle file or
// sending SIGHUP) must trigger a poll reload.
func TestStorePollerReloadsOnKeyringOnlyChange(t *testing.T) {
	dir := t.TempDir()
	pub, priv, err := policy.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	pub2, _, err := policy.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	krBytes, _ := policy.MarshalKeyring(map[string]ed25519.PublicKey{"k1": pub})
	krPath := filepath.Join(dir, "keyring.json")
	if err := os.WriteFile(krPath, krBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	polPath := filepath.Join(dir, "bundle.dsse.json")
	signBundleToFile(t, polPath, []byte(minimalValidYAML()), "k1", priv)

	reloaded := make(chan core.PolicyReloadRecord, 8)
	store, _, err := policy.NewStore(policy.StoreConfig{
		Path:         polPath,
		PubkeyPath:   krPath,
		PollInterval: 15 * time.Millisecond,
		OnReload:     func(r core.PolicyReloadRecord) { reloaded <- r },
	})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	<-reloaded // drain startup
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- store.Watch(ctx, make(chan os.Signal)) }()

	// Change only the keyring file: add a second key.
	krBytes2, _ := policy.MarshalKeyring(map[string]ed25519.PublicKey{"k1": pub, "k2": pub2})
	if err := os.WriteFile(krPath, krBytes2, 0o644); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-reloaded:
		if r.Trigger != policy.TriggerPoll {
			t.Fatalf("keyring-only edit trigger = %q, want %q", r.Trigger, policy.TriggerPoll)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for keyring-only poll reload")
	}
	if store.Current().BundleVersion != 1 {
		t.Fatalf("active bundle version changed to %d", store.Current().BundleVersion)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}
