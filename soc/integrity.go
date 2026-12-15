package soc

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/aarush323/zscalerthon/internal/audit"
)

// integrityChecker runs the very same verifier as cmd/zt-verify every five
// seconds. "Verified" on the dashboard therefore means exactly what the CLI
// reports for the same log.
type integrityChecker struct {
	mu       sync.Mutex
	status   IntegrityStatus
	opts     audit.VerifyOptions
	fallback audit.VerifyOptions
	ckptDir  string
}

func newIntegrityChecker(auditPath, pubkeyPath, checkpointDir, witnessPubkeyPath, anchorDir string) *integrityChecker {
	base := audit.VerifyOptions{
		PubkeyPath:        pubkeyPath,
		CheckpointDir:     checkpointDir,
		WitnessPubkeyPath: witnessPubkeyPath,
		AnchorPath:        anchorDir,
	}
	dir := filepath.Dir(auditPath)
	ckptDir := checkpointDir
	if ckptDir == "" {
		ckptDir = filepath.Join(dir, "checkpoints")
	}
	return &integrityChecker{
		ckptDir: ckptDir,
		status: IntegrityStatus{
			Status:  "UNVERIFIED",
			Classes: []string{},
			Detail:  "waiting for first verification",
		},
		// --log-dir covers rotated segments, as zt-verify --log-dir does.
		opts: func() audit.VerifyOptions {
			o := base
			o.LogDir = dir
			return o
		}(),
		fallback: func() audit.VerifyOptions {
			o := base
			o.LogPath = auditPath
			return o
		}(),
	}
}

func (c *integrityChecker) refresh() {
	report, err := audit.Verify(c.opts)
	if err != nil {
		// A differently named log may not be discoverable by --log-dir.
		report, err = audit.Verify(c.fallback)
	}
	next := IntegrityStatus{
		Status:    "UNVERIFIED",
		Classes:   []string{},
		CheckedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if err != nil {
		next.Detail = clampDetail("verification unavailable: " + err.Error())
		c.set(next)
		return
	}
	next.Status = report.Status
	next.HeadSeq = report.HeadSeq
	next.RecordsChecked = report.RecordsChecked
	next.CheckpointsVerified = report.CheckpointsVerified
	next.LatestCheckpointSeq = report.LatestCheckpointSeq
	next.LatestSigner = report.LatestSigner
	next.LatestWitness = report.LatestWitness
	next.WitnessCosigned = report.LatestWitness != ""
	next.AnchorVerified = report.AnchorVerified
	next.UnmatchedDispatches = len(report.UnmatchedDispatches)
	for _, f := range report.Findings {
		class := string(f.Class)
		if !containsString(next.Classes, class) {
			next.Classes = append(next.Classes, class)
		}
		if next.Detail == "" {
			next.Detail = clampDetail(class + ": " + f.Detail)
		}
	}
	if report.Status == "OK" {
		next.VerifiedSeq = report.HeadSeq
		if next.Detail == "" {
			next.Detail = "chain verified; no tamper findings"
		}
	} else {
		// Only the records before the first finding form a verified prefix.
		for _, f := range report.Findings {
			if f.Seq > 0 {
				next.VerifiedSeq = f.Seq - 1
				break
			}
		}
		if next.Detail == "" {
			next.Detail = "integrity verification failed"
		}
	}
	c.set(next)
}

func (c *integrityChecker) set(status IntegrityStatus) {
	c.mu.Lock()
	c.status = status
	c.mu.Unlock()
}

func (c *integrityChecker) snapshot() IntegrityStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.status
	out.Classes = append([]string{}, c.status.Classes...)
	return out
}

func (c *integrityChecker) run(ctx context.Context, interval time.Duration) {
	c.refresh()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.refresh()
		}
	}
}

func clampDetail(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if len(s) > 240 {
		return s[:237] + "..."
	}
	return s
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

var errNoAuditPath = &logError{"--audit is required"}

type logError struct{ msg string }

func (e *logError) Error() string { return e.msg }
