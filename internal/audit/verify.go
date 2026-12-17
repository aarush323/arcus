package audit

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"

	"github.com/aarush323/zscalerthon/internal/core"
)

// TamperClass classifies an integrity violation found by Verify (AUDIT D8).
type TamperClass string

const (
	ClassModified             TamperClass = "MODIFIED"
	ClassInserted             TamperClass = "INSERTED"
	ClassDeletedGap           TamperClass = "DELETED_GAP"
	ClassReordered            TamperClass = "REORDERED"
	ClassTruncated            TamperClass = "TRUNCATED"
	ClassFullRewriteSuspected TamperClass = "FULL_REWRITE_SUSPECTED"
	ClassBadSignature         TamperClass = "BAD_SIGNATURE"
	ClassBadCheckpoint        TamperClass = "BAD_CHECKPOINT"
	ClassRotationBroken       TamperClass = "ROTATION_BROKEN"
	ClassPartialTail          TamperClass = "PARTIAL_TAIL"
	FindingUnmatchedDispatch  TamperClass = "unmatched_dispatch"
)

// Finding is one detected tamper or integrity violation (AUDIT D8).
type Finding struct {
	Class        TamperClass `json:"class"`
	File         string      `json:"file"`
	Line         int         `json:"line,omitempty"`
	LineEnd      int         `json:"line_end,omitempty"`
	Seq          int64       `json:"seq,omitempty"`
	Expected     string      `json:"expected,omitempty"`
	Actual       string      `json:"actual,omitempty"`
	Detail       string      `json:"detail"`
	CascadeCount int         `json:"cascade_count,omitempty"`
}

// VerifyReport is the structured result of Verify (AUDIT D8).
type VerifyReport struct {
	Status              string    `json:"status"`
	ExitCode            int       `json:"exit_code"`
	RecordsChecked      int       `json:"records_checked"`
	SegmentsChecked     int       `json:"segments_checked"`
	CheckpointsVerified int       `json:"checkpoints_verified"`
	AnchorVerified      bool      `json:"anchor_verified"`
	HeadSeq             int64     `json:"head_seq"`
	HeadHash            string    `json:"head_hash"`
	LatestCheckpointSeq int64     `json:"latest_checkpoint_seq,omitempty"`
	LatestSigner        string    `json:"latest_signer,omitempty"`
	LatestWitness       string    `json:"latest_witness,omitempty"`
	AnchorSeq           int64     `json:"anchor_seq,omitempty"`
	AnchorRoot          string    `json:"anchor_root,omitempty"`
	UnmatchedDispatches []string  `json:"unmatched_dispatches,omitempty"`
	Findings            []Finding `json:"findings"`
}

type pendingDispatch struct {
	decisionID string
	seq        int64
	file       string
	line       int
}

// VerifyOptions configures Verify (AUDIT D8).
type VerifyOptions struct {
	LogPath           string
	LogDir            string
	PubkeyPath        string
	CheckpointDir     string
	WitnessPubkeyPath string
	AnchorPath        string
	AllowPartialTail  bool
	FailFast          bool
}

type parsedLine struct {
	file      string
	segIndex  int
	lineNum   int
	raw       []byte
	canon     []byte
	rec       Record
	strictErr error
	hasParsed bool
}

// WitnessStateEntry is one append-only line in zt-witness's state file.
type WitnessStateEntry struct {
	Seq        int64  `json:"seq"`
	Checkpoint string `json:"checkpoint"`
}

// Verify runs the 4-pass tamper-evident verification algorithm (AUDIT D8).
// Returns (nil, err) for usage or I/O errors (CLI exit code 2); returns (report, nil)
// for OK (exit 0) or TAMPER_DETECTED (exit 1).
//
//nolint:gocyclo // the four AUDIT D8 passes read top to bottom against the spec; splitting them would scatter shared state
func Verify(opts VerifyOptions) (*VerifyReport, error) {
	if (opts.LogPath == "" && opts.LogDir == "") || (opts.LogPath != "" && opts.LogDir != "") {
		return nil, errors.New("specify exactly one of --log or --log-dir")
	}
	if opts.PubkeyPath == "" {
		return nil, errors.New("--pubkey is required")
	}

	brokerVerifiers, err := LoadVerifiers(opts.PubkeyPath)
	if err != nil {
		return nil, err
	}

	var witnessVerifiers note.Verifiers
	if opts.WitnessPubkeyPath != "" {
		witnessVerifiers, err = LoadVerifiers(opts.WitnessPubkeyPath)
		if err != nil {
			return nil, err
		}
	}

	segments, baseDir, err := resolveSegments(opts.LogPath, opts.LogDir)
	if err != nil {
		return nil, err
	}

	ckptDir := opts.CheckpointDir
	if ckptDir == "" {
		ckptDir = filepath.Join(baseDir, "checkpoints")
	}

	report := &VerifyReport{
		Status:          "OK",
		ExitCode:        0,
		SegmentsChecked: len(segments),
		Findings:        []Finding{},
	}

	addFinding := func(f Finding) bool {
		report.Findings = append(report.Findings, f)
		report.Status = "TAMPER_DETECTED"
		report.ExitCode = 1
		return opts.FailFast
	}

	// Pass 1: Load and verify local checkpoints and external anchor.
	localCheckpoints, ckptFindings, err := loadAndVerifyCheckpointDir(ckptDir, brokerVerifiers, witnessVerifiers)
	if err != nil {
		return nil, err
	}
	for _, f := range ckptFindings {
		if addFinding(f) {
			return report, nil
		}
	}
	report.CheckpointsVerified = len(localCheckpoints)
	if len(localCheckpoints) > 0 {
		last := localCheckpoints[len(localCheckpoints)-1]
		report.LatestCheckpointSeq = last.Size
		if len(last.Sigs) > 0 {
			report.LatestSigner = last.Sigs[0].Name
		}
		if len(last.WitnessSigs) > 0 {
			report.LatestWitness = last.WitnessSigs[0].Name
		}
	}

	var anchorCheckpoints []Checkpoint
	if opts.AnchorPath != "" {
		var anchorFindings []Finding
		anchorCheckpoints, anchorFindings, err = loadAndVerifyAnchor(opts.AnchorPath, brokerVerifiers, witnessVerifiers)
		if err != nil {
			return nil, err
		}
		for _, f := range anchorFindings {
			if addFinding(f) {
				return report, nil
			}
		}
	}

	// Pass 2: Stream records across all segments.
	var items []parsedLine
	segDigests := make([]string, len(segments))
	segFirstIndex := make([]int, len(segments))
	segCounts := make([]int, len(segments))

	for segIdx, segPath := range segments {
		segFirstIndex[segIdx] = len(items)
		data, err := os.ReadFile(segPath)
		if err != nil {
			return nil, fmt.Errorf("read segment %s: %w", segPath, err)
		}
		digest, err := sha256File(segPath)
		if err != nil {
			return nil, fmt.Errorf("hash segment %s: %w", segPath, err)
		}
		segDigests[segIdx] = digest

		isLastSeg := segIdx == len(segments)-1
		segItems, partialBytes, partialLine := parseSegmentLines(segPath, segIdx, data)
		items = append(items, segItems...)
		segCounts[segIdx] = len(segItems)

		if partialBytes > 0 {
			if !(isLastSeg && opts.AllowPartialTail) {
				f := Finding{
					Class:  ClassPartialTail,
					File:   filepath.Base(segPath),
					Line:   partialLine,
					Detail: fmt.Sprintf("unterminated final line (%d trailing bytes without newline; likely crash mid-write)", partialBytes),
				}
				if addFinding(f) {
					return report, nil
				}
			}
		}
	}

	report.RecordsChecked = len(items)

	// Pass 3: Classify chain breaks with 2-record lookahead and verify rotation links.
	merkle := NewMerkleTree()
	hashesBySeq := make(map[int64]Hash, len(items))
	var pendingDispatches []pendingDispatch
	resolvedDispatches := make(map[string]bool)
	chainBroken := false
	expectedSeq := int64(1)
	var prevHash Hash
	var lastSeq int64
	var lastHash Hash

	for i := 0; i < len(items); {
		item := items[i]
		fileName := filepath.Base(item.file)

		// Verify rotation link at the first line of any segment after segment 0.
		if item.segIndex > 0 && item.lineNum == 1 && item.hasParsed && item.rec.Kind == "rotate" && item.rec.Rotate != nil {
			prevSegIdx := item.segIndex - 1
			prevDigest := segDigests[prevSegIdx]
			if item.rec.Rotate.PrevFileSHA256 != prevDigest {
				chainBroken = true
				f := Finding{
					Class:    ClassRotationBroken,
					File:     fileName,
					Line:     item.lineNum,
					Seq:      item.rec.Seq,
					Expected: item.rec.Rotate.PrevFileSHA256,
					Actual:   prevDigest,
					Detail:   fmt.Sprintf("archived segment digest does not match rotate record (%s)", filepath.Base(segments[prevSegIdx])),
				}
				if addFinding(f) {
					return report, nil
				}
			}
		}

		// Case A: Strict JSON / decode violation.
		if item.strictErr != nil {
			chainBroken = true
			seq := item.rec.Seq
			if seq == 0 {
				seq = expectedSeq
			}
			f := Finding{
				Class:        ClassModified,
				File:         fileName,
				Line:         item.lineNum,
				Seq:          seq,
				Detail:       fmt.Sprintf("strict JSON check failed: %v", item.strictErr),
				CascadeCount: len(items) - i - 1,
			}
			if addFinding(f) {
				return report, nil
			}
			if !item.rec.Hash.IsZero() {
				prevHash = item.rec.Hash
				lastHash = item.rec.Hash
			}
			lastSeq = seq
			expectedSeq = seq + 1
			i++
			continue
		}

		rec := item.rec

		// Case B: Adjacent swapped pair (REORDERED).
		if i+1 < len(items) && items[i+1].strictErr == nil &&
			rec.Seq == expectedSeq+1 && items[i+1].rec.Seq == expectedSeq {
			chainBroken = true
			f := Finding{
				Class:    ClassReordered,
				File:     fileName,
				Line:     item.lineNum,
				LineEnd:  items[i+1].lineNum,
				Seq:      rec.Seq,
				Expected: fmt.Sprintf("%d, %d", expectedSeq, expectedSeq+1),
				Actual:   fmt.Sprintf("%d, %d", rec.Seq, items[i+1].rec.Seq),
				Detail:   fmt.Sprintf("records at lines %d and %d are swapped", item.lineNum, items[i+1].lineNum),
			}
			if addFinding(f) {
				return report, nil
			}
			// Advance past both swapped records using the higher seq's hash as prevHash.
			lastSeq = rec.Seq
			lastHash = rec.Hash
			prevHash = rec.Hash
			expectedSeq += 2
			i += 2
			continue
		}

		// Case C: Duplicate/lower seq or spliced extra record whose removal restores the chain (INSERTED).
		curLinkOK := (expectedSeq == 1 && rec.PrevHash == nil) ||
			(expectedSeq > 1 && rec.PrevHash != nil && *rec.PrevHash == prevHash)
		curValid := rec.Seq == expectedSeq && curLinkOK && rec.Hash == ChainCanonical(prevHash, item.canon)

		nextLinksToPrev := !curValid && i+1 < len(items) && items[i+1].strictErr == nil &&
			items[i+1].rec.Seq == expectedSeq &&
			((expectedSeq == 1 && items[i+1].rec.PrevHash == nil) ||
				(expectedSeq > 1 && items[i+1].rec.PrevHash != nil && *items[i+1].rec.PrevHash == prevHash))

		if rec.Seq < expectedSeq || nextLinksToPrev {
			chainBroken = true
			detail := fmt.Sprintf("unexpected record spliced after seq=%d", expectedSeq-1)
			if nextLinksToPrev {
				detail = fmt.Sprintf("unexpected record spliced after seq=%d; line %d links back to seq=%d", expectedSeq-1, items[i+1].lineNum, expectedSeq-1)
			}
			f := Finding{
				Class:    ClassInserted,
				File:     fileName,
				Line:     item.lineNum,
				Seq:      rec.Seq,
				Expected: fmt.Sprintf("%d", expectedSeq),
				Actual:   fmt.Sprintf("%d", rec.Seq),
				Detail:   detail,
			}
			if addFinding(f) {
				return report, nil
			}
			// Skip inserted record without advancing expectedSeq/prevHash.
			i++
			continue
		}

		// Case D: Missing sequence numbers (DELETED_GAP).
		if rec.Seq > expectedSeq {
			chainBroken = true
			missingCount := rec.Seq - expectedSeq
			f := Finding{
				Class:    ClassDeletedGap,
				File:     fileName,
				Line:     item.lineNum,
				Seq:      rec.Seq,
				Expected: fmt.Sprintf("%d", expectedSeq),
				Actual:   fmt.Sprintf("%d", rec.Seq),
				Detail:   fmt.Sprintf("missing record(s): seq %d..%d (%d record(s) deleted)", expectedSeq, rec.Seq-1, missingCount),
			}
			if addFinding(f) {
				return report, nil
			}
			lastSeq = rec.Seq
			lastHash = rec.Hash
			prevHash = rec.Hash
			expectedSeq = rec.Seq + 1
			i++
			continue
		}

		// Case E: rec.Seq == expectedSeq; verify prev_hash link and canonical SHA-256 hash.
		linkOK := (expectedSeq == 1 && rec.PrevHash == nil) ||
			(expectedSeq > 1 && rec.PrevHash != nil && *rec.PrevHash == prevHash)
		computed := ChainCanonical(prevHash, item.canon)

		if !linkOK || rec.Hash != computed {
			chainBroken = true
			detail := "canonical hash mismatch (record content altered after commit)"
			if !linkOK {
				detail = "previous hash link mismatch"
			}
			f := Finding{
				Class:        ClassModified,
				File:         fileName,
				Line:         item.lineNum,
				Seq:          rec.Seq,
				Expected:     computed.String(),
				Actual:       rec.Hash.String(),
				Detail:       detail,
				CascadeCount: len(items) - i - 1,
			}
			if addFinding(f) {
				return report, nil
			}
			lastSeq = rec.Seq
			lastHash = rec.Hash
			prevHash = rec.Hash
			expectedSeq++
			i++
			continue
		}

		// Record verified!
		lastSeq = rec.Seq
		lastHash = rec.Hash
		prevHash = rec.Hash
		expectedSeq++
		switch rec.Kind {
		case string(core.KindCallDispatched):
			pendingDispatches = append(pendingDispatches, pendingDispatch{
				decisionID: rec.DecisionID,
				seq:        rec.Seq,
				file:       fileName,
				line:       item.lineNum,
			})
		case string(core.KindCallCompleted), string(core.KindCallRefused):
			if rec.DecisionID != "" {
				resolvedDispatches[rec.DecisionID] = true
			}
		}
		if !chainBroken {
			hashesBySeq[rec.Seq] = rec.Hash
			_, _, _ = merkle.Append(rec.Hash)
		}
		i++
	}

	report.HeadSeq = lastSeq
	if !lastHash.IsZero() {
		report.HeadHash = lastHash.String()
	}

	// Pass 4: Cross-check log against checkpoints and external anchor.
	for idx, cp := range localCheckpoints {
		ckptName := fmt.Sprintf("checkpoints/%012d.ckpt", cp.Size)
		if idx > 0 {
			prevCP := localCheckpoints[idx-1]
			if cp.Size <= prevCP.Size {
				f := Finding{
					Class:  ClassBadCheckpoint,
					File:   ckptName,
					Seq:    cp.Size,
					Detail: fmt.Sprintf("non-monotonic checkpoint sequence (%d after %d)", cp.Size, prevCP.Size),
				}
				if addFinding(f) {
					return report, nil
				}
			} else if !chainBroken && cp.Size <= merkle.Size() {
				proof, err := merkle.ProveConsistency(cp.Size, prevCP.Size)
				if err != nil || tlog.CheckTree(proof, cp.Size, cp.Root, prevCP.Size, prevCP.Root) != nil {
					f := Finding{
						Class:  ClassBadCheckpoint,
						File:   ckptName,
						Seq:    cp.Size,
						Detail: fmt.Sprintf("RFC 6962 consistency proof failed from seq=%d to seq=%d", prevCP.Size, cp.Size),
					}
					if addFinding(f) {
						return report, nil
					}
				}
			}
		}

		if cp.Size > lastSeq {
			signerName := "unknown"
			if len(cp.Sigs) > 0 {
				signerName = cp.Sigs[0].Name
			}
			f := Finding{
				Class:    ClassTruncated,
				File:     filepath.Base(segments[len(segments)-1]),
				Seq:      cp.Size,
				Expected: fmt.Sprintf("%d", cp.Size),
				Actual:   fmt.Sprintf("%d", lastSeq),
				Detail:   fmt.Sprintf("%d trailing records missing after seq=%d (checkpoint %s verified by %s)", cp.Size-lastSeq, lastSeq, ckptName, signerName),
			}
			if addFinding(f) {
				return report, nil
			}
			continue
		}

		if !chainBroken {
			logRoot, err := merkle.RootAt(cp.Size)
			logHead := hashesBySeq[cp.Size]
			if err != nil || logRoot != cp.Root || logHead != cp.Head {
				f := Finding{
					Class:    ClassBadCheckpoint,
					File:     ckptName,
					Seq:      cp.Size,
					Expected: base64.StdEncoding.EncodeToString(cp.Root[:]),
					Actual:   base64.StdEncoding.EncodeToString(logRoot[:]),
					Detail:   fmt.Sprintf("log Merkle root or head hash at seq=%d disagrees with signed checkpoint", cp.Size),
				}
				if addFinding(f) {
					return report, nil
				}
			}
		}
	}

	if len(anchorCheckpoints) > 0 {
		anchorOK := true
		latestAnchor := anchorCheckpoints[len(anchorCheckpoints)-1]
		report.AnchorSeq = latestAnchor.Size
		report.AnchorRoot = base64.StdEncoding.EncodeToString(latestAnchor.Root[:])
		if len(latestAnchor.WitnessSigs) > 0 && report.LatestWitness == "" {
			report.LatestWitness = latestAnchor.WitnessSigs[0].Name
		}

		for _, acp := range anchorCheckpoints {
			if acp.Size > lastSeq {
				anchorOK = false
				f := Finding{
					Class:    ClassTruncated,
					File:     filepath.Base(segments[len(segments)-1]),
					Seq:      acp.Size,
					Expected: fmt.Sprintf("%d", acp.Size),
					Actual:   fmt.Sprintf("%d", lastSeq),
					Detail:   fmt.Sprintf("%d trailing records missing after seq=%d (witness/anchor holds seq=%d)", acp.Size-lastSeq, lastSeq, acp.Size),
				}
				if addFinding(f) {
					return report, nil
				}
				continue
			}

			if !chainBroken {
				logRoot, err := merkle.RootAt(acp.Size)
				logHead := hashesBySeq[acp.Size]
				if err != nil || logRoot != acp.Root || logHead != acp.Head {
					anchorOK = false
					f := Finding{
						Class:    ClassFullRewriteSuspected,
						File:     filepath.Base(segments[len(segments)-1]),
						Seq:      acp.Size,
						Expected: base64.StdEncoding.EncodeToString(acp.Root[:]),
						Actual:   base64.StdEncoding.EncodeToString(logRoot[:]),
						Detail:   "hash chain is internally consistent, but diverges from witnessed anchor (history rewritten)",
					}
					if addFinding(f) {
						return report, nil
					}
				}
			}
		}
		report.AnchorVerified = anchorOK
	}

	// Reconcile every call_dispatched record with its call_completed or call_refused outcome.
	for _, pd := range pendingDispatches {
		if pd.decisionID != "" && resolvedDispatches[pd.decisionID] {
			continue
		}
		if !slices.Contains(report.UnmatchedDispatches, pd.decisionID) {
			report.UnmatchedDispatches = append(report.UnmatchedDispatches, pd.decisionID)
		}
		f := Finding{
			Class:  FindingUnmatchedDispatch,
			File:   pd.file,
			Line:   pd.line,
			Seq:    pd.seq,
			Detail: fmt.Sprintf("call_dispatched decision_id=%q has no matching call_completed or call_refused record", pd.decisionID),
		}
		if addFinding(f) {
			return report, nil
		}
	}

	return report, nil
}

func resolveSegments(logPath, logDir string) ([]string, string, error) {
	if logPath != "" {
		if _, err := os.Stat(logPath); err != nil {
			return nil, "", fmt.Errorf("stat log %s: %w", logPath, err)
		}
		return []string{logPath}, filepath.Dir(logPath), nil
	}
	info, err := os.Stat(logDir)
	if err != nil {
		return nil, "", fmt.Errorf("stat log-dir %s: %w", logDir, err)
	}
	if !info.IsDir() {
		return nil, "", fmt.Errorf("--log-dir %s is not a directory", logDir)
	}
	rotated, err := listRotatedSegments(logDir)
	if err != nil {
		return nil, "", err
	}
	active := filepath.Join(logDir, "audit.jsonl")
	if _, err := os.Stat(active); err == nil {
		rotated = append(rotated, active)
	}
	if len(rotated) == 0 {
		return nil, "", fmt.Errorf("no audit segments found in %s", logDir)
	}
	return rotated, logDir, nil
}

func parseSegmentLines(path string, segIdx int, data []byte) ([]parsedLine, int, int) {
	var out []parsedLine
	lineNum := 0
	for len(data) > 0 {
		lineNum++
		nl := bytes.IndexByte(data, '\n')
		if nl < 0 {
			return out, len(data), lineNum
		}
		raw := data[:nl]
		data = data[nl+1:]

		pl := parsedLine{
			file:     path,
			segIndex: segIdx,
			lineNum:  lineNum,
			raw:      raw,
		}
		if len(raw) > MaxRecordBytes {
			pl.strictErr = fmt.Errorf("line length %d exceeds MaxRecordBytes (%d)", len(raw), MaxRecordBytes)
			out = append(out, pl)
			continue
		}
		canon, err := CanonicalRaw(raw)
		if err != nil {
			pl.strictErr = err
			// Best-effort decode for seq/hash diagnostic info.
			_ = json.Unmarshal(raw, &pl.rec)
			out = append(out, pl)
			continue
		}
		var rec Record
		if err := decodeStrictRecord(raw, &rec); err != nil {
			pl.strictErr = err
			out = append(out, pl)
			continue
		}
		pl.canon = canon
		pl.rec = rec
		pl.hasParsed = true
		out = append(out, pl)
	}
	return out, 0, 0
}

func loadAndVerifyCheckpointDir(dir string, brokerVerifiers, witnessVerifiers note.Verifiers) ([]Checkpoint, []Finding, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("read checkpoints dir %s: %w", dir, err)
	}

	var files []string
	hasNumbered := false
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".ckpt") {
			continue
		}
		if e.Name() != "latest.ckpt" {
			hasNumbered = true
			files = append(files, e.Name())
		}
	}
	if !hasNumbered {
		for _, e := range entries {
			if !e.IsDir() && e.Name() == "latest.ckpt" {
				files = append(files, e.Name())
			}
		}
	}
	slices.Sort(files)

	var verified []Checkpoint
	var findings []Finding
	for _, name := range files {
		full := filepath.Join(dir, name)
		raw, err := os.ReadFile(full)
		if err != nil {
			return nil, nil, fmt.Errorf("read checkpoint %s: %w", full, err)
		}
		cp, err := VerifyCheckpoint(raw, brokerVerifiers, witnessVerifiers)
		if err != nil {
			relName := filepath.Join("checkpoints", name)
			if errors.Is(err, ErrBadSignature) {
				findings = append(findings, Finding{
					Class:  ClassBadSignature,
					File:   relName,
					Actual: ExtractSignerHint(raw),
					Detail: fmt.Sprintf("Ed25519 signature verification failed (%v)", err),
				})
			} else {
				findings = append(findings, Finding{
					Class:  ClassBadCheckpoint,
					File:   relName,
					Detail: err.Error(),
				})
			}
			continue
		}
		verified = append(verified, cp)
	}
	slices.SortFunc(verified, func(a, b Checkpoint) int {
		if a.Size < b.Size {
			return -1
		}
		if a.Size > b.Size {
			return 1
		}
		return 0
	})
	return verified, findings, nil
}

func loadAndVerifyAnchor(path string, brokerVerifiers, witnessVerifiers note.Verifiers) ([]Checkpoint, []Finding, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, nil, fmt.Errorf("stat anchor %s: %w", path, err)
	}
	if info.IsDir() {
		return loadAndVerifyCheckpointDir(path, brokerVerifiers, witnessVerifiers)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("read anchor file %s: %w", path, err)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, nil, nil
	}

	// Single raw C2SP checkpoint file if it does not start with '{'.
	if trimmed[0] != '{' {
		cp, err := VerifyCheckpoint(data, brokerVerifiers, witnessVerifiers)
		if err != nil {
			return nil, []Finding{checkpointErrToFinding(filepath.Base(path), data, err)}, nil
		}
		return []Checkpoint{cp}, nil, nil
	}

	// Witness NDJSON state file (one WitnessStateEntry per line).
	var verified []Checkpoint
	var findings []Finding
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 4096), MaxRecordBytes)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var entry WitnessStateEntry
		if err := json.Unmarshal(line, &entry); err != nil {
			findings = append(findings, Finding{
				Class:  ClassBadCheckpoint,
				File:   filepath.Base(path),
				Line:   lineNum,
				Detail: fmt.Sprintf("malformed witness anchor entry: %v", err),
			})
			continue
		}
		raw := []byte(entry.Checkpoint)
		cp, err := VerifyCheckpoint(raw, brokerVerifiers, witnessVerifiers)
		if err != nil {
			findings = append(findings, checkpointErrToFinding(filepath.Base(path), raw, err))
			continue
		}
		verified = append(verified, cp)
	}
	if err := scanner.Err(); err != nil {
		return nil, nil, fmt.Errorf("scan anchor %s: %w", path, err)
	}
	slices.SortFunc(verified, func(a, b Checkpoint) int {
		if a.Size < b.Size {
			return -1
		}
		if a.Size > b.Size {
			return 1
		}
		return 0
	})
	return verified, findings, nil
}

func checkpointErrToFinding(file string, raw []byte, err error) Finding {
	if errors.Is(err, ErrBadSignature) {
		return Finding{
			Class:  ClassBadSignature,
			File:   file,
			Actual: ExtractSignerHint(raw),
			Detail: fmt.Sprintf("Ed25519 signature verification failed (%v)", err),
		}
	}
	return Finding{
		Class:  ClassBadCheckpoint,
		File:   file,
		Detail: err.Error(),
	}
}

// FormatReportHuman formats a VerifyReport in the exact human-readable CLI format (AUDIT D8).
func FormatReportHuman(r *VerifyReport) string {
	var b strings.Builder
	if r.ExitCode == 0 {
		segWord := "segment"
		if r.SegmentsChecked != 1 {
			segWord = "segments"
		}
		fmt.Fprintf(&b, "OK: %d records verified across %d %s (seq 1..%d)\n",
			r.RecordsChecked, r.SegmentsChecked, segWord, r.HeadSeq)
		if r.CheckpointsVerified > 0 {
			extra := fmt.Sprintf("latest seq=%d, key=%s", r.LatestCheckpointSeq, r.LatestSigner)
			if r.LatestWitness != "" {
				extra += fmt.Sprintf(", witness=%s", r.LatestWitness)
			}
			fmt.Fprintf(&b, "  checkpoints: %d verified (%s)\n", r.CheckpointsVerified, extra)
		}
		if r.AnchorVerified {
			fmt.Fprintf(&b, "  anchor:      matched (seq=%d, root=%s)\n", r.AnchorSeq, shortStr(r.AnchorRoot, 16))
		}
		if r.HeadSeq > 0 {
			fmt.Fprintf(&b, "  head:        seq=%d hash=%s\n", r.HeadSeq, shortStr(r.HeadHash, 16))
		}
		return b.String()
	}

	for _, f := range r.Findings {
		switch f.Class {
		case ClassReordered:
			fmt.Fprintf(&b, "TAMPER DETECTED [%s] %s:%d..%d seq=%s\n", f.Class, f.File, f.Line, f.LineEnd, f.Actual)
			fmt.Fprintf(&b, "  expected seq:  %s\n", f.Expected)
			fmt.Fprintf(&b, "  actual seq:    %s\n", f.Actual)
			fmt.Fprintf(&b, "  detail:        %s\n", f.Detail)
		case ClassTruncated:
			fmt.Fprintf(&b, "TAMPER DETECTED [%s] %s:EOF\n", f.Class, f.File)
			fmt.Fprintf(&b, "  log last seq:        %s\n", f.Actual)
			fmt.Fprintf(&b, "  checkpoint last seq: %s\n", f.Expected)
			fmt.Fprintf(&b, "  detail:              %s\n", f.Detail)
		case ClassFullRewriteSuspected:
			fmt.Fprintf(&b, "TAMPER DETECTED [%s] %s (seq 1..%d)\n", f.Class, f.File, r.HeadSeq)
			fmt.Fprintf(&b, "  log Merkle root @%d:    %s\n", f.Seq, f.Actual)
			fmt.Fprintf(&b, "  anchor Merkle root @%d: %s\n", f.Seq, f.Expected)
			fmt.Fprintf(&b, "  detail:                  %s\n", f.Detail)
		case ClassBadSignature:
			fmt.Fprintf(&b, "TAMPER DETECTED [%s] %s\n", f.Class, f.File)
			fmt.Fprintf(&b, "  signer:  %s\n", f.Actual)
			fmt.Fprintf(&b, "  detail:  %s\n", f.Detail)
		case ClassBadCheckpoint:
			fmt.Fprintf(&b, "TAMPER DETECTED [%s] %s\n", f.Class, f.File)
			if f.Seq > 0 {
				fmt.Fprintf(&b, "  checkpoint seq:  %d\n", f.Seq)
			}
			fmt.Fprintf(&b, "  detail:          %s\n", f.Detail)
		case ClassRotationBroken:
			fmt.Fprintf(&b, "TAMPER DETECTED [%s] %s:%d seq=%d\n", f.Class, f.File, f.Line, f.Seq)
			fmt.Fprintf(&b, "  expected prev_file_sha256: %s\n", f.Expected)
			fmt.Fprintf(&b, "  actual prev_file_sha256:   %s\n", f.Actual)
			fmt.Fprintf(&b, "  detail:                    %s\n", f.Detail)
		case ClassPartialTail:
			fmt.Fprintf(&b, "TAMPER DETECTED [%s] %s:%d\n", f.Class, f.File, f.Line)
			fmt.Fprintf(&b, "  detail:  %s\n", f.Detail)
			fmt.Fprintf(&b, "  hint:    re-run with --allow-partial-tail to verify the %d committed records\n", r.RecordsChecked)
		default:
			fmt.Fprintf(&b, "TAMPER DETECTED [%s] %s:%d seq=%d\n", f.Class, f.File, f.Line, f.Seq)
			if f.Expected != "" {
				fmt.Fprintf(&b, "  expected:  %s\n", f.Expected)
			}
			if f.Actual != "" {
				fmt.Fprintf(&b, "  actual:    %s\n", f.Actual)
			}
			fmt.Fprintf(&b, "  detail:    %s\n", f.Detail)
			if f.CascadeCount > 0 {
				fmt.Fprintf(&b, "  cascade:   chain broken from line %d onward (%d subsequent records invalidated)\n", f.Line, f.CascadeCount)
			}
		}
	}
	return b.String()
}

func shortStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// InspectResult holds the parsed record, canonical JCS bytes, and hash derivation for `zt-verify inspect`.
type InspectResult struct {
	Record       Record `json:"record"`
	CanonicalJCS string `json:"canonical_jcs"`
	PrevHash     string `json:"prev_hash"`
	ComputedHash string `json:"computed_hash"`
	StoredHash   string `json:"stored_hash"`
	HashMatches  bool   `json:"hash_matches"`
}

// InspectRecord finds record seq in logPath and computes its canonical JCS bytes and hash derivation (AUDIT D8).
func InspectRecord(logPath string, seq int64) (*InspectResult, error) {
	if logPath == "" {
		return nil, errors.New("--log is required")
	}
	if seq < 1 {
		return nil, errors.New("--seq must be >= 1")
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		return nil, fmt.Errorf("read log %s: %w", logPath, err)
	}
	items, _, _ := parseSegmentLines(logPath, 0, data)
	for _, item := range items {
		if !item.hasParsed || item.rec.Seq != seq {
			continue
		}
		var prev Hash
		prevStr := "0000000000000000000000000000000000000000000000000000000000000000 (genesis)"
		if item.rec.PrevHash != nil {
			prev = *item.rec.PrevHash
			prevStr = prev.String()
		}
		computed := ChainCanonical(prev, item.canon)
		return &InspectResult{
			Record:       item.rec,
			CanonicalJCS: string(item.canon),
			PrevHash:     prevStr,
			ComputedHash: computed.String(),
			StoredHash:   item.rec.Hash.String(),
			HashMatches:  computed == item.rec.Hash,
		}, nil
	}
	return nil, fmt.Errorf("record seq=%d not found in %s", seq, logPath)
}

// ExportLog verifies the log first and streams top-level OCSF 6003 ("ocsf"),
// OCSF 2004 ("ocsf-findings") or ECS 8.11 ("ecs") JSONL documents to w (AUDIT D6, D8).
func ExportLog(opts VerifyOptions, format string, w io.Writer) (*VerifyReport, error) {
	if format != "ocsf" && format != "ocsf-findings" && format != "ecs" {
		return nil, fmt.Errorf("unsupported export format %q (expected ocsf, ocsf-findings or ecs)", format)
	}
	report, err := Verify(opts)
	if err != nil {
		return nil, err
	}
	if report.ExitCode != 0 {
		return report, nil
	}
	segments, _, err := resolveSegments(opts.LogPath, opts.LogDir)
	if err != nil {
		return nil, err
	}

	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	for _, segPath := range segments {
		data, err := os.ReadFile(segPath)
		if err != nil {
			return nil, err
		}
		items, _, _ := parseSegmentLines(segPath, 0, data)
		for _, item := range items {
			if !item.hasParsed {
				continue
			}
			switch format {
			case "ocsf":
				if err := enc.Encode(ExportOCSF6003(item.rec)); err != nil {
					return nil, err
				}
			case "ocsf-findings":
				doc, ok := ExportOCSF2004(item.rec)
				if !ok {
					continue
				}
				if err := enc.Encode(doc); err != nil {
					return nil, err
				}
			case "ecs":
				if err := enc.Encode(ExportECS(item.rec)); err != nil {
					return nil, err
				}
			}
		}
	}
	return report, nil
}
