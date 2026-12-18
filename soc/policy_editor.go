package soc

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aarush323/zscalerthon/internal/policy"
)

const (
	policySignKeyMaxBytes = 64 << 10
	policyRequestMaxBytes = policy.MaxBundleBytes + (64 << 10)
	maxPolicyDiffLines    = 120
	maxMyersDiffD         = 2000
	maxDPLCSCells         = 4_000_000
)

var bundleVersionLineRe = regexp.MustCompile(`(?m)^([ \t]*bundle_version[ \t]*:[ \t]*)\d+([ \t]*(?:#[^\r\n]*)?)\r?$`)

type policyEditor struct {
	mu           sync.Mutex
	enabled      bool
	policyPath   string
	pubkeyPath   string
	keyID        string
	signKey      ed25519.PrivateKey
	previousYAML []byte
	previousVer  int64
}

type policyCurrentResponse struct {
	Loaded          bool   `json:"loaded"`
	Editable        bool   `json:"editable"`
	Signed          bool   `json:"signed"`
	Verified        bool   `json:"verified"`
	SignerKeyID     string `json:"signer_key_id"`
	KeyID           string `json:"key_id"`
	BundleID        string `json:"bundle_id"`
	BundleVersion   int64  `json:"bundle_version"`
	Description     string `json:"description"`
	Digest          string `json:"digest"`
	YAML            string `json:"yaml"`
	CanRevert       bool   `json:"can_revert"`
	PreviousVersion int64  `json:"previous_version"`
	Detail          string `json:"detail,omitempty"`
}

type policyValidateRequest struct {
	YAML            string `json:"yaml"`
	AutoBumpVersion bool   `json:"auto_bump_version"`
}

type policyValidateResponse struct {
	Valid           bool     `json:"valid"`
	Errors          []string `json:"errors"`
	OldVersion      int64    `json:"old_version"`
	NewVersion      int64    `json:"new_version"`
	OldDigest       string   `json:"old_digest"`
	NewDigest       string   `json:"new_digest"`
	PrivilegeChange string   `json:"privilege_change"`
	PrivilegeDiff   []string `json:"privilege_diff"`
	DiffAdded       int      `json:"diff_added"`
	DiffRemoved     int      `json:"diff_removed"`
	DiffPreview     []string `json:"diff_preview"`
	BumpedYAML      string   `json:"bumped_yaml"`
	StaleVersion    bool     `json:"stale_version"`
}

type policyApplyRequest struct {
	YAML            string `json:"yaml"`
	AutoBumpVersion bool   `json:"auto_bump_version"`
	Operator        string `json:"operator"`
	Reason          string `json:"reason"`
}

type policyRevertRequest struct {
	Operator string `json:"operator"`
}

type policyApplyResponse struct {
	Applied         bool     `json:"applied"`
	OldVersion      int64    `json:"old_version"`
	NewVersion      int64    `json:"new_version"`
	OldDigest       string   `json:"old_digest"`
	NewDigest       string   `json:"new_digest"`
	SignerKeyID     string   `json:"signer_key_id"`
	PrivilegeChange string   `json:"privilege_change"`
	PrivilegeDiff   []string `json:"privilege_diff"`
	DiffAdded       int      `json:"diff_added"`
	DiffRemoved     int      `json:"diff_removed"`
	DiffPreview     []string `json:"diff_preview"`
	YAML            string   `json:"yaml"`
	CanRevert       bool     `json:"can_revert"`
	PreviousVersion int64    `json:"previous_version"`
	Operator        string   `json:"operator"`
}

func newPolicyEditor(opts Options) (*policyEditor, error) {
	ed := &policyEditor{
		enabled:    opts.EnablePolicyEditor,
		policyPath: strings.TrimSpace(opts.PolicyPath),
		pubkeyPath: strings.TrimSpace(opts.PolicyPubkeyPath),
		keyID:      strings.TrimSpace(opts.PolicyKeyID),
	}
	if ed.keyID == "" {
		ed.keyID = "soc-policy"
	}
	if opts.EnablePolicyEditor {
		if ed.policyPath == "" {
			return nil, errors.New("soc: policy editor requires --policy <path>")
		}
		signKeyPath := strings.TrimSpace(opts.PolicySignKeyPath)
		if signKeyPath == "" {
			return nil, errors.New("soc: policy editor requires --policy-sign-key <path>")
		}
		rawKey, err := readCapped(signKeyPath, policySignKeyMaxBytes)
		if err != nil {
			return nil, fmt.Errorf("soc: read policy sign key: %w", err)
		}
		priv, err := policy.ParsePrivateKey(rawKey)
		if err != nil {
			return nil, fmt.Errorf("soc: parse policy sign key: %w", err)
		}
		ed.signKey = priv
	}
	return ed, nil
}

func (e *policyEditor) isEditable() bool {
	return e != nil && e.enabled && len(e.signKey) == ed25519.PrivateKeySize && e.policyPath != ""
}

func readCapped(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("file %q exceeds maximum %d bytes", path, maxBytes)
	}
	return raw, nil
}

func (e *policyEditor) loadKeyringLocked() (map[string]ed25519.PublicKey, error) {
	if e.pubkeyPath != "" {
		raw, err := readCapped(e.pubkeyPath, policy.MaxBundleBytes)
		if err != nil {
			return nil, fmt.Errorf("read policy keyring: %w", err)
		}
		kr, err := policy.ParseKeyring(raw)
		if err != nil {
			return nil, fmt.Errorf("parse policy keyring: %w", err)
		}
		return kr, nil
	}
	if len(e.signKey) == ed25519.PrivateKeySize {
		pub, ok := e.signKey.Public().(ed25519.PublicKey)
		if !ok || len(pub) != ed25519.PublicKeySize {
			return nil, errors.New("derive public key from signing key")
		}
		return map[string]ed25519.PublicKey{e.keyID: pub}, nil
	}
	return nil, nil
}

func (e *policyEditor) readActiveLocked() (yamlBytes []byte, snap *policy.Snapshot, signed, verified bool, signerKeyID string, bundle *policy.Bundle, err error) {
	raw, err := readCapped(e.policyPath, policy.MaxBundleBytes)
	if err != nil {
		return nil, nil, false, false, "", nil, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		var env policy.Envelope
		if err := json.Unmarshal(trimmed, &env); err != nil {
			return nil, nil, false, false, "", nil, fmt.Errorf("decode DSSE envelope: %w", err)
		}
		keyring, err := e.loadKeyringLocked()
		if err != nil {
			return nil, nil, false, false, "", nil, err
		}
		if len(keyring) > 0 {
			yamlBytes, signerKeyID, err = policy.Verify(env, keyring)
			if err != nil {
				return nil, nil, true, false, "", nil, err
			}
			signed = true
			verified = true
		} else {
			payload, decErr := decodeBase64Payload(env.Payload)
			if decErr != nil {
				return nil, nil, true, false, "", nil, fmt.Errorf("decode DSSE payload: %w", decErr)
			}
			yamlBytes = payload
			signed = true
			verified = false
			if len(env.Signatures) > 0 {
				signerKeyID = env.Signatures[0].KeyID
			}
		}
	} else {
		yamlBytes = raw
	}

	digest := sha256Hex(yamlBytes)
	bundle, err = policy.DecodeYAML(yamlBytes)
	if err != nil {
		return nil, nil, signed, verified, signerKeyID, nil, err
	}
	snap, err = policy.Compile(bundle, digest, signerKeyID, time.Now())
	if err != nil {
		return nil, nil, signed, verified, signerKeyID, bundle, err
	}
	return yamlBytes, snap, signed, verified, signerKeyID, bundle, nil
}

func decodeBase64Payload(payload string) ([]byte, error) {
	if strings.TrimSpace(payload) == "" {
		return nil, errors.New("DSSE payload is empty")
	}
	if dec, err := base64.StdEncoding.DecodeString(payload); err == nil {
		return dec, nil
	}
	return base64.RawStdEncoding.DecodeString(payload)
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func bumpBundleVersionYAML(yamlBytes []byte, nextVer int64) ([]byte, bool) {
	loc := bundleVersionLineRe.FindSubmatchIndex(yamlBytes)
	if loc == nil {
		return yamlBytes, false
	}
	var out bytes.Buffer
	out.Grow(len(yamlBytes) + 16)
	out.Write(yamlBytes[:loc[3]])
	out.WriteString(strconv.FormatInt(nextVer, 10))
	out.Write(yamlBytes[loc[4]:])
	return out.Bytes(), true
}

func extractCandidateVersion(yamlBytes []byte) (int64, bool) {
	if b, err := policy.DecodeYAML(yamlBytes); err == nil {
		return b.BundleVersion, true
	}
	m := bundleVersionLineRe.FindSubmatch(yamlBytes)
	if m == nil {
		return 0, false
	}
	// Extract the numeric version between group 1 (prefix) and group 2 (suffix).
	line := string(m[0])
	rest := strings.TrimPrefix(line, string(m[1]))
	if len(m[2]) > 0 {
		rest = strings.TrimSuffix(strings.TrimSuffix(rest, "\r"), string(m[2]))
	} else {
		rest = strings.TrimSuffix(rest, "\r")
	}
	v, err := strconv.ParseInt(strings.TrimSpace(rest), 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func prepareCandidateYAML(cand []byte, autoBump bool, activeSnap *policy.Snapshot) ([]byte, bool) {
	if !autoBump || activeSnap == nil {
		return cand, false
	}
	ver, ok := extractCandidateVersion(cand)
	if !ok || ver > activeSnap.BundleVersion {
		return cand, false
	}
	bumped, ok := bumpBundleVersionYAML(cand, activeSnap.BundleVersion+1)
	if !ok {
		return cand, false
	}
	return bumped, true
}

type diffOpKind uint8

const (
	diffEqual diffOpKind = iota
	diffDelete
	diffInsert
)

type diffOp struct {
	kind diffOpKind
	text string
	line int // 1-based line number in new (or old for trailing deletes)
}

func splitDiffLines(b []byte) []string {
	if len(b) == 0 {
		return nil
	}
	s := strings.ReplaceAll(string(b), "\r\n", "\n")
	s = strings.TrimSuffix(s, "\n")
	return strings.Split(s, "\n")
}

func computeLineDiff(oldYAML, newYAML []byte, maxLines int) (added, removed int, preview []string) {
	preview = []string{}
	oldLines := splitDiffLines(oldYAML)
	newLines := splitDiffLines(newYAML)

	prefix := 0
	for prefix < len(oldLines) && prefix < len(newLines) && oldLines[prefix] == newLines[prefix] {
		prefix++
	}
	suffix := 0
	for len(oldLines)-suffix > prefix && len(newLines)-suffix > prefix &&
		oldLines[len(oldLines)-1-suffix] == newLines[len(newLines)-1-suffix] {
		suffix++
	}

	oldMid := oldLines[prefix : len(oldLines)-suffix]
	newMid := newLines[prefix : len(newLines)-suffix]
	if len(oldMid) == 0 && len(newMid) == 0 {
		return 0, 0, preview
	}

	ops := diffMiddleLines(oldMid, newMid, prefix)
	inHunk := false
	for _, op := range ops {
		switch op.kind {
		case diffEqual:
			inHunk = false
		case diffDelete:
			removed++
			if maxLines > 0 && len(preview) < maxLines {
				if !inHunk {
					if len(preview)+1 < maxLines || maxLines == 1 {
						preview = append(preview, fmt.Sprintf("@@ line %d @@", op.line))
					}
					inHunk = true
				}
				if len(preview) < maxLines {
					preview = append(preview, "- "+op.text)
				}
			}
		case diffInsert:
			added++
			if maxLines > 0 && len(preview) < maxLines {
				if !inHunk {
					if len(preview)+1 < maxLines || maxLines == 1 {
						preview = append(preview, fmt.Sprintf("@@ line %d @@", op.line))
					}
					inHunk = true
				}
				if len(preview) < maxLines {
					preview = append(preview, "+ "+op.text)
				}
			}
		}
	}
	return added, removed, preview
}

func diffMiddleLines(oldMid, newMid []string, baseLine int) []diffOp {
	n, m := len(oldMid), len(newMid)
	if n == 0 {
		ops := make([]diffOp, m)
		for j, line := range newMid {
			ops[j] = diffOp{kind: diffInsert, text: line, line: baseLine + j + 1}
		}
		return ops
	}
	if m == 0 {
		ops := make([]diffOp, n)
		for i, line := range oldMid {
			ops[i] = diffOp{kind: diffDelete, text: line, line: baseLine + i + 1}
		}
		return ops
	}
	if ops, ok := myersDiffLines(oldMid, newMid, baseLine, maxMyersDiffD); ok {
		return ops
	}
	if int64(n)*int64(m) <= maxDPLCSCells {
		return dpLCSDiffLines(oldMid, newMid, baseLine)
	}
	ops := make([]diffOp, 0, n+m)
	for i, line := range oldMid {
		ops = append(ops, diffOp{kind: diffDelete, text: line, line: baseLine + i + 1})
	}
	for j, line := range newMid {
		ops = append(ops, diffOp{kind: diffInsert, text: line, line: baseLine + j + 1})
	}
	return ops
}

func myersDiffLines(a, b []string, baseLine, maxD int) ([]diffOp, bool) {
	n, m := len(a), len(b)
	limit := n + m
	if limit > maxD {
		limit = maxD
	}
	offset := limit
	v := make([]int, 2*limit+1)
	for i := range v {
		v[i] = -1
	}

	x0 := 0
	for x0 < n && x0 < m && a[x0] == b[x0] {
		x0++
	}
	v[offset] = x0
	snap0 := []int{x0}
	trace := [][]int{snap0}
	if x0 == n && x0 == m {
		return nil, true
	}

	foundD := -1
	for d := 1; d <= limit; d++ {
		nextV := make([]int, 2*limit+1)
		for i := range nextV {
			nextV[i] = -1
		}
		for k := -d; k <= d; k += 2 {
			var x int
			var fromPrevX int
			if k == -d || (k != d && v[offset+k-1] < v[offset+k+1]) {
				fromPrevX = v[offset+k+1]
				x = fromPrevX
			} else {
				fromPrevX = v[offset+k-1]
				x = fromPrevX + 1
			}
			if fromPrevX < 0 {
				continue
			}
			y := x - k
			if x > n || y < 0 || y > m {
				continue
			}
			for x < n && y < m && a[x] == b[y] {
				x++
				y++
			}
			nextV[offset+k] = x
			if x == n && y == m {
				foundD = d
				break
			}
		}
		v = nextV
		snap := make([]int, 2*d+1)
		copy(snap, v[offset-d:offset+d+1])
		trace = append(trace, snap)
		if foundD >= 0 {
			break
		}
	}
	if foundD < 0 {
		return nil, false
	}

	var rev []diffOp
	x, y := n, m
	for d := foundD; d >= 1; d-- {
		prevSnap := trace[d-1]
		prevOffset := d - 1
		k := x - y
		var prevK int
		if k == -d || (k != d && prevSnap[prevOffset+k-1] < prevSnap[prevOffset+k+1]) {
			prevK = k + 1
		} else {
			prevK = k - 1
		}
		prevX := prevSnap[prevOffset+prevK]
		prevY := prevX - prevK
		for x > prevX && y > prevY {
			x--
			y--
			rev = append(rev, diffOp{kind: diffEqual, text: a[x], line: baseLine + y + 1})
		}
		if x == prevX {
			rev = append(rev, diffOp{kind: diffInsert, text: b[prevY], line: baseLine + prevY + 1})
		} else {
			rev = append(rev, diffOp{kind: diffDelete, text: a[prevX], line: baseLine + prevY + 1})
		}
		x, y = prevX, prevY
	}
	for x > 0 && y > 0 {
		x--
		y--
		rev = append(rev, diffOp{kind: diffEqual, text: a[x], line: baseLine + y + 1})
	}
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return rev, true
}

func dpLCSDiffLines(a, b []string, baseLine int) []diffOp {
	m, n := len(a), len(b)
	stride := n + 1
	dp := make([]int32, (m+1)*stride)
	for i := m - 1; i >= 0; i-- {
		for j := n - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[i*stride+j] = dp[(i+1)*stride+(j+1)] + 1
			} else {
				down := dp[(i+1)*stride+j]
				right := dp[i*stride+(j+1)]
				if down >= right {
					dp[i*stride+j] = down
				} else {
					dp[i*stride+j] = right
				}
			}
		}
	}
	ops := make([]diffOp, 0, m+n)
	i, j := 0, 0
	for i < m && j < n {
		if a[i] == b[j] {
			ops = append(ops, diffOp{kind: diffEqual, text: a[i], line: baseLine + j + 1})
			i++
			j++
		} else if dp[(i+1)*stride+j] >= dp[i*stride+(j+1)] {
			ops = append(ops, diffOp{kind: diffDelete, text: a[i], line: baseLine + j + 1})
			i++
		} else {
			ops = append(ops, diffOp{kind: diffInsert, text: b[j], line: baseLine + j + 1})
			j++
		}
	}
	for i < m {
		ops = append(ops, diffOp{kind: diffDelete, text: a[i], line: baseLine + j + 1})
		i++
	}
	for j < n {
		ops = append(ops, diffOp{kind: diffInsert, text: b[j], line: baseLine + j + 1})
		j++
	}
	return ops
}

func writeAtomicPolicy(path string, content []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".policy-*.tmp")
	if err != nil {
		return err
	}
	tmpName := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := f.Write(content); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o644); err != nil { // #nosec G302 -- signed public policy bundle must be readable by nonroot broker UID 65532
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func splitPolicyErrors(err error) []string {
	if err == nil {
		return []string{}
	}
	type multiUnwrap interface{ Unwrap() []error }
	var out []string
	var collect func(error)
	collect = func(e error) {
		if e == nil {
			return
		}
		if mu, ok := e.(multiUnwrap); ok {
			for _, sub := range mu.Unwrap() {
				collect(sub)
			}
			return
		}
		if e == policy.ErrInvalidPolicy {
			return
		}
		msg := strings.TrimSpace(e.Error())
		if msg != "" {
			out = append(out, msg)
		}
	}
	collect(err)
	if len(out) == 0 {
		out = append(out, err.Error())
	}
	return out
}

func readJSONBodyCapped(r *http.Request, maxBytes int64) ([]byte, int, string) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBytes+1))
	if err != nil {
		return nil, http.StatusBadRequest, "read request body"
	}
	if int64(len(body)) > maxBytes {
		return nil, http.StatusRequestEntityTooLarge, fmt.Sprintf("request body exceeds %d bytes", maxBytes)
	}
	return body, 0, ""
}

func (s *Server) handlePolicyCurrent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ed := s.policyEd
	if ed == nil || ed.policyPath == "" {
		writeJSON(w, policyCurrentResponse{
			Loaded:   false,
			Editable: false,
			Detail:   "start zt-soc with --policy <path>",
		})
		return
	}
	ed.mu.Lock()
	defer ed.mu.Unlock()

	keyID := ""
	if ed.enabled {
		keyID = ed.keyID
	}
	resp := policyCurrentResponse{
		Editable:        ed.isEditable(),
		KeyID:           keyID,
		CanRevert:       len(ed.previousYAML) > 0,
		PreviousVersion: ed.previousVer,
	}
	yamlBytes, snap, signed, verified, signerKeyID, _, err := ed.readActiveLocked()
	if err != nil {
		resp.Loaded = false
		resp.Signed = signed
		resp.Verified = verified
		resp.SignerKeyID = signerKeyID
		resp.Detail = err.Error()
		writeJSON(w, resp)
		return
	}
	resp.Loaded = true
	resp.Signed = signed
	resp.Verified = verified
	resp.SignerKeyID = signerKeyID
	resp.BundleID = snap.BundleID
	resp.BundleVersion = snap.BundleVersion
	resp.Description = snap.Description
	resp.Digest = snap.BundleDigest
	resp.YAML = string(yamlBytes)
	writeJSON(w, resp)
}

func (s *Server) handlePolicyValidate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, code, errMsg := readJSONBodyCapped(r, policyRequestMaxBytes)
	if code != 0 {
		writeJSONStatus(w, code, map[string]string{"error": errMsg})
		return
	}
	var req policyValidateRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON request"})
		return
	}

	var activeYAML []byte
	var activeSnap *policy.Snapshot
	ed := s.policyEd
	if ed != nil && ed.policyPath != "" {
		ed.mu.Lock()
		if y, snap, _, _, _, _, err := ed.readActiveLocked(); err == nil {
			activeYAML = y
			activeSnap = snap
		}
		ed.mu.Unlock()
	}

	cand, bumped := prepareCandidateYAML([]byte(req.YAML), req.AutoBumpVersion, activeSnap)
	resp := policyValidateResponse{
		Valid:           false,
		Errors:          []string{},
		NewDigest:       sha256Hex(cand),
		PrivilegeChange: policy.PrivilegeUnchanged,
		PrivilegeDiff:   []string{},
		DiffPreview:     []string{},
	}
	if bumped {
		resp.BumpedYAML = string(cand)
	}
	if activeSnap != nil {
		resp.OldVersion = activeSnap.BundleVersion
		resp.OldDigest = activeSnap.BundleDigest
	}
	if len(activeYAML) > 0 {
		added, removed, preview := computeLineDiff(activeYAML, cand, maxPolicyDiffLines)
		resp.DiffAdded = added
		resp.DiffRemoved = removed
		resp.DiffPreview = preview
	}

	bundle, err := policy.DecodeYAML(cand)
	if err != nil {
		resp.Errors = append(resp.Errors, splitPolicyErrors(err)...)
		writeJSON(w, resp)
		return
	}
	resp.NewVersion = bundle.BundleVersion

	if activeSnap != nil && bundle.BundleVersion <= activeSnap.BundleVersion {
		resp.StaleVersion = true
		resp.Errors = append(resp.Errors, fmt.Sprintf("bundle_version %d must be strictly greater than active version %d", bundle.BundleVersion, activeSnap.BundleVersion))
	}

	nextSnap, err := policy.Compile(bundle, resp.NewDigest, "", time.Now())
	if err != nil {
		resp.Errors = append(resp.Errors, splitPolicyErrors(err)...)
		writeJSON(w, resp)
		return
	}
	if activeSnap != nil {
		privChange, privDiff := policy.DiffPrivilege(activeSnap, nextSnap)
		resp.PrivilegeChange = privChange
		resp.PrivilegeDiff = nonNilStrings(privDiff)
	}
	resp.Valid = len(resp.Errors) == 0
	writeJSON(w, resp)
}

func (s *Server) handlePolicyApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ed := s.policyEd
	if !ed.isEditable() {
		writeJSONStatus(w, http.StatusForbidden, map[string]string{
			"error": "live policy editor is disabled (start zt-soc with --enable-policy-editor)",
		})
		return
	}
	body, code, errMsg := readJSONBodyCapped(r, policyRequestMaxBytes)
	if code != 0 {
		writeJSONStatus(w, code, map[string]string{"error": errMsg})
		return
	}
	var req policyApplyRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON request"})
		return
	}

	ed.mu.Lock()
	defer ed.mu.Unlock()

	activeYAML, activeSnap, _, _, _, _, err := ed.readActiveLocked()
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			writeJSONStatus(w, http.StatusInternalServerError, map[string]string{
				"error": fmt.Sprintf("read active policy: %v", err),
			})
			return
		}
		activeYAML = nil
		activeSnap = nil
	}

	candYAML, _ := prepareCandidateYAML([]byte(req.YAML), req.AutoBumpVersion, activeSnap)
	status, payload := s.applyPolicyLocked(candYAML, activeYAML, activeSnap, strings.TrimSpace(req.Operator), strings.TrimSpace(req.Reason))
	writeJSONStatus(w, status, payload)
}

func (s *Server) handlePolicyRevert(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ed := s.policyEd
	if !ed.isEditable() {
		writeJSONStatus(w, http.StatusForbidden, map[string]string{
			"error": "live policy editor is disabled (start zt-soc with --enable-policy-editor)",
		})
		return
	}
	body, code, errMsg := readJSONBodyCapped(r, policyRequestMaxBytes)
	if code != 0 {
		writeJSONStatus(w, code, map[string]string{"error": errMsg})
		return
	}
	var req policyRevertRequest
	if len(bytes.TrimSpace(body)) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON request"})
			return
		}
	}

	ed.mu.Lock()
	defer ed.mu.Unlock()

	if len(ed.previousYAML) == 0 {
		writeJSONStatus(w, http.StatusConflict, map[string]string{
			"error": "no previous policy snapshot stored in this session",
		})
		return
	}
	activeYAML, activeSnap, _, _, _, _, err := ed.readActiveLocked()
	if err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]string{
			"error": fmt.Sprintf("read active policy: %v", err),
		})
		return
	}
	candYAML, ok := bumpBundleVersionYAML(ed.previousYAML, activeSnap.BundleVersion+1)
	if !ok {
		writeJSONStatus(w, http.StatusUnprocessableEntity, map[string]any{
			"error":  "unable to bump bundle_version on stored previous snapshot",
			"errors": []string{"unable to bump bundle_version on stored previous snapshot"},
		})
		return
	}
	status, payload := s.applyPolicyLocked(candYAML, activeYAML, activeSnap, strings.TrimSpace(req.Operator), "revert")
	writeJSONStatus(w, status, payload)
}

func (s *Server) applyPolicyLocked(candYAML, activeYAML []byte, activeSnap *policy.Snapshot, operator, reason string) (int, any) {
	ed := s.policyEd
	bundle, err := policy.DecodeYAML(candYAML)
	if err != nil {
		errs := splitPolicyErrors(err)
		return http.StatusUnprocessableEntity, map[string]any{
			"error":  errs[0],
			"errors": errs,
		}
	}
	if activeSnap != nil && bundle.BundleVersion <= activeSnap.BundleVersion {
		return http.StatusConflict, map[string]any{
			"error":         fmt.Sprintf("bundle_version %d must be strictly greater than active version %d", bundle.BundleVersion, activeSnap.BundleVersion),
			"stale_version": true,
		}
	}

	newDigest := sha256Hex(candYAML)
	nextSnap, err := policy.Compile(bundle, newDigest, ed.keyID, time.Now())
	if err != nil {
		errs := splitPolicyErrors(err)
		return http.StatusUnprocessableEntity, map[string]any{
			"error":  errs[0],
			"errors": errs,
		}
	}

	privChange := policy.PrivilegeUnchanged
	var privDiff []string
	if activeSnap != nil {
		privChange, privDiff = policy.DiffPrivilege(activeSnap, nextSnap)
	}
	var added, removed int
	preview := []string{}
	if len(activeYAML) > 0 {
		added, removed, preview = computeLineDiff(activeYAML, candYAML, maxPolicyDiffLines)
	}

	env, err := policy.Sign(candYAML, ed.keyID, ed.signKey)
	if err != nil {
		return http.StatusInternalServerError, map[string]string{
			"error": fmt.Sprintf("sign policy bundle: %v", err),
		}
	}
	envJSON, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return http.StatusInternalServerError, map[string]string{
			"error": fmt.Sprintf("marshal DSSE envelope: %v", err),
		}
	}
	envBytes := append(envJSON, '\n')

	keyring, err := ed.loadKeyringLocked()
	if err != nil {
		return http.StatusInternalServerError, map[string]string{
			"error": fmt.Sprintf("load verification keyring: %v", err),
		}
	}
	verifiedYAML, verifiedKeyID, err := policy.Verify(env, keyring)
	if err != nil {
		return http.StatusInternalServerError, map[string]string{
			"error": fmt.Sprintf("self-verify signed policy: %v", err),
		}
	}
	if !bytes.Equal(verifiedYAML, candYAML) {
		return http.StatusInternalServerError, map[string]string{
			"error": "self-verify signed policy: verified payload mismatch",
		}
	}

	if err := writeAtomicPolicy(ed.policyPath, envBytes); err != nil {
		return http.StatusInternalServerError, map[string]string{
			"error": fmt.Sprintf("write signed policy: %v", err),
		}
	}

	var oldVer int64
	var oldDigest string
	if activeSnap != nil {
		oldVer = activeSnap.BundleVersion
		oldDigest = activeSnap.BundleDigest
	}
	if len(activeYAML) > 0 {
		ed.previousYAML = append([]byte(nil), activeYAML...)
		ed.previousVer = oldVer
	}
	s.catalog.invalidate()
	if s.log != nil {
		s.log.Info("policy bundle applied",
			"old_version", oldVer,
			"new_version", nextSnap.BundleVersion,
			"signer_key_id", verifiedKeyID,
			"privilege_change", privChange,
			"operator", operator,
			"reason", reason,
		)
	}

	return http.StatusOK, policyApplyResponse{
		Applied:         true,
		OldVersion:      oldVer,
		NewVersion:      nextSnap.BundleVersion,
		OldDigest:       oldDigest,
		NewDigest:       newDigest,
		SignerKeyID:     verifiedKeyID,
		PrivilegeChange: privChange,
		PrivilegeDiff:   nonNilStrings(privDiff),
		DiffAdded:       added,
		DiffRemoved:     removed,
		DiffPreview:     preview,
		YAML:            string(candYAML),
		CanRevert:       len(ed.previousYAML) > 0,
		PreviousVersion: ed.previousVer,
		Operator:        operator,
	}
}
