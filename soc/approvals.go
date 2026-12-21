package soc

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aarush323/zscalerthon/internal/approve"
	"github.com/aarush323/zscalerthon/internal/gateway"
)

// Defaults for the four-eyes (two-person) approval policy; cmd/zt-soc uses them as flag
// defaults and newApprovalManager applies them when the Options fields are empty.
// Covers both Sentinel Sandbox (create_payment, update_vendor_bank) and AcmeSim (payment_transfer, vendor_bank_update).
var DefaultFourEyesTools = []string{"create_payment", "update_vendor_bank", "payment_transfer", "vendor_bank_update"}

const DefaultFourEyesMinRiskMilli = 700

const (
	maxPendingApprovals = 128
	maxRecentApprovals  = 50
	approvalBodyLimit   = 64 << 10
	defaultApprovalTTL  = 30 * time.Second
	approvalsSSEBuffer  = 16
)

var (
	errApprovalDuplicate = errors.New("an approval for this decision_id is already pending")
	errApprovalQueueFull = errors.New("approval queue is full")
)

// approvalView is the operator-facing projection of one approval item. Pending items
// carry the request fields; resolved items additionally carry approver_id/resolved_at.
type approvalView struct {
	DecisionID        string            `json:"decision_id"`
	Status            string            `json:"status"` // pending | approved | denied | expired
	AgentID           string            `json:"agent_id"`
	Tool              string            `json:"tool"`
	ResourceClass     string            `json:"resource_class,omitempty"`
	RiskMilli         int               `json:"risk_milli"`
	Reason            string            `json:"reason,omitempty"`
	Rules             []string          `json:"rules,omitempty"`
	ArgsShape         map[string]string `json:"args_shape,omitempty"`
	ArgsSHA256        string            `json:"args_sha256,omitempty"`
	PolicyDigest      string            `json:"policy_digest,omitempty"`
	RequiredApprovers int               `json:"required_approvers"`
	Approvals         []string          `json:"approvals"`
	ApproverID        string            `json:"approver_id,omitempty"`
	CreatedAt         string            `json:"created_at,omitempty"`
	ResolvedAt        string            `json:"resolved_at,omitempty"`
	ExpiresAt         string            `json:"expires_at"`
}

// approvalsPendingResponse is the body of GET /api/approvals/pending and of the SSE
// "approvals" event payload.
type approvalsPendingResponse struct {
	Enabled bool           `json:"enabled"`
	Pending []approvalView `json:"pending"`
	Recent  []approvalView `json:"recent"`
}

// decideRequest is the body of POST /api/approvals/{decision_id}/decide.
type decideRequest struct {
	ApproverID string `json:"approver_id"`
	Approved   bool   `json:"approved"`
	Reason     string `json:"reason,omitempty"`
}

type pendingApproval struct {
	req       gateway.ApprovalRequest
	required  int
	approvals []string
	createdAt time.Time
	deadline  time.Time
	done      chan struct{}
	answer    gateway.ApprovalAnswer
}

func (p *pendingApproval) view(status string) approvalView {
	return approvalView{
		DecisionID:        p.req.DecisionID,
		Status:            status,
		AgentID:           p.req.AgentID,
		Tool:              p.req.Tool,
		ResourceClass:     p.req.ResourceClass,
		RiskMilli:         p.req.RiskMilli,
		Reason:            p.req.Reason,
		Rules:             p.req.Rules,
		ArgsShape:         p.req.ArgsShape,
		ArgsSHA256:        p.req.ArgsSHA256,
		PolicyDigest:      p.req.PolicyDigest,
		RequiredApprovers: p.required,
		Approvals:         append([]string{}, p.approvals...),
		CreatedAt:         p.createdAt.UTC().Format(time.RFC3339),
		ExpiresAt:         p.deadline.UTC().Format(time.RFC3339Nano),
	}
}

// approvalManager queues step-up approval requests, collects one or two approver
// decisions (four-eyes), signs Ed25519 receipts when a key is configured, and wakes the
// blocked POST /api/approve caller. Safe for concurrent use.
type approvalManager struct {
	mu              sync.Mutex
	enabled         bool
	signKey         ed25519.PrivateKey
	keyID           string
	fourEyesTools   map[string]struct{}
	fourEyesMinRisk int

	pending map[string]*pendingApproval
	order   []string
	recent  []approvalView
	subs    map[chan []byte]struct{}
}

func newApprovalManager(opts Options) (*approvalManager, error) {
	m := &approvalManager{
		enabled:         opts.EnableApprover,
		keyID:           opts.ApproverKeyID,
		fourEyesTools:   make(map[string]struct{}),
		fourEyesMinRisk: opts.FourEyesMinRiskMilli,
		pending:         make(map[string]*pendingApproval),
		subs:            make(map[chan []byte]struct{}),
	}
	if m.fourEyesMinRisk <= 0 {
		m.fourEyesMinRisk = DefaultFourEyesMinRiskMilli
	}
	tools := opts.FourEyesTools
	if len(tools) == 0 {
		tools = DefaultFourEyesTools
	}
	for _, t := range tools {
		if t = strings.TrimSpace(t); t != "" {
			m.fourEyesTools[t] = struct{}{}
		}
	}
	if m.keyID == "" {
		m.keyID = "soc-approver"
	}
	if opts.EnableApprover && opts.ApproverSignKeyPath != "" {
		key, err := approve.LoadPrivateKey(opts.ApproverSignKeyPath)
		if err != nil {
			return nil, fmt.Errorf("soc: approver sign key: %w", err)
		}
		m.signKey = key
	}
	return m, nil
}

// requiredApprovers is 2 for four-eyes tools or high risk, else 1.
func (m *approvalManager) requiredApprovers(req gateway.ApprovalRequest) int {
	if _, ok := m.fourEyesTools[req.Tool]; ok {
		return 2
	}
	if req.RiskMilli >= m.fourEyesMinRisk {
		return 2
	}
	return 1
}

// enqueue adds a pending item and broadcasts the new pending list over SSE.
func (m *approvalManager) enqueue(req gateway.ApprovalRequest) (*pendingApproval, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.pending[req.DecisionID]; ok {
		return nil, errApprovalDuplicate
	}
	if len(m.pending) >= maxPendingApprovals {
		return nil, errApprovalQueueFull
	}
	deadline := req.ExpiresAt
	if deadline.IsZero() {
		deadline = time.Now().Add(defaultApprovalTTL)
	}
	item := &pendingApproval{
		req:       req,
		required:  m.requiredApprovers(req),
		createdAt: time.Now(),
		deadline:  deadline,
		done:      make(chan struct{}),
	}
	m.pending[req.DecisionID] = item
	m.order = append(m.order, req.DecisionID)
	m.broadcastLocked()
	return item, nil
}

// decide records one approver's decision. It returns the HTTP status and response body.
func (m *approvalManager) decide(decisionID string, dr decideRequest) (int, any) {
	m.mu.Lock()
	defer m.mu.Unlock()
	item, ok := m.pending[decisionID]
	if !ok {
		return http.StatusNotFound, map[string]string{"error": "no pending approval with that decision_id"}
	}
	if !dr.Approved {
		ans := gateway.ApprovalAnswer{
			Approved:   false,
			ApproverID: dr.ApproverID,
			Reason:     orDefault(dr.Reason, "denied by approver"),
		}
		ans.Receipt = m.signReceiptLocked(item, false, dr.ApproverID)
		m.resolveLocked(decisionID, item, ans, "denied")
		return http.StatusOK, ans
	}
	if slices.Contains(item.approvals, dr.ApproverID) {
		return http.StatusConflict, map[string]any{
			"error":     "approver already recorded for this decision",
			"approvals": append([]string{}, item.approvals...),
		}
	}
	item.approvals = append(item.approvals, dr.ApproverID)
	if len(item.approvals) < item.required {
		m.broadcastLocked()
		return http.StatusAccepted, map[string]any{
			"status":    "awaiting_second_approver",
			"approvals": append([]string{}, item.approvals...),
		}
	}
	combined := strings.Join(item.approvals, "+")
	ans := gateway.ApprovalAnswer{
		Approved:   true,
		ApproverID: combined,
		Reason:     orDefault(dr.Reason, "approved by "+combined),
	}
	ans.Receipt = m.signReceiptLocked(item, true, combined)
	m.resolveLocked(decisionID, item, ans, "approved")
	return http.StatusOK, ans
}

// expire resolves a still-pending item as expired (deadline reached or caller gone).
func (m *approvalManager) expire(decisionID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	item, ok := m.pending[decisionID]
	if !ok {
		return
	}
	ans := gateway.ApprovalAnswer{Approved: false, Reason: "approval deadline exceeded"}
	m.resolveLocked(decisionID, item, ans, "expired")
}

// resolveLocked finalizes an item: stores the answer, closes done, moves it to recent,
// and broadcasts. Caller holds m.mu.
func (m *approvalManager) resolveLocked(decisionID string, item *pendingApproval, ans gateway.ApprovalAnswer, status string) {
	item.answer = ans
	delete(m.pending, decisionID)
	for i, id := range m.order {
		if id == decisionID {
			m.order = slices.Delete(m.order, i, i+1)
			break
		}
	}
	v := item.view(status)
	v.ApproverID = ans.ApproverID
	v.Reason = ans.Reason
	v.ResolvedAt = time.Now().UTC().Format(time.RFC3339)
	m.recent = append([]approvalView{v}, m.recent...) // newest first
	if len(m.recent) > maxRecentApprovals {
		m.recent = m.recent[:maxRecentApprovals]
	}
	close(item.done)
	m.broadcastLocked()
}

// signReceiptLocked builds and signs an Ed25519 receipt when a key is configured and an
// approver id is known (verifyReceipt rejects empty approver ids). Caller holds m.mu.
func (m *approvalManager) signReceiptLocked(item *pendingApproval, approved bool, approverID string) *gateway.ApprovalReceipt {
	if len(m.signKey) != ed25519.PrivateKeySize || approverID == "" {
		return nil
	}
	rec := gateway.ApprovalReceipt{
		DecisionID:   item.req.DecisionID,
		Nonce:        item.req.Nonce,
		AgentID:      item.req.AgentID,
		Tool:         item.req.Tool,
		ArgsSHA256:   item.req.ArgsSHA256,
		PolicyDigest: item.req.PolicyDigest,
		Approved:     approved,
		ApproverID:   approverID,
		ExpiresAt:    item.deadline.UTC().Format(time.RFC3339Nano),
	}
	signed := approve.SignReceipt(m.signKey, m.keyID, rec)
	return &signed
}

func (m *approvalManager) snapshot() approvalsPendingResponse {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.snapshotLocked()
}

func (m *approvalManager) snapshotLocked() approvalsPendingResponse {
	out := approvalsPendingResponse{
		Enabled: m.enabled,
		Pending: []approvalView{},
		Recent:  []approvalView{},
	}
	for _, id := range m.order {
		if item, ok := m.pending[id]; ok {
			out.Pending = append(out.Pending, item.view("pending"))
		}
	}
	out.Recent = append(out.Recent, m.recent...)
	return out
}

// broadcastLocked pushes the current pending/recent JSON to SSE subscribers without
// blocking. Caller holds m.mu.
func (m *approvalManager) broadcastLocked() {
	payload, err := json.Marshal(m.snapshotLocked())
	if err != nil {
		return
	}
	for ch := range m.subs {
		select {
		case ch <- payload:
		default:
		}
	}
}

func (m *approvalManager) subscribe() chan []byte {
	ch := make(chan []byte, approvalsSSEBuffer)
	m.mu.Lock()
	m.subs[ch] = struct{}{}
	m.mu.Unlock()
	return ch
}

func (m *approvalManager) unsubscribe(ch chan []byte) {
	m.mu.Lock()
	delete(m.subs, ch)
	m.mu.Unlock()
	close(ch)
}

func orDefault(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}

func writeJSONStatus(w http.ResponseWriter, code int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(value)
}

// handleApprove queues a step-up request and blocks until an approver decides, the
// deadline passes, or the caller goes away. Registered as POST /api/approve.
func (s *Server) handleApprove(w http.ResponseWriter, r *http.Request) {
	if !s.approvals.enabled {
		writeJSONStatus(w, http.StatusServiceUnavailable, map[string]string{
			"error": "approver console disabled (start zt-soc with --enable-approver)",
		})
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, approvalBodyLimit))
	if err != nil {
		http.Error(w, "read body", http.StatusBadRequest)
		return
	}
	var req gateway.ApprovalRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "invalid approval request JSON", http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(req.DecisionID) == "" {
		http.Error(w, "decision_id is required", http.StatusBadRequest)
		return
	}
	item, err := s.approvals.enqueue(req)
	if err != nil {
		if errors.Is(err, errApprovalDuplicate) {
			writeJSONStatus(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		writeJSONStatus(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
		return
	}
	timer := time.NewTimer(time.Until(item.deadline))
	defer timer.Stop()
	select {
	case <-item.done:
		writeJSON(w, item.answer)
	case <-timer.C:
		s.approvals.expire(req.DecisionID) // idempotent; closes done if still pending
		<-item.done
		writeJSON(w, item.answer)
	case <-r.Context().Done():
		s.approvals.expire(req.DecisionID)
	}
}

// handleApprovalsPending serves GET /api/approvals/pending.
func (s *Server) handleApprovalsPending(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, s.approvals.snapshot())
}

// handleApprovalDecide serves POST /api/approvals/{decision_id}/decide.
func (s *Server) handleApprovalDecide(w http.ResponseWriter, r *http.Request) {
	if !s.approvals.enabled {
		writeJSONStatus(w, http.StatusServiceUnavailable, map[string]string{
			"error": "approver console disabled (start zt-soc with --enable-approver)",
		})
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, approvalBodyLimit))
	if err != nil {
		http.Error(w, "read body", http.StatusBadRequest)
		return
	}
	var dr decideRequest
	if err := json.Unmarshal(body, &dr); err != nil {
		http.Error(w, "invalid decide request JSON", http.StatusBadRequest)
		return
	}
	dr.ApproverID = actorID(r, dr.ApproverID)
	if strings.TrimSpace(dr.ApproverID) == "" {
		http.Error(w, "approver_id is required", http.StatusBadRequest)
		return
	}
	code, resp := s.approvals.decide(r.PathValue("decision_id"), dr)
	writeJSONStatus(w, code, resp)
}
