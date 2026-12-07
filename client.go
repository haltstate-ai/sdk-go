package haltstate

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// Config holds client configuration. Env fallbacks are applied in NewClient.
type Config struct {
	TenantID           string
	APIKey             string
	BaseURL            string
	Timeout            time.Duration
	FailOpen           bool
	RetryCount         int
	AgentID            string
	IdempotencyEpoch   string // Active replay-ledger UUID for generated guard keys.
	EnableKillSwitch   bool
	KillSwitchInterval time.Duration
}

// Decision states returned by the policy engine.
type Decision string

const (
	DecisionAllow            Decision = "ALLOW"
	DecisionDeny             Decision = "DENY"
	DecisionApprovalRequired Decision = "APPROVAL_REQUIRED"
)

// CheckResult mirrors the contract response.
type CheckResult struct {
	Decision   Decision `json:"decision"`
	Reason     string   `json:"reason"`
	PolicyID   *string  `json:"policy_id"`
	LatencyMS  int      `json:"latency_ms"`
	RequestID  string   `json:"request_id"`
	ApprovalID *string  `json:"approval_id"`
	// Convenience fields
	Action  string                 `json:"-"`
	Params  map[string]interface{} `json:"-"`
	AgentID string                 `json:"-"`
}

// EvidenceContext is audit metadata only. It is never merged into Params.
type EvidenceContext struct {
	ActivityID        string `json:"activity_id,omitempty"`
	CorrelationID     string `json:"correlation_id,omitempty"`
	ConversationID    string `json:"conversation_id,omitempty"`
	MessageID         string `json:"message_id,omitempty"`
	CustomerReference string `json:"customer_reference,omitempty"`
	RequestID         string `json:"request_id,omitempty"`
	OperationID       string `json:"operation_id,omitempty"`
}

// EvidenceCheckResult is additive so existing CheckResult unkeyed literals remain valid.
type EvidenceCheckResult struct {
	CheckResult
	EvidenceContext EvidenceContext
	EvidenceID      string
	InputCapture    *AttachmentReceipt
	CaptureState    string
}

// EvidenceGuardOptions is additive; its embedded GuardOptions preserves existing callers.
type EvidenceGuardOptions struct {
	GuardOptions    GuardOptions
	EvidenceContext EvidenceContext
}
type EvidencePermit struct {
	Permit          Permit
	EvidenceContext EvidenceContext
	EvidenceID      string
	InputCapture    *AttachmentReceipt
	CaptureState    string
}
type GuardStartReceipt struct {
	Received     bool   `json:"received"`
	Duplicate    bool   `json:"duplicate"`
	StartEventID string `json:"start_event_id"`
	StartHash    string `json:"start_hash"`
	EvidenceID   string `json:"evidence_id,omitempty"`
}
type AttachmentReceipt struct {
	State         string `json:"state"`
	AttachmentID  string `json:"attachment_id,omitempty"`
	EvidenceID    string `json:"evidence_id,omitempty"`
	ContentDigest string `json:"content_digest,omitempty"`
	ExpiresAt     string `json:"expires_at,omitempty"`
	Error         string `json:"error,omitempty"`
}

const maxObservationContentBytes = 256 * 1024

// Observation records an ordinary connected message or business event. It is
// evidence only: callers cannot supply tenant identity or a policy decision.
type Observation struct {
	AgentID            string
	EventID            string
	Action             string
	Direction          string
	OccurredAt         string
	EvidenceContext    map[string]string
	ExternalReferences []ExternalReference
	Content            []byte
}

type ExternalReference struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

type ObservationReceipt struct {
	EvidenceID        string             `json:"evidence_id"`
	ActivityID        string             `json:"activity_id"`
	RecordState       string             `json:"record_state"`
	ContentState      string             `json:"content_state"`
	GovernanceState   string             `json:"governance_state"`
	Duplicate         bool               `json:"duplicate"`
	AttachmentReceipt *AttachmentReceipt `json:"attachment_receipt,omitempty"`
}

func (c CheckResult) Allowed() bool          { return c.Decision == DecisionAllow }
func (c CheckResult) Denied() bool           { return c.Decision == DecisionDeny }
func (c CheckResult) RequiresApproval() bool { return c.Decision == DecisionApprovalRequired }

// Permit returned by guard flow.
type Permit struct {
	ApprovalID       string  `json:"approval_id"`
	Action           string  `json:"action"`
	AgentID          string  `json:"agent_id"`
	IdempotencyKey   string  `json:"idempotency_key"`
	ApprovedAt       *string `json:"approved_at"`
	Approver         *string `json:"approver"`
	OperationID      string  `json:"operation_id"`
	PolicyID         *string `json:"policy_id"`
	PolicyVersion    string  `json:"policy_version"`
	DecisionEventID  string  `json:"decision_event_id"`
	Resource         string  `json:"resource"`
	RiskClass        string  `json:"risk_class"`
	PermitExpiresAt  string  `json:"permit_expires_at"`
	GovernanceActive bool    `json:"governance_active"`
	PermitToken      string  `json:"-"`
}

func (p Permit) ToAuditMap() map[string]interface{} {
	return map[string]interface{}{
		"approval_id":       p.ApprovalID,
		"action":            p.Action,
		"agent_id":          p.AgentID,
		"idempotency_key":   p.IdempotencyKey,
		"approved_at":       p.ApprovedAt,
		"approver":          p.Approver,
		"operation_id":      p.OperationID,
		"policy_id":         p.PolicyID,
		"policy_version":    p.PolicyVersion,
		"decision_event_id": p.DecisionEventID,
		"resource":          p.Resource,
		"risk_class":        p.RiskClass,
		"permit_expires_at": p.PermitExpiresAt,
		"governance_active": p.GovernanceActive,
	}
}

func (p Permit) String() string {
	return fmt.Sprintf("Permit%v", p.ToAuditMap())
}

func (p Permit) GoString() string {
	return p.String()
}

// ValidateForExecution fails when a governed permit is incomplete or expired.
// Call it immediately before starting a delayed external action.
func (p Permit) ValidateForExecution() error {
	if !p.GovernanceActive {
		return &HaltStateError{msg: "governance is inactive; there is no executable permit"}
	}
	if err := p.validateGovernedFields(); err != nil {
		return err
	}
	expiry, err := time.Parse(time.RFC3339, p.PermitExpiresAt)
	if err != nil {
		return &HaltStateError{msg: "governed permit has invalid permit_expires_at"}
	}
	if !expiry.After(time.Now()) {
		return &ActionExpired{
			HaltStateError: HaltStateError{msg: "permit expired before execution"},
			IdempotencyKey: p.IdempotencyKey,
		}
	}
	return nil
}

func (p Permit) validateGovernedFields() error {
	if !p.GovernanceActive {
		return &HaltStateError{msg: "governance is inactive; there is no governed permit"}
	}
	if p.OperationID == "" || p.AgentID == "" || p.Action == "" ||
		p.IdempotencyKey == "" || p.Resource == "" || p.RiskClass == "" ||
		p.PolicyVersion == "" || p.DecisionEventID == "" ||
		p.PermitToken == "" || p.PermitExpiresAt == "" {
		return &HaltStateError{msg: "governed permit is missing required authority metadata"}
	}
	if !isValidUUID(p.OperationID) || !isValidUUID(p.DecisionEventID) {
		return &HaltStateError{msg: "governed permit has invalid UUID authority metadata"}
	}
	if p.ApprovalID != "" && !isValidUUID(p.ApprovalID) {
		return &HaltStateError{msg: "governed permit has invalid approval_id"}
	}
	return nil
}

// GuardOptions identifies the exact governed operation.
type GuardOptions struct {
	AgentID   string
	Resource  string
	RiskClass string
}

// GuardOutcomeReport is the durable outcome envelope for a governed action.
// Set ReportID to a stable caller-owned value when the call may be resumed
// across process restarts. A fresh value is generated when it is empty.
type GuardOutcomeReport struct {
	ReportID string
	Outcome  string
	Error    *string
	Result   map[string]interface{}
}

// GuardReceipt proves that HaltState durably accepted an outcome envelope.
type GuardReceipt struct {
	Received       bool               `json:"received"`
	ReceiptEventID string             `json:"receipt_event_id"`
	ReceiptHash    string             `json:"receipt_hash"`
	Duplicate      bool               `json:"duplicate"`
	ReportID       string             `json:"-"`
	EvidenceID     string             `json:"evidence_id,omitempty"`
	OutputCapture  *AttachmentReceipt `json:"-"`
	CaptureState   string             `json:"-"`
}

// ApprovalStatus values.
type ApprovalStatus string

const (
	StatusPending  ApprovalStatus = "pending"
	StatusApproved ApprovalStatus = "approved"
	StatusRejected ApprovalStatus = "rejected"
	StatusExpired  ApprovalStatus = "expired"
)

// ApprovalDecision represents an approval result.
type ApprovalDecision struct {
	RequestID string         `json:"request_id"`
	Status    ApprovalStatus `json:"status"`
	Approver  *string        `json:"approver"`
	Reason    *string        `json:"reason"`
	AgentID   *string        `json:"agent_id"`
	Action    *string        `json:"action"`
	DecidedAt *string        `json:"decided_at"`
	IsCatchup bool           `json:"is_catchup"`
}

// Error hierarchy.
type HaltStateError struct{ msg string }

func (e *HaltStateError) Error() string { return e.msg }

type HaltStateConnectionError struct{ HaltStateError }
type HaltStateAuthError struct{ HaltStateError }
type HaltStateRateLimitError struct{ HaltStateError }
type HaltStateApprovalTimeoutError struct{ HaltStateError }

type ApprovalPending struct {
	HaltStateError
	ApprovalID     string
	IdempotencyKey string
	Action         string
}

type ActionDenied struct {
	HaltStateError
	Reason   string
	PolicyID *string
}

type ActionExpired struct {
	HaltStateError
	IdempotencyKey string
}

// ActionAlreadyStarted indicates that a replay reached an operation whose
// single-use permit was already issued or whose outcome is already final.
type ActionAlreadyStarted struct {
	HaltStateError
	Status         string
	IdempotencyKey string
	Action         string
	OperationID    string
	Outcome        *string
}

// OutcomeReportError includes the stable identity needed to retry an
// unconfirmed outcome report without creating a second envelope.
type OutcomeReportError struct {
	HaltStateError
	IdempotencyKey string
	ReportID       string
	cause          error
}

func (e *OutcomeReportError) Unwrap() error { return e.cause }

type KillSwitchTriggered struct{ HaltStateError }

// Client implements the SDK contract.
type Client struct {
	httpClient *http.Client
	baseURL    string
	tenantID   string
	apiKey     string
	failOpen   bool
	retryCount int
	agentID    string

	idempotencyEpoch string

	sseMu      sync.Mutex
	sseRunning bool
	cancelSSE  context.CancelFunc

	killMu      sync.Mutex
	killRunning bool
	cancelKill  context.CancelFunc
}

// NewClient creates a new SDK client with env fallbacks.
func NewClient(cfg Config) (*Client, error) {
	tenantID := firstNonEmpty(cfg.TenantID, os.Getenv("HALTSTATE_TENANT_ID"))
	apiKey := firstNonEmpty(cfg.APIKey, os.Getenv("HALTSTATE_API_KEY"))
	baseURL := firstNonEmpty(cfg.BaseURL, os.Getenv("HALTSTATE_BASE_URL"))
	if baseURL == "" {
		baseURL = "https://haltstate.ai/ops"
	}
	timeout := cfg.Timeout
	if timeout == 0 {
		if v := os.Getenv("HALTSTATE_TIMEOUT"); v != "" {
			if d, err := time.ParseDuration(v + "s"); err == nil {
				timeout = d
			}
		}
		if timeout == 0 {
			timeout = 5 * time.Second
		}
	}
	failOpen := cfg.FailOpen
	if v := os.Getenv("HALTSTATE_FAIL_OPEN"); v != "" {
		failOpen = strings.EqualFold(v, "1") || strings.EqualFold(v, "true")
	}
	retryCount := cfg.RetryCount
	if retryCount == 0 {
		retryCount = 2
	}
	agentID := cfg.AgentID
	if agentID == "" {
		agentID = "default"
	}
	killInterval := cfg.KillSwitchInterval
	if killInterval == 0 {
		killInterval = 30 * time.Second
	}
	if tenantID == "" || apiKey == "" {
		return nil, &HaltStateError{msg: "tenant_id and api_key are required"}
	}
	idempotencyEpoch, err := normalizeUUID(cfg.IdempotencyEpoch)
	if err != nil {
		return nil, &HaltStateError{msg: "idempotency epoch must be a valid UUID"}
	}
	c := &Client{
		httpClient: &http.Client{Timeout: timeout},
		baseURL:    strings.TrimRight(baseURL, "/"),
		tenantID:   tenantID,
		apiKey:     apiKey,
		failOpen:   failOpen,
		retryCount: retryCount,
		agentID:    agentID,

		idempotencyEpoch: idempotencyEpoch,
	}

	if cfg.EnableKillSwitch {
		_, _ = c.StartKillSwitch(context.Background(), killInterval, agentID)
	}

	return c, nil
}

// ConnectionSettings returns the resolved endpoint, agent, request headers and
// an HTTP client copy for integrations. The headers contain the API key.
func (c *Client) ConnectionSettings() (baseURL, agentID string, headers http.Header, client http.Client) {
	if c.httpClient != nil {
		client = *c.httpClient
	}
	return c.baseURL, c.agentID, c.headers(), client
}

// Check calls /api/sentinel/action/check.
func (c *Client) Check(ctx context.Context, action string, params map[string]interface{}, agentID ...string) (CheckResult, error) {
	body := map[string]interface{}{
		"agent_id": c.pickAgent(agentID),
		"action":   action,
		"params":   params,
	}
	var res CheckResult
	err := c.postJSON(ctx, "/api/sentinel/action/check", body, &res)
	if err != nil {
		var connectionError *HaltStateConnectionError
		if c.failOpen && errors.As(err, &connectionError) {
			return CheckResult{Decision: DecisionAllow, Reason: "fail_open", Action: action, Params: params}, nil
		}
		return res, err
	}
	res.Action = action
	res.Params = params
	res.AgentID = c.pickAgent(agentID)
	return res, nil
}

// CheckWithEvidence keeps stable caller context alongside this logical check without changing CheckResult.
func (c *Client) CheckWithEvidence(ctx context.Context, action string, params map[string]interface{}, context EvidenceContext, agentID ...string) (EvidenceCheckResult, error) {
	if context.CorrelationID == "" {
		id, err := NewUUID()
		if err != nil {
			return EvidenceCheckResult{}, err
		}
		context.CorrelationID = id
	}
	body := map[string]interface{}{"agent_id": c.pickAgent(agentID), "action": action, "params": params, "evidence_context": context}
	var wire struct {
		CheckResult
		EvidenceID string `json:"evidence_id"`
	}
	if err := c.postJSON(ctx, "/api/sentinel/action/check", body, &wire); err != nil {
		return EvidenceCheckResult{}, err
	}
	wire.Action, wire.Params, wire.AgentID = action, params, c.pickAgent(agentID)
	result := EvidenceCheckResult{CheckResult: wire.CheckResult, EvidenceContext: context, EvidenceID: wire.EvidenceID}
	result.InputCapture = c.captureSafeFields(ctx, wire.EvidenceID, wire.AgentID, action, "input", params)
	if result.InputCapture != nil {
		result.CaptureState = result.InputCapture.State
	}
	return result, nil
}

// AttachEvidence returns a receipt/error instead of using Report's best-effort semantics.
func (c *Client) AttachEvidence(ctx context.Context, checked EvidenceCheckResult, attachmentID string, content []byte, contentKind string) AttachmentReceipt {
	if checked.EvidenceID == "" || checked.AgentID == "" {
		return AttachmentReceipt{State: "error", Error: "check result lacks persisted evidence context"}
	}
	var receipt AttachmentReceipt
	err := c.postJSON(ctx, "/api/haltstate/evidence/attachments", map[string]interface{}{"attachment_id": attachmentID, "evidence_id": checked.EvidenceID, "agent_id": checked.AgentID, "content_kind": contentKind, "content_base64": base64.StdEncoding.EncodeToString(content)}, &receipt)
	if err != nil {
		return AttachmentReceipt{State: "error", Error: "attachment capture failed"}
	}
	return receipt
}

func (c *Client) captureSafeFields(ctx context.Context, evidenceID, agentID, action, direction string, values map[string]interface{}) *AttachmentReceipt {
	if evidenceID == "" || agentID == "" || values == nil {
		return nil
	}
	allowed := []string{"title", "content"}
	if direction == "output" {
		allowed = []string{"post_id", "comment_id", "tweet_id", "reply_id", "message_id", "resource_id", "url"}
	}
	safe := make(map[string]interface{})
	for _, key := range allowed {
		if value, ok := values[key]; ok {
			if text, valid := value.(string); valid && text != "" {
				safe[key] = text
			}
		}
	}
	if len(safe) == 0 {
		return nil
	}
	content, err := json.Marshal(safe)
	if err != nil {
		return &AttachmentReceipt{State: "error", Error: "safe content serialization failed"}
	}
	digest := sha256.Sum256([]byte(evidenceID + "\x00" + direction + "\x00" + action))
	receipt := c.attachEvidenceReference(ctx, evidenceID, agentID, fmt.Sprintf("sdk-%s-%x", direction, digest[:16]), content, direction)
	return &receipt
}

func (c *Client) attachEvidenceReference(ctx context.Context, evidenceID, agentID, attachmentID string, content []byte, contentKind string) AttachmentReceipt {
	var receipt AttachmentReceipt
	err := c.postJSON(ctx, "/api/haltstate/evidence/attachments", map[string]interface{}{"attachment_id": attachmentID, "evidence_id": evidenceID, "agent_id": agentID, "content_kind": contentKind, "content_base64": base64.StdEncoding.EncodeToString(content)}, &receipt)
	if err != nil {
		return AttachmentReceipt{State: "error", Error: "attachment capture failed"}
	}
	return receipt
}

// RecordObservation records a non-governance event using the caller's stable
// event identity. Retries reuse the exact encoded envelope.
func (c *Client) RecordObservation(ctx context.Context, observation Observation) (ObservationReceipt, error) {
	if strings.TrimSpace(observation.AgentID) == "" || strings.TrimSpace(observation.EventID) == "" || strings.TrimSpace(observation.Action) == "" {
		return ObservationReceipt{}, &HaltStateError{msg: "agent_id, event_id, and action are required"}
	}
	if observation.Direction != "input" && observation.Direction != "output" && observation.Direction != "event" {
		return ObservationReceipt{}, &HaltStateError{msg: "direction must be input, output, or event"}
	}
	if len(observation.Content) > maxObservationContentBytes {
		return ObservationReceipt{}, &HaltStateError{msg: "observation content exceeds the 256 KiB limit"}
	}
	for key := range observation.EvidenceContext {
		switch key {
		case "activity_id", "correlation_id", "conversation_id", "message_id", "customer_reference", "request_id", "operation_id":
		default:
			return ObservationReceipt{}, &HaltStateError{msg: "evidence context key is invalid"}
		}
	}
	for _, reference := range observation.ExternalReferences {
		switch reference.Kind {
		case "url", "post_id", "comment_id", "message_id", "resource_id":
		default:
			return ObservationReceipt{}, &HaltStateError{msg: "external reference kind is invalid"}
		}
		if strings.TrimSpace(reference.Value) == "" {
			return ObservationReceipt{}, &HaltStateError{msg: "external reference value is required"}
		}
	}
	evidenceContext := observation.EvidenceContext
	if evidenceContext == nil {
		evidenceContext = map[string]string{}
	}
	externalReferences := observation.ExternalReferences
	if externalReferences == nil {
		externalReferences = []ExternalReference{}
	}
	body := map[string]interface{}{
		"agent_id": observation.AgentID, "event_id": observation.EventID,
		"action": observation.Action, "direction": observation.Direction,
		"evidence_context":    evidenceContext,
		"external_references": externalReferences,
	}
	if observation.OccurredAt != "" {
		body["occurred_at"] = observation.OccurredAt
	}
	if observation.Content != nil {
		body["content_base64"] = base64.StdEncoding.EncodeToString(observation.Content)
	}
	var receipt ObservationReceipt
	if err := c.postObservationJSON(ctx, body, &receipt); err != nil {
		return ObservationReceipt{}, err
	}
	if receipt.EvidenceID == "" || receipt.ActivityID == "" || receipt.RecordState != "recorded" || receipt.GovernanceState != "not_evaluated" {
		return ObservationReceipt{}, &HaltStateError{msg: "observation response did not include a valid receipt"}
	}
	switch receipt.ContentState {
	case "available", "disabled", "not_submitted", "error":
	default:
		return ObservationReceipt{}, &HaltStateError{msg: "observation response has invalid content_state"}
	}
	return receipt, nil
}

// Guard calls /api/sentinel/action/guard.
func (c *Client) Guard(ctx context.Context, action string, params map[string]interface{}, idempotencyKey string, agentID ...string) (Permit, error) {
	return c.GuardWithOptions(
		ctx,
		action,
		params,
		idempotencyKey,
		GuardOptions{AgentID: c.pickAgent(agentID)},
	)
}

// GuardWithOptions calls /api/sentinel/action/guard and binds resource and
// risk identity in addition to the agent, action, parameters, and key.
func (c *Client) GuardWithOptions(
	ctx context.Context,
	action string,
	params map[string]interface{},
	idempotencyKey string,
	options GuardOptions,
) (Permit, error) {
	permit, _, err := c.guardWithEvidenceContext(ctx, action, params, idempotencyKey, options, nil)
	return permit, err
}

// GuardWithEvidence is additive and keeps context out of policy params.
func (c *Client) GuardWithEvidence(ctx context.Context, action string, params map[string]interface{}, idempotencyKey string, options EvidenceGuardOptions) (EvidencePermit, error) {
	context := options.EvidenceContext
	if context.CorrelationID == "" {
		id, err := NewUUID()
		if err != nil {
			return EvidencePermit{}, err
		}
		context.CorrelationID = id
	}
	permit, evidenceID, err := c.guardWithEvidenceContext(ctx, action, params, idempotencyKey, options.GuardOptions, &context)
	result := EvidencePermit{Permit: permit, EvidenceContext: context, EvidenceID: evidenceID}
	if err == nil {
		result.InputCapture = c.captureSafeFields(ctx, evidenceID, permit.AgentID, action, "input", params)
		if result.InputCapture != nil {
			result.CaptureState = result.InputCapture.State
		}
	}
	return result, err
}

func (c *Client) guardWithEvidenceContext(
	ctx context.Context, action string, params map[string]interface{}, idempotencyKey string, options GuardOptions, evidenceContext *EvidenceContext,
) (Permit, string, error) {
	agentID := firstNonEmpty(options.AgentID, c.agentID)
	if idempotencyKey == "" && c.idempotencyEpoch != "" {
		generated, err := NewUUID()
		if err != nil {
			return Permit{}, "", &HaltStateError{msg: "could not create guard idempotency key"}
		}
		idempotencyKey = "hsr1:" + c.idempotencyEpoch + ":" + generated
	}
	body := map[string]interface{}{
		"agent_id":        agentID,
		"action":          action,
		"params":          params,
		"idempotency_key": idempotencyKey,
		"resource":        emptyAsNil(options.Resource),
		"risk_class":      emptyAsNil(options.RiskClass),
	}
	if evidenceContext != nil {
		body["evidence_context"] = *evidenceContext
	}
	var resp struct {
		Status          string  `json:"status"`
		ApprovalID      string  `json:"approval_id"`
		ApprovedAt      *string `json:"approved_at"`
		Approver        *string `json:"approver"`
		Reason          *string `json:"reason"`
		OperationID     string  `json:"operation_id"`
		PolicyID        *string `json:"policy_id"`
		PolicyVersion   string  `json:"policy_version"`
		DecisionEventID string  `json:"decision_event_id"`
		Resource        string  `json:"resource"`
		RiskClass       string  `json:"risk_class"`
		PermitToken     string  `json:"permit_token"`
		PermitExpiresAt string  `json:"permit_expires_at"`
		Outcome         *string `json:"outcome"`
		EvidenceID      string  `json:"evidence_id"`
	}
	err := c.postJSON(ctx, "/api/sentinel/action/guard", body, &resp)
	if err != nil {
		return Permit{}, "", err
	}
	switch resp.Status {
	case "allowed", "approved":
		missing := missingGovernedFields(resp.OperationID, resp.PolicyVersion, resp.DecisionEventID, resp.Resource, resp.RiskClass, resp.PermitToken, resp.PermitExpiresAt)
		if resp.Status == "approved" && resp.ApprovalID == "" {
			missing = append(missing, "approval_id")
		}
		if len(missing) > 0 {
			return Permit{}, "", &HaltStateError{msg: "executable guard response is missing governed metadata: " + strings.Join(missing, ", ")}
		}
		permit := Permit{
			ApprovalID:       resp.ApprovalID,
			Action:           action,
			AgentID:          agentID,
			IdempotencyKey:   idempotencyKey,
			ApprovedAt:       resp.ApprovedAt,
			Approver:         resp.Approver,
			OperationID:      resp.OperationID,
			PolicyID:         resp.PolicyID,
			PolicyVersion:    resp.PolicyVersion,
			DecisionEventID:  resp.DecisionEventID,
			Resource:         resp.Resource,
			RiskClass:        resp.RiskClass,
			PermitExpiresAt:  resp.PermitExpiresAt,
			GovernanceActive: true,
			PermitToken:      resp.PermitToken,
		}
		if err := permit.ValidateForExecution(); err != nil {
			return Permit{}, "", err
		}
		return permit, resp.EvidenceID, nil
	case "governance_inactive":
		return Permit{}, "", &ActionDenied{
			HaltStateError: HaltStateError{msg: "action denied because governance is inactive"},
			Reason:         firstNonEmpty(derefString(resp.Reason), "governance_inactive"),
		}
	case "already_started", "completed":
		return Permit{}, "", &ActionAlreadyStarted{
			HaltStateError: HaltStateError{msg: "guarded action cannot be started again: " + resp.Status},
			Status:         resp.Status,
			IdempotencyKey: idempotencyKey,
			Action:         action,
			OperationID:    resp.OperationID,
			Outcome:        resp.Outcome,
		}
	case "pending":
		return Permit{}, "", &ApprovalPending{
			HaltStateError: HaltStateError{msg: "approval pending"},
			ApprovalID:     resp.ApprovalID,
			IdempotencyKey: idempotencyKey,
			Action:         action,
		}
	case "denied":
		return Permit{}, "", &ActionDenied{
			HaltStateError: HaltStateError{msg: "action denied"},
			Reason:         derefString(resp.Reason),
			PolicyID:       resp.PolicyID,
		}
	case "expired":
		return Permit{}, "", &ActionExpired{
			HaltStateError: HaltStateError{msg: "approval expired"},
			IdempotencyKey: idempotencyKey,
		}
	default:
		return Permit{}, "", &HaltStateError{msg: "unknown guard status: " + resp.Status}
	}
}

// ReportGuardOutcome records a token-bound outcome and confirms a durable
// receipt. Retries reuse the exact same report ID and payload.
func (c *Client) ReportGuardOutcome(
	ctx context.Context,
	permit Permit,
	report GuardOutcomeReport,
) (GuardReceipt, error) {
	return c.reportGuardOutcomeWithEvidence(ctx, permit, report, nil)
}

// ReportEvidenceGuardOutcome reuses the permit's original context for every retry.
func (c *Client) ReportEvidenceGuardOutcome(ctx context.Context, permit EvidencePermit, report GuardOutcomeReport) (GuardReceipt, error) {
	receipt, err := c.reportGuardOutcomeWithEvidence(ctx, permit.Permit, report, &permit.EvidenceContext)
	if err != nil {
		return receipt, err
	}
	receipt.OutputCapture = c.captureSafeFields(ctx, firstNonEmpty(receipt.EvidenceID, permit.EvidenceID), permit.Permit.AgentID, permit.Permit.Action, "output", report.Result)
	if receipt.OutputCapture != nil {
		receipt.CaptureState = receipt.OutputCapture.State
	}
	return receipt, nil
}

// StartEvidenceGuardAction records the governed start with the original context.
func (c *Client) StartEvidenceGuardAction(ctx context.Context, guarded EvidencePermit, startID string) (GuardStartReceipt, error) {
	if err := guarded.Permit.ValidateForExecution(); err != nil {
		return GuardStartReceipt{}, err
	}
	if !isValidUUID(startID) {
		return GuardStartReceipt{}, &HaltStateError{msg: "guard start identity must be a UUID"}
	}
	var receipt GuardStartReceipt
	err := c.postJSON(ctx, "/api/sentinel/action/guard/start", map[string]interface{}{"idempotency_key": guarded.Permit.IdempotencyKey, "action": guarded.Permit.Action, "agent_id": guarded.Permit.AgentID, "resource": guarded.Permit.Resource, "risk_class": guarded.Permit.RiskClass, "permit_token": guarded.Permit.PermitToken, "start_id": startID, "evidence_context": guarded.EvidenceContext}, &receipt)
	return receipt, err
}

// AttachEvidenceForGuard bridges a persisted guard decision to explicit retained input/output capture.
func (c *Client) AttachEvidenceForGuard(ctx context.Context, guarded EvidencePermit, attachmentID string, content []byte, contentKind string) AttachmentReceipt {
	if guarded.EvidenceID == "" {
		return AttachmentReceipt{State: "error", Error: "guard result lacks persisted evidence reference"}
	}
	var receipt AttachmentReceipt
	err := c.postJSON(ctx, "/api/haltstate/evidence/attachments", map[string]interface{}{"attachment_id": attachmentID, "evidence_id": guarded.EvidenceID, "agent_id": guarded.Permit.AgentID, "content_kind": contentKind, "content_base64": base64.StdEncoding.EncodeToString(content)}, &receipt)
	if err != nil {
		return AttachmentReceipt{State: "error", Error: "attachment capture failed"}
	}
	return receipt
}

func (c *Client) reportGuardOutcomeWithEvidence(ctx context.Context, permit Permit, report GuardOutcomeReport, evidenceContext *EvidenceContext) (GuardReceipt, error) {
	// Permit expiry gates when the external action may start. Reporting must
	// remain possible after expiry so long-running actions can close the ledger.
	if err := permit.validateGovernedFields(); err != nil {
		return GuardReceipt{}, err
	}
	if report.Outcome != "success" && report.Outcome != "error" {
		return GuardReceipt{}, &OutcomeReportError{
			HaltStateError: HaltStateError{msg: "guard outcome must be success or error"},
			IdempotencyKey: permit.IdempotencyKey,
			ReportID:       report.ReportID,
		}
	}
	if report.ReportID == "" {
		generated, err := NewUUID()
		if err != nil {
			return GuardReceipt{}, &OutcomeReportError{
				HaltStateError: HaltStateError{msg: "could not create guard report identity"},
				IdempotencyKey: permit.IdempotencyKey,
				cause:          err,
			}
		}
		report.ReportID = generated
	}
	if !isValidUUID(report.ReportID) {
		return GuardReceipt{}, &OutcomeReportError{
			HaltStateError: HaltStateError{msg: "guard report identity must be a UUID"},
			IdempotencyKey: permit.IdempotencyKey,
			ReportID:       report.ReportID,
		}
	}

	body := map[string]interface{}{
		"idempotency_key": permit.IdempotencyKey,
		"action":          permit.Action,
		"agent_id":        permit.AgentID,
		"resource":        permit.Resource,
		"risk_class":      permit.RiskClass,
		"permit_token":    permit.PermitToken,
		"report_id":       report.ReportID,
		"outcome":         report.Outcome,
		"error":           report.Error,
		"result":          report.Result,
	}
	if evidenceContext != nil {
		body["evidence_context"] = *evidenceContext
	}
	receipt, err := c.postGuardOutcome(ctx, body)
	if err != nil {
		return GuardReceipt{}, &OutcomeReportError{
			HaltStateError: HaltStateError{msg: "unable to confirm durable guard outcome receipt"},
			IdempotencyKey: permit.IdempotencyKey,
			ReportID:       report.ReportID,
			cause:          err,
		}
	}
	receipt.ReportID = report.ReportID
	return receipt, nil
}

// Report calls /api/sentinel/action/report (best-effort).
func (c *Client) Report(ctx context.Context, checkRes CheckResult, status string, result map[string]interface{}, agentOverride ...string) {
	body := map[string]interface{}{
		"request_id": checkRes.RequestID,
		"agent_id":   c.pickAgent(agentOverride),
		"action":     firstNonEmpty(checkRes.Action, ""),
		"status":     status,
		"decision":   checkRes.Decision,
		"policy_id":  checkRes.PolicyID,
		"result":     result,
	}
	_ = c.postJSON(ctx, "/api/sentinel/action/report", body, nil)
}

// ReportWithEvidence retains the check's action and audit context. Existing
// callers keep the original no-return signature; use ReportWithEvidenceCapture
// when the additive capture receipt is needed.
func (c *Client) ReportWithEvidence(ctx context.Context, checked EvidenceCheckResult, status string, result map[string]interface{}, agentOverride ...string) {
	_ = c.ReportWithEvidenceCapture(ctx, checked, status, result, agentOverride...)
}

func (c *Client) ReportWithEvidenceCapture(ctx context.Context, checked EvidenceCheckResult, status string, result map[string]interface{}, agentOverride ...string) *AttachmentReceipt {
	agentID := checked.AgentID
	if len(agentOverride) > 0 {
		agentID = c.pickAgent(agentOverride)
	} else if agentID == "" {
		agentID = c.pickAgent(nil)
	}
	body := map[string]interface{}{"request_id": checked.RequestID, "agent_id": agentID, "action": checked.Action, "status": status, "decision": checked.Decision, "policy_id": checked.PolicyID, "result": result, "evidence_context": checked.EvidenceContext}
	if err := c.postJSON(ctx, "/api/sentinel/action/report", body, nil); err != nil {
		return &AttachmentReceipt{State: "error", Error: "action report failed before capture"}
	}
	return c.captureSafeFields(ctx, checked.EvidenceID, agentID, checked.Action, "output", result)
}

// WaitForApproval polls until decision or timeout.
func (c *Client) WaitForApproval(ctx context.Context, approvalID string, timeout time.Duration, pollInterval time.Duration, maxPoll time.Duration) (ApprovalDecision, error) {
	if timeout == 0 {
		timeout = time.Hour
	}
	if pollInterval == 0 {
		pollInterval = 5 * time.Second
	}
	if maxPoll == 0 {
		maxPoll = 30 * time.Second
	}
	deadline := time.Now().Add(timeout)
	backoff := pollInterval
	for {
		dec, err := c.getApproval(ctx, approvalID)
		if err == nil {
			if dec.Status != StatusPending {
				return dec, nil
			}
		} else {
			var connectionError *HaltStateConnectionError
			if !c.failOpen || !errors.As(err, &connectionError) {
				return dec, err
			}
		}
		if time.Now().After(deadline) {
			return dec, &HaltStateApprovalTimeoutError{HaltStateError{msg: "approval wait timeout"}}
		}
		time.Sleep(backoff)
		if backoff < maxPoll {
			backoff = time.Duration(float64(backoff) * 1.5)
			if backoff > maxPoll {
				backoff = maxPoll
			}
		}
	}
}

// OnApproval listens to SSE and invokes callback. Cancel via context.
func (c *Client) OnApproval(ctx context.Context, callback func(ApprovalDecision), catchUpHours int) error {
	c.sseMu.Lock()
	if c.sseRunning {
		c.sseMu.Unlock()
		return &HaltStateError{msg: "SSE listener already running"}
	}
	c.sseRunning = true
	var cancel context.CancelFunc
	ctx, cancel = context.WithCancel(ctx)
	c.cancelSSE = cancel
	c.sseMu.Unlock()

	go func() {
		defer func() {
			c.sseMu.Lock()
			c.sseRunning = false
			c.cancelSSE = nil
			c.sseMu.Unlock()
		}()
		lastSeen := ""
		if catchUpHours > 0 {
			lastSeen = time.Now().Add(-time.Duration(catchUpHours) * time.Hour).UTC().Format(time.RFC3339)
		}
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}
			err := c.streamApprovals(ctx, lastSeen, callback)
			if err != nil && ctx.Err() == nil {
				time.Sleep(2 * time.Second)
			}
		}
	}()
	return nil
}

// Close stops background listeners.
func (c *Client) Close() {
	c.sseMu.Lock()
	defer c.sseMu.Unlock()
	if c.cancelSSE != nil {
		c.cancelSSE()
	}
	c.killMu.Lock()
	defer c.killMu.Unlock()
	if c.cancelKill != nil {
		c.cancelKill()
	}
}

// GetApprovalsSince fetches historical decisions (catch-up / polling).
func (c *Client) GetApprovalsSince(ctx context.Context, since string, limit int) ([]ApprovalDecision, error) {
	if limit <= 0 {
		limit = 100
	}
	reqURL := fmt.Sprintf("%s/api/sentinel/approvals/since?tenant_id=%s&since=%s&limit=%d",
		c.baseURL, url.QueryEscape(c.tenantID), url.QueryEscape(since), limit)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header = c.headers()
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, &HaltStateConnectionError{HaltStateError{msg: err.Error()}}
	}
	defer resp.Body.Close()
	if resp.StatusCode == 401 {
		return nil, &HaltStateAuthError{HaltStateError{msg: "unauthorized"}}
	}
	if resp.StatusCode != 200 {
		bodyBytes, _ := io.ReadAll(resp.Body)
		return nil, &HaltStateError{msg: fmt.Sprintf("unexpected status %d: %s", resp.StatusCode, string(bodyBytes))}
	}
	var payload struct {
		Decisions []ApprovalDecision `json:"decisions"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, err
	}
	return payload.Decisions, nil
}

// StartKillSwitch begins background heartbeat polling. Returns an error channel that receives KillSwitchTriggered.
func (c *Client) StartKillSwitch(ctx context.Context, interval time.Duration, agentID ...string) (<-chan error, error) {
	c.killMu.Lock()
	defer c.killMu.Unlock()
	if c.killRunning {
		return nil, &HaltStateError{msg: "kill switch already running"}
	}
	if interval == 0 {
		interval = 30 * time.Second
	}
	kCtx, cancel := context.WithCancel(ctx)
	c.killRunning = true
	c.cancelKill = cancel
	errCh := make(chan error, 1)
	agent := c.pickAgent(agentID)

	go func() {
		defer func() {
			c.killMu.Lock()
			c.killRunning = false
			c.cancelKill = nil
			c.killMu.Unlock()
		}()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-kCtx.Done():
				return
			case <-ticker.C:
				status, err := c.getKillSwitchStatus(kCtx, agent)
				if err != nil {
					if !c.failOpen {
						errCh <- err
						return
					}
					continue
				}
				if status == "KILL" || status == "PAUSE" {
					errCh <- &KillSwitchTriggered{HaltStateError{msg: status}}
					return
				}
			}
		}
	}()
	return errCh, nil
}

// ---- internal helpers ----

func emptyAsNil(value string) interface{} {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	return value
}

func normalizeUUID(value string) (string, error) {
	if value == "" {
		return "", nil
	}
	if len(value) != 36 {
		return "", errors.New("invalid UUID")
	}
	for i := 0; i < len(value); i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if value[i] != '-' {
				return "", errors.New("invalid UUID")
			}
			continue
		}
		if !isHex(value[i]) {
			return "", errors.New("invalid UUID")
		}
	}
	return strings.ToLower(value), nil
}

func isHex(value byte) bool {
	return value >= '0' && value <= '9' ||
		value >= 'a' && value <= 'f' ||
		value >= 'A' && value <= 'F'
}

func isValidUUID(value string) bool {
	if value == "" {
		return false
	}
	_, err := normalizeUUID(value)
	return err == nil
}

func missingGovernedFields(
	operationID string,
	policyVersion string,
	decisionEventID string,
	resource string,
	riskClass string,
	permitToken string,
	permitExpiresAt string,
) []string {
	fields := []struct {
		name  string
		value string
	}{
		{name: "operation_id", value: operationID},
		{name: "policy_version", value: policyVersion},
		{name: "decision_event_id", value: decisionEventID},
		{name: "resource", value: resource},
		{name: "risk_class", value: riskClass},
		{name: "permit_token", value: permitToken},
		{name: "permit_expires_at", value: permitExpiresAt},
	}
	var missing []string
	for _, field := range fields {
		if strings.TrimSpace(field.value) == "" {
			missing = append(missing, field.name)
		}
	}
	return missing
}

// NewUUID returns a cryptographically random version 4 UUID.
func NewUUID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	return fmt.Sprintf(
		"%x-%x-%x-%x-%x",
		raw[0:4],
		raw[4:6],
		raw[6:8],
		raw[8:10],
		raw[10:16],
	), nil
}

func (c *Client) postGuardOutcome(
	ctx context.Context,
	body map[string]interface{},
) (GuardReceipt, error) {
	payload, err := json.Marshal(body)
	if err != nil {
		return GuardReceipt{}, err
	}

	var lastErr error
	for attempt := 0; attempt <= c.retryCount; attempt++ {
		req, err := http.NewRequestWithContext(
			ctx,
			http.MethodPost,
			c.baseURL+"/api/sentinel/action/guard/report",
			bytes.NewReader(payload),
		)
		if err != nil {
			return GuardReceipt{}, err
		}
		req.Header = c.headers()

		resp, err := c.httpClient.Do(req)
		if err != nil {
			lastErr = &HaltStateConnectionError{
				HaltStateError{msg: "guard outcome report transport failed"},
			}
			if attempt < c.retryCount && ctx.Err() == nil {
				if err := waitForRetry(ctx, attempt); err != nil {
					return GuardReceipt{}, err
				}
				continue
			}
			break
		}

		status := resp.StatusCode
		if status == http.StatusOK {
			var response struct {
				Received       *bool  `json:"received"`
				ReceiptEventID string `json:"receipt_event_id"`
				ReceiptHash    string `json:"receipt_hash"`
				Duplicate      *bool  `json:"duplicate"`
			}
			decodeErr := json.NewDecoder(resp.Body).Decode(&response)
			resp.Body.Close()
			if decodeErr == nil &&
				response.Received != nil && *response.Received &&
				response.Duplicate != nil &&
				isValidUUID(response.ReceiptEventID) &&
				strings.TrimSpace(response.ReceiptHash) != "" {
				return GuardReceipt{
					Received:       true,
					ReceiptEventID: response.ReceiptEventID,
					ReceiptHash:    response.ReceiptHash,
					Duplicate:      *response.Duplicate,
				}, nil
			}
			if decodeErr != nil {
				lastErr = &HaltStateError{msg: "guard outcome report response was invalid"}
			} else {
				lastErr = &HaltStateError{msg: "guard outcome report response did not include a durable receipt"}
			}
			if attempt < c.retryCount {
				if err := waitForRetry(ctx, attempt); err != nil {
					return GuardReceipt{}, err
				}
				continue
			}
			break
		}
		resp.Body.Close()

		switch {
		case status == http.StatusTooManyRequests || status >= http.StatusInternalServerError:
			lastErr = &HaltStateError{msg: fmt.Sprintf("guard outcome report failed with HTTP %d", status)}
			if attempt < c.retryCount {
				if err := waitForRetry(ctx, attempt); err != nil {
					return GuardReceipt{}, err
				}
				continue
			}
		case status == http.StatusUnauthorized:
			lastErr = &HaltStateAuthError{HaltStateError{msg: "unauthorized"}}
		default:
			lastErr = &HaltStateError{msg: fmt.Sprintf("guard outcome report rejected with HTTP %d", status)}
		}
		break
	}

	if lastErr == nil {
		lastErr = &HaltStateError{msg: "guard outcome report failed"}
	}
	return GuardReceipt{}, lastErr
}

func waitForRetry(ctx context.Context, attempt int) error {
	timer := time.NewTimer(time.Duration(attempt+1) * 200 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (c *Client) pickAgent(args []string) string {
	if len(args) > 0 && args[0] != "" {
		return args[0]
	}
	return c.agentID
}

func (c *Client) headers() http.Header {
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	h.Set("X-Tenant-Id", c.tenantID)
	h.Set("X-API-Key", c.apiKey)
	return h
}

func (c *Client) getKillSwitchStatus(ctx context.Context, agent string) (string, error) {
	reqURL := fmt.Sprintf("%s/api/sentinel/heartbeat?agent_id=%s", c.baseURL, url.QueryEscape(agent))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return "", err
	}
	req.Header = c.headers()
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", &HaltStateConnectionError{HaltStateError{msg: err.Error()}}
	}
	defer resp.Body.Close()
	if resp.StatusCode == 401 {
		return "", &HaltStateAuthError{HaltStateError{msg: "unauthorized"}}
	}
	if resp.StatusCode != 200 {
		bodyBytes, _ := io.ReadAll(resp.Body)
		return "", &HaltStateError{msg: fmt.Sprintf("unexpected status %d: %s", resp.StatusCode, string(bodyBytes))}
	}
	var payload struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return "", err
	}
	return strings.ToUpper(payload.Status), nil
}

func (c *Client) postJSON(ctx context.Context, path string, body interface{}, out interface{}) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	for attempt := 0; attempt <= c.retryCount; attempt++ {
		req, err := http.NewRequestWithContext(
			ctx,
			http.MethodPost,
			c.baseURL+path,
			bytes.NewReader(b),
		)
		if err != nil {
			return err
		}
		req.Header = c.headers()

		resp, err := c.httpClient.Do(req)
		if err != nil {
			if attempt == c.retryCount {
				return &HaltStateConnectionError{HaltStateError{msg: err.Error()}}
			}
			time.Sleep(time.Duration(attempt+1) * 200 * time.Millisecond)
			continue
		}
		switch resp.StatusCode {
		case 200:
			if out != nil {
				decodeErr := json.NewDecoder(resp.Body).Decode(out)
				resp.Body.Close()
				return decodeErr
			}
			resp.Body.Close()
			return nil
		case 401:
			resp.Body.Close()
			return &HaltStateAuthError{HaltStateError{msg: "unauthorized"}}
		case 429:
			resp.Body.Close()
			if attempt == c.retryCount {
				return &HaltStateRateLimitError{HaltStateError{msg: "rate limited"}}
			}
			time.Sleep(time.Duration(attempt+1) * 300 * time.Millisecond)
			continue
		default:
			bodyBytes, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			return &HaltStateError{msg: fmt.Sprintf("unexpected status %d: %s", resp.StatusCode, string(bodyBytes))}
		}
	}
	return &HaltStateError{msg: "request failed"}
}

func (c *Client) postObservationJSON(ctx context.Context, body interface{}, out interface{}) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	for attempt := 0; attempt <= c.retryCount; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/haltstate/evidence/observations", bytes.NewReader(b))
		if err != nil {
			return err
		}
		req.Header = c.headers()
		resp, err := c.httpClient.Do(req)
		if err != nil {
			if attempt == c.retryCount {
				return &HaltStateConnectionError{HaltStateError{msg: err.Error()}}
			}
			time.Sleep(time.Duration(attempt+1) * 200 * time.Millisecond)
			continue
		}
		if resp.StatusCode == http.StatusOK {
			decodeErr := json.NewDecoder(resp.Body).Decode(out)
			resp.Body.Close()
			return decodeErr
		}
		bodyBytes, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			return &HaltStateAuthError{HaltStateError{msg: "unauthorized"}}
		}
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			if attempt < c.retryCount {
				time.Sleep(time.Duration(attempt+1) * 300 * time.Millisecond)
				continue
			}
			if resp.StatusCode == http.StatusTooManyRequests {
				return &HaltStateRateLimitError{HaltStateError{msg: "rate limited"}}
			}
		}
		return &HaltStateError{msg: fmt.Sprintf("unexpected status %d: %s", resp.StatusCode, string(bodyBytes))}
	}
	return &HaltStateError{msg: "observation request failed"}
}

func (c *Client) getApproval(ctx context.Context, approvalID string) (ApprovalDecision, error) {
	var dec ApprovalDecision
	path := fmt.Sprintf(
		"/api/haltstate/sentinel/approvals/%s?tenant_id=%s",
		url.PathEscape(approvalID),
		url.QueryEscape(c.tenantID),
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return dec, err
	}
	req.Header = c.headers()
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return dec, &HaltStateConnectionError{HaltStateError{msg: err.Error()}}
	}
	defer resp.Body.Close()
	if resp.StatusCode == 401 {
		return dec, &HaltStateAuthError{HaltStateError{msg: "unauthorized"}}
	}
	if resp.StatusCode == 429 {
		return dec, &HaltStateRateLimitError{HaltStateError{msg: "rate limited"}}
	}
	if resp.StatusCode != 200 {
		bodyBytes, _ := io.ReadAll(resp.Body)
		return dec, &HaltStateError{msg: fmt.Sprintf("unexpected status %d: %s", resp.StatusCode, string(bodyBytes))}
	}
	if err := json.NewDecoder(resp.Body).Decode(&dec); err != nil {
		return dec, err
	}
	return dec, nil
}

func (c *Client) streamApprovals(ctx context.Context, lastSeen string, callback func(ApprovalDecision)) error {
	reqURL := fmt.Sprintf("%s/api/sentinel/approvals/stream?tenant_id=%s", c.baseURL, url.QueryEscape(c.tenantID))
	if lastSeen != "" {
		reqURL += "&last_seen=" + url.QueryEscape(lastSeen)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return err
	}
	req.Header = c.headers()
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	if resp.StatusCode != 200 {
		resp.Body.Close()
		return &HaltStateError{msg: fmt.Sprintf("sse status %d", resp.StatusCode)}
	}
	defer resp.Body.Close()

	reader := bufio.NewReader(resp.Body)
	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		line, err := reader.ReadString('\n')
		if err != nil {
			if errors.Is(err, io.EOF) || ctx.Err() != nil {
				return nil
			}
			return err
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, ":") {
			continue
		}
		if strings.HasPrefix(line, "data:") {
			payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			var dec ApprovalDecision
			if err := json.Unmarshal([]byte(payload), &dec); err != nil {
				continue
			}
			callback(dec)
		}
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func derefString(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
