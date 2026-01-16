package haltstate

import (
	"bufio"
	"bytes"
	"context"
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

func (c CheckResult) Allowed() bool          { return c.Decision == DecisionAllow }
func (c CheckResult) Denied() bool           { return c.Decision == DecisionDeny }
func (c CheckResult) RequiresApproval() bool { return c.Decision == DecisionApprovalRequired }

// Permit returned by guard flow.
type Permit struct {
	ApprovalID     string  `json:"approval_id"`
	Action         string  `json:"action"`
	IdempotencyKey string  `json:"idempotency_key"`
	ApprovedAt     *string `json:"approved_at"`
	Approver       *string `json:"approver"`
}

func (p Permit) ToAuditMap() map[string]interface{} {
	return map[string]interface{}{
		"approval_id":     p.ApprovalID,
		"action":          p.Action,
		"idempotency_key": p.IdempotencyKey,
		"approved_at":     p.ApprovedAt,
		"approver":        p.Approver,
	}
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
	c := &Client{
		httpClient: &http.Client{Timeout: timeout},
		baseURL:    strings.TrimRight(baseURL, "/"),
		tenantID:   tenantID,
		apiKey:     apiKey,
		failOpen:   failOpen,
		retryCount: retryCount,
		agentID:    agentID,
	}

	if cfg.EnableKillSwitch {
		_, _ = c.StartKillSwitch(context.Background(), killInterval, agentID)
	}

	return c, nil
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
		if c.failOpen {
			return CheckResult{Decision: DecisionAllow, Reason: "fail_open", Action: action, Params: params}, nil
		}
		return res, err
	}
	res.Action = action
	res.Params = params
	res.AgentID = c.pickAgent(agentID)
	return res, nil
}

// Guard calls /api/sentinel/action/guard.
func (c *Client) Guard(ctx context.Context, action string, params map[string]interface{}, idempotencyKey string, agentID ...string) (Permit, error) {
	body := map[string]interface{}{
		"agent_id":        c.pickAgent(agentID),
		"action":          action,
		"params":          params,
		"idempotency_key": idempotencyKey,
	}
	var resp struct {
		Status     string  `json:"status"`
		ApprovalID string  `json:"approval_id"`
		ApprovedAt *string `json:"approved_at"`
		Approver   *string `json:"approver"`
		Reason     *string `json:"reason"`
	}
	err := c.postJSON(ctx, "/api/sentinel/action/guard", body, &resp)
	if err != nil {
		if c.failOpen {
			return Permit{ApprovalID: "", Action: action, IdempotencyKey: idempotencyKey}, nil
		}
		return Permit{}, err
	}
	switch resp.Status {
	case "allowed", "approved":
		return Permit{
			ApprovalID:     resp.ApprovalID,
			Action:         action,
			IdempotencyKey: idempotencyKey,
			ApprovedAt:     resp.ApprovedAt,
			Approver:       resp.Approver,
		}, nil
	case "pending":
		return Permit{}, &ApprovalPending{
			HaltStateError: HaltStateError{msg: "approval pending"},
			ApprovalID:     resp.ApprovalID,
			IdempotencyKey: idempotencyKey,
			Action:         action,
		}
	case "denied":
		return Permit{}, &ActionDenied{
			HaltStateError: HaltStateError{msg: "action denied"},
			Reason:         derefString(resp.Reason),
		}
	case "expired":
		return Permit{}, &ActionExpired{
			HaltStateError: HaltStateError{msg: "approval expired"},
			IdempotencyKey: idempotencyKey,
		}
	default:
		return Permit{}, &HaltStateError{msg: "unknown guard status: " + resp.Status}
	}
}

// GuardReport calls /api/sentinel/action/guard/report (best-effort).
func (c *Client) GuardReport(ctx context.Context, idempotencyKey, action, agent string, outcome string, errStr *string) {
	body := map[string]interface{}{
		"idempotency_key": idempotencyKey,
		"action":          action,
		"agent_id":        c.pickAgent([]string{agent}),
		"outcome":         outcome,
		"error":           errStr,
	}
	_ = c.postJSON(ctx, "/api/sentinel/action/guard/report", body, nil)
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
		} else if !c.failOpen {
			return dec, err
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
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header = c.headers()
	var resp *http.Response
	for attempt := 0; attempt <= c.retryCount; attempt++ {
		resp, err = c.httpClient.Do(req)
		if err != nil {
			if attempt == c.retryCount {
				return &HaltStateConnectionError{HaltStateError{msg: err.Error()}}
			}
			time.Sleep(time.Duration(attempt+1) * 200 * time.Millisecond)
			continue
		}
		defer resp.Body.Close()
		switch resp.StatusCode {
		case 200:
			if out != nil {
				return json.NewDecoder(resp.Body).Decode(out)
			}
			return nil
		case 401:
			return &HaltStateAuthError{HaltStateError{msg: "unauthorized"}}
		case 429:
			if attempt == c.retryCount {
				return &HaltStateRateLimitError{HaltStateError{msg: "rate limited"}}
			}
			time.Sleep(time.Duration(attempt+1) * 300 * time.Millisecond)
			continue
		default:
			bodyBytes, _ := io.ReadAll(resp.Body)
			return &HaltStateError{msg: fmt.Sprintf("unexpected status %d: %s", resp.StatusCode, string(bodyBytes))}
		}
	}
	return err
}

func (c *Client) getApproval(ctx context.Context, approvalID string) (ApprovalDecision, error) {
	var dec ApprovalDecision
	path := fmt.Sprintf("/api/sentinel/approvals/%s", url.PathEscape(approvalID))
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
