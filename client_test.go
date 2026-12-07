package haltstate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	futurePermitExpiry = "2099-07-28T14:30:00+00:00"
	receiptEventID     = "00000000-0000-4000-8000-000000000551"
)

func newTestClient(t *testing.T, server *httptest.Server, retryCount int) *Client {
	t.Helper()
	client, err := NewClient(Config{
		TenantID:   "tenant-a",
		APIKey:     "secret",
		BaseURL:    server.URL,
		RetryCount: retryCount,
		AgentID:    "default-agent",
	})
	if err != nil {
		t.Fatalf("NewClient() error = %v", err)
	}
	t.Cleanup(client.Close)
	return client
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return fn(request)
}

func governedGuardResponse(status string) map[string]interface{} {
	return map[string]interface{}{
		"status":            status,
		"approval_id":       "30000000-0000-4000-8000-000000000501",
		"approved_at":       "2026-07-28T14:00:00+00:00",
		"approver":          "operator@example.test",
		"operation_id":      "10000000-0000-4000-8000-000000000501",
		"policy_id":         "policy-7",
		"policy_version":    "policy-set-v3",
		"decision_event_id": "20000000-0000-4000-8000-000000000501",
		"resource":          "refund/ledger-501",
		"risk_class":        "high",
		"permit_token":      "permit-secret-501",
		"permit_expires_at": futurePermitExpiry,
	}
}

func writeJSON(t *testing.T, writer http.ResponseWriter, status int, payload interface{}) {
	t.Helper()
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	if err := json.NewEncoder(writer).Encode(payload); err != nil {
		t.Fatalf("encode response: %v", err)
	}
}

func TestGuardGeneratesEpochScopedIdempotencyKeyWhenOmitted(t *testing.T) {
	const configuredEpoch = "A0B1C2D3-E4F5-4A67-8B90-ABCDEF123456"
	const canonicalEpoch = "a0b1c2d3-e4f5-4a67-8b90-abcdef123456"
	var requestBody map[string]interface{}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if err := json.NewDecoder(request.Body).Decode(&requestBody); err != nil {
			t.Fatalf("decode guard request: %v", err)
		}
		writeJSON(t, writer, http.StatusOK, governedGuardResponse("allowed"))
	}))
	defer server.Close()

	client, err := NewClient(Config{
		TenantID:         "tenant-a",
		APIKey:           "secret",
		BaseURL:          server.URL,
		AgentID:          "refund-agent",
		IdempotencyEpoch: configuredEpoch,
	})
	if err != nil {
		t.Fatalf("NewClient() error = %v", err)
	}
	defer client.Close()

	permit, err := client.Guard(
		context.Background(),
		"refund.create",
		map[string]interface{}{"amount": 350},
		"",
	)
	if err != nil {
		t.Fatalf("Guard() error = %v", err)
	}

	key, ok := requestBody["idempotency_key"].(string)
	if !ok {
		t.Fatalf("idempotency_key = %#v, want string", requestBody["idempotency_key"])
	}
	wantPattern := `^hsr1:` + regexp.QuoteMeta(canonicalEpoch) + `:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`
	if matched, err := regexp.MatchString(wantPattern, key); err != nil || !matched {
		t.Fatalf("idempotency_key = %q, want epoch-scoped UUIDv4 key", key)
	}
	if permit.IdempotencyKey != key {
		t.Fatalf("Permit.IdempotencyKey = %q, request key = %q", permit.IdempotencyKey, key)
	}
}

func TestEvidenceHelpersSendContextAndReceiptOnMockTransport(t *testing.T) {
	var bodies []map[string]interface{}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var body map[string]interface{}
		if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		bodies = append(bodies, body)
		switch request.URL.Path {
		case "/api/sentinel/action/check":
			writeJSON(t, writer, 200, map[string]interface{}{"decision": "ALLOW", "evidence_id": "sentinel_action:one"})
		case "/api/haltstate/evidence/attachments":
			writeJSON(t, writer, 200, map[string]interface{}{"state": "available", "attachment_id": "a-1"})
		case "/api/sentinel/action/guard":
			writeJSON(t, writer, 200, governedGuardResponse("allowed"))
		case "/api/sentinel/action/guard/start":
			writeJSON(t, writer, 200, map[string]interface{}{"received": true, "duplicate": false, "start_event_id": receiptEventID, "start_hash": "hash"})
		case "/api/sentinel/action/guard/report":
			writeJSON(t, writer, 200, map[string]interface{}{"received": true, "duplicate": false, "receipt_event_id": receiptEventID, "receipt_hash": "hash"})
		default:
			t.Fatalf("unexpected path %s", request.URL.Path)
		}
	}))
	defer server.Close()
	client := newTestClient(t, server, 0)
	ctx := EvidenceContext{CorrelationID: "corr-1"}
	checked, err := client.CheckWithEvidence(context.Background(), "refund.create", map[string]interface{}{"amount": 5}, ctx, "refund-agent")
	if err != nil {
		t.Fatal(err)
	}
	if receipt := client.AttachEvidence(context.Background(), checked, "a-1", []byte("body"), "input"); receipt.State != "available" {
		t.Fatalf("receipt=%#v", receipt)
	}
	guarded, err := client.GuardWithEvidence(context.Background(), "refund.create", map[string]interface{}{"amount": 5}, "refund-1", EvidenceGuardOptions{GuardOptions: GuardOptions{AgentID: "refund-agent", Resource: "refund/1", RiskClass: "high"}, EvidenceContext: ctx})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = client.StartEvidenceGuardAction(context.Background(), guarded, "00000000-0000-4000-8000-000000000776"); err != nil {
		t.Fatal(err)
	}
	_, err = client.ReportEvidenceGuardOutcome(context.Background(), guarded, GuardOutcomeReport{ReportID: "00000000-0000-4000-8000-000000000777", Outcome: "success"})
	if err != nil {
		t.Fatal(err)
	}
	if bodies[0]["evidence_context"].(map[string]interface{})["correlation_id"] != "corr-1" || bodies[0]["params"].(map[string]interface{})["amount"] != float64(5) {
		t.Fatalf("bad check body %#v", bodies[0])
	}
	if bodies[2]["evidence_context"].(map[string]interface{})["correlation_id"] != "corr-1" || bodies[3]["evidence_context"].(map[string]interface{})["correlation_id"] != "corr-1" || bodies[4]["evidence_context"].(map[string]interface{})["correlation_id"] != "corr-1" {
		t.Fatalf("guard context was not retained %#v", bodies)
	}
}

func TestGuardAttachmentAndReportWithEvidenceRetainPersistedIdentity(t *testing.T) {
	type observedRequest struct {
		path string
		body map[string]interface{}
	}
	var requests []observedRequest
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var body map[string]interface{}
		if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
			t.Fatalf("decode %s request: %v", request.URL.Path, err)
		}
		requests = append(requests, observedRequest{path: request.URL.Path, body: body})
		switch request.URL.Path {
		case "/api/sentinel/action/check":
			writeJSON(t, writer, http.StatusOK, map[string]interface{}{
				"decision": "ALLOW", "evidence_id": "check:decision-501",
			})
		case "/api/sentinel/action/report":
			writeJSON(t, writer, http.StatusOK, map[string]interface{}{})
		case "/api/sentinel/action/guard":
			response := governedGuardResponse("allowed")
			response["evidence_id"] = "guard:decision-501"
			writeJSON(t, writer, http.StatusOK, response)
		case "/api/haltstate/evidence/attachments":
			writeJSON(t, writer, http.StatusOK, map[string]interface{}{
				"state": "available", "attachment_id": "guard-input-501",
				"evidence_id": "captured:guard-input-501",
			})
		default:
			t.Fatalf("unexpected path %s", request.URL.Path)
		}
	}))
	defer server.Close()
	client := newTestClient(t, server, 0)
	ctx := context.Background()
	evidenceContext := EvidenceContext{CorrelationID: "guard-corr-501", ConversationID: "conv-501"}

	checked, err := client.CheckWithEvidence(
		ctx,
		"refund.create",
		map[string]interface{}{"amount": 5},
		evidenceContext,
		"refund-agent",
	)
	if err != nil {
		t.Fatalf("CheckWithEvidence() error = %v", err)
	}
	client.ReportWithEvidence(ctx, checked, "success", map[string]interface{}{"refund_id": "rf_501"})
	guarded, err := client.GuardWithEvidence(
		ctx,
		"refund.create",
		map[string]interface{}{"amount": 5},
		"refund:501",
		EvidenceGuardOptions{
			GuardOptions:    GuardOptions{AgentID: "refund-agent", Resource: "refund/501", RiskClass: "high"},
			EvidenceContext: evidenceContext,
		},
	)
	if err != nil {
		t.Fatalf("GuardWithEvidence() error = %v", err)
	}
	receipt := client.AttachEvidenceForGuard(
		ctx,
		guarded,
		"guard-input-501",
		[]byte("request body"),
		"input",
	)

	if guarded.EvidenceID != "guard:decision-501" {
		t.Fatalf("guard evidence id = %q", guarded.EvidenceID)
	}
	if receipt.EvidenceID != "captured:guard-input-501" {
		t.Fatalf("attachment receipt evidence id = %q", receipt.EvidenceID)
	}
	if len(requests) != 4 {
		t.Fatalf("request count = %d, want 4", len(requests))
	}
	for index, path := range []string{
		"/api/sentinel/action/check",
		"/api/sentinel/action/report",
		"/api/sentinel/action/guard",
		"/api/haltstate/evidence/attachments",
	} {
		if requests[index].path != path {
			t.Fatalf("request %d path = %q, want %q", index, requests[index].path, path)
		}
	}
	report := requests[1].body
	if report["action"] != "refund.create" || report["agent_id"] != "refund-agent" {
		t.Fatalf("report did not retain checked action/agent: %#v", report)
	}
	if !reflect.DeepEqual(report["evidence_context"], map[string]interface{}{
		"correlation_id": "guard-corr-501", "conversation_id": "conv-501",
	}) {
		t.Fatalf("report did not retain checked context: %#v", report["evidence_context"])
	}
	guard := requests[2].body
	if !reflect.DeepEqual(guard["params"], map[string]interface{}{"amount": float64(5)}) ||
		!reflect.DeepEqual(guard["evidence_context"], map[string]interface{}{
			"correlation_id": "guard-corr-501", "conversation_id": "conv-501",
		}) {
		t.Fatalf("guard did not keep params and context separate: %#v", guard)
	}
	attachment := requests[3].body
	if attachment["evidence_id"] != "guard:decision-501" || attachment["agent_id"] != "refund-agent" {
		t.Fatalf("attachment did not use persisted guard evidence identity: %#v", attachment)
	}
}

func TestGuardDoesNotTransformExplicitIdempotencyKeyWhenEpochConfigured(t *testing.T) {
	const explicitKey = "legacy:queued-refund-501"
	var requestBody map[string]interface{}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if err := json.NewDecoder(request.Body).Decode(&requestBody); err != nil {
			t.Fatalf("decode guard request: %v", err)
		}
		writeJSON(t, writer, http.StatusOK, map[string]interface{}{
			"status": "expired",
			"reason": "idempotency_key_outside_active_epoch",
		})
	}))
	defer server.Close()

	client, err := NewClient(Config{
		TenantID:         "tenant-a",
		APIKey:           "secret",
		BaseURL:          server.URL,
		AgentID:          "refund-agent",
		IdempotencyEpoch: "00000000-0000-4000-8000-000000000106",
	})
	if err != nil {
		t.Fatalf("NewClient() error = %v", err)
	}
	defer client.Close()

	_, err = client.Guard(
		context.Background(),
		"refund.create",
		nil,
		explicitKey,
	)
	var expired *ActionExpired
	if !errors.As(err, &expired) {
		t.Fatalf("Guard() error = %T %v, want ActionExpired", err, err)
	}

	if requestBody["idempotency_key"] != explicitKey {
		t.Fatalf("idempotency_key = %#v, want exact caller key %q", requestBody["idempotency_key"], explicitKey)
	}
	if expired.IdempotencyKey != explicitKey {
		t.Fatalf("ActionExpired.IdempotencyKey = %q, want %q", expired.IdempotencyKey, explicitKey)
	}
}

func TestGuardPreservesEmptyIdempotencyKeyWhenEpochIsNotConfigured(t *testing.T) {
	var requestBody map[string]interface{}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if err := json.NewDecoder(request.Body).Decode(&requestBody); err != nil {
			t.Fatalf("decode guard request: %v", err)
		}
		writeJSON(t, writer, http.StatusOK, map[string]interface{}{
			"status": "governance_inactive",
		})
	}))
	defer server.Close()

	client := newTestClient(t, server, 1)
	permit, err := client.Guard(context.Background(), "refund.create", nil, "")
	var denied *ActionDenied
	if !errors.As(err, &denied) {
		t.Fatalf("Guard() error = %T %v, want ActionDenied", err, err)
	}

	if requestBody["idempotency_key"] != "" {
		t.Fatalf("idempotency_key = %#v, want legacy empty key", requestBody["idempotency_key"])
	}
	if permit != (Permit{}) {
		t.Fatalf("Guard() permit = %#v, want zero permit", permit)
	}
}

func TestNewClientRejectsInvalidIdempotencyEpoch(t *testing.T) {
	_, err := NewClient(Config{
		TenantID:         "tenant-a",
		APIKey:           "secret",
		IdempotencyEpoch: "migration-106",
	})
	if err == nil {
		t.Fatal("NewClient() error = nil, want invalid epoch rejection")
	}
	if !strings.Contains(err.Error(), "idempotency epoch") {
		t.Fatalf("NewClient() error = %q, want idempotency epoch context", err)
	}
}

func TestCheckFailOpenAppliesOnlyToTransportFailure(t *testing.T) {
	tests := map[string]struct {
		handler        http.Handler
		closeBeforeUse bool
		wantAllow      bool
	}{
		"transport failure": {
			handler:        http.NotFoundHandler(),
			closeBeforeUse: true,
			wantAllow:      true,
		},
		"unauthorized": {
			handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				writeJSON(t, writer, http.StatusUnauthorized, map[string]string{"detail": "unauthorized"})
			}),
		},
		"rate limit": {
			handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				writeJSON(t, writer, http.StatusTooManyRequests, map[string]string{"detail": "busy"})
			}),
		},
		"conflict": {
			handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				writeJSON(t, writer, http.StatusConflict, map[string]string{"detail": "conflict"})
			}),
		},
		"malformed success": {
			handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				writer.WriteHeader(http.StatusOK)
				_, _ = writer.Write([]byte("{"))
			}),
		},
	}

	for name, testCase := range tests {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(testCase.handler)
			if testCase.closeBeforeUse {
				server.Close()
			} else {
				defer server.Close()
			}
			client, err := NewClient(Config{
				TenantID: "tenant-a",
				APIKey:   "secret",
				BaseURL:  server.URL,
				FailOpen: true,
			})
			if err != nil {
				t.Fatalf("NewClient() error = %v", err)
			}
			defer client.Close()
			client.retryCount = 0

			result, checkErr := client.Check(context.Background(), "refund.create", nil)
			if testCase.wantAllow {
				if checkErr != nil || !result.Allowed() || result.Reason != "fail_open" {
					t.Fatalf("Check() = %#v, %v; want transport-only fail-open", result, checkErr)
				}
				return
			}
			if checkErr == nil {
				t.Fatalf("Check() = %#v, nil; want protocol/auth error", result)
			}
			if result.Allowed() {
				t.Fatalf("Check() = %#v; protocol/auth failure became ALLOW", result)
			}
		})
	}
}

func TestGuardRateLimitRetryReplaysIdenticalGeneratedRequestBody(t *testing.T) {
	const epoch = "00000000-0000-4000-8000-000000000106"
	var requestBodies [][]byte
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, err := io.ReadAll(request.Body)
		if err != nil {
			t.Fatalf("read guard request: %v", err)
		}
		requestBodies = append(requestBodies, append([]byte(nil), body...))
		if len(requestBodies) == 1 {
			writeJSON(t, writer, http.StatusTooManyRequests, map[string]string{"detail": "retry"})
			return
		}
		writeJSON(t, writer, http.StatusOK, governedGuardResponse("allowed"))
	}))
	defer server.Close()

	client, err := NewClient(Config{
		TenantID:         "tenant-a",
		APIKey:           "secret",
		BaseURL:          server.URL,
		RetryCount:       1,
		AgentID:          "refund-agent",
		IdempotencyEpoch: epoch,
	})
	if err != nil {
		t.Fatalf("NewClient() error = %v", err)
	}
	defer client.Close()

	permit, err := client.Guard(
		context.Background(),
		"refund.create",
		map[string]interface{}{"amount": 350},
		"",
	)
	if err != nil {
		t.Fatalf("Guard() error = %T %v", err, err)
	}
	if len(requestBodies) != 2 {
		t.Fatalf("guard attempts = %d, want 2", len(requestBodies))
	}
	if string(requestBodies[0]) != string(requestBodies[1]) {
		t.Fatalf("guard retry changed body:\nfirst=%s\nsecond=%s", requestBodies[0], requestBodies[1])
	}

	var requestBody map[string]interface{}
	if err := json.Unmarshal(requestBodies[0], &requestBody); err != nil {
		t.Fatalf("decode captured request: %v", err)
	}
	key, ok := requestBody["idempotency_key"].(string)
	if !ok {
		t.Fatalf("idempotency_key = %#v, want string", requestBody["idempotency_key"])
	}
	wantPattern := `^hsr1:` + regexp.QuoteMeta(epoch) + `:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`
	if matched, err := regexp.MatchString(wantPattern, key); err != nil || !matched {
		t.Fatalf("idempotency_key = %q, want stable epoch-scoped UUIDv4 key", key)
	}
	if permit.IdempotencyKey != key {
		t.Fatalf("Permit.IdempotencyKey = %q, request key = %q", permit.IdempotencyKey, key)
	}
}

func TestGuardWithOptionsRetainsExactGovernedIdentity(t *testing.T) {
	var requestBody map[string]interface{}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/api/sentinel/action/guard" {
			t.Fatalf("path = %q", request.URL.Path)
		}
		if err := json.NewDecoder(request.Body).Decode(&requestBody); err != nil {
			t.Fatalf("decode guard request: %v", err)
		}
		writeJSON(t, writer, http.StatusOK, governedGuardResponse("approved"))
	}))
	defer server.Close()

	client := newTestClient(t, server, 1)
	permit, err := client.GuardWithOptions(
		context.Background(),
		"refund.create",
		map[string]interface{}{"amount": 350},
		"refund:ledger-501",
		GuardOptions{
			AgentID:   "refund-agent",
			Resource:  "refund/ledger-501",
			RiskClass: "high",
		},
	)
	if err != nil {
		t.Fatalf("GuardWithOptions() error = %v", err)
	}

	if requestBody["agent_id"] != "refund-agent" {
		t.Fatalf("agent_id = %#v", requestBody["agent_id"])
	}
	if requestBody["action"] != "refund.create" {
		t.Fatalf("action = %#v", requestBody["action"])
	}
	if requestBody["idempotency_key"] != "refund:ledger-501" {
		t.Fatalf("idempotency_key = %#v", requestBody["idempotency_key"])
	}
	if !reflect.DeepEqual(requestBody["params"], map[string]interface{}{"amount": float64(350)}) {
		t.Fatalf("params = %#v", requestBody["params"])
	}
	if requestBody["resource"] != "refund/ledger-501" {
		t.Fatalf("resource = %#v", requestBody["resource"])
	}
	if requestBody["risk_class"] != "high" {
		t.Fatalf("risk_class = %#v", requestBody["risk_class"])
	}
	if permit.AgentID != "refund-agent" {
		t.Fatalf("Permit.AgentID = %q", permit.AgentID)
	}
	if permit.Action != "refund.create" || permit.IdempotencyKey != "refund:ledger-501" {
		t.Fatalf("Permit action identity = action %q key %q", permit.Action, permit.IdempotencyKey)
	}
	if permit.OperationID != "10000000-0000-4000-8000-000000000501" {
		t.Fatalf("Permit.OperationID = %q", permit.OperationID)
	}
	if permit.PolicyVersion != "policy-set-v3" {
		t.Fatalf("Permit.PolicyVersion = %q", permit.PolicyVersion)
	}
	if permit.DecisionEventID != "20000000-0000-4000-8000-000000000501" {
		t.Fatalf("Permit.DecisionEventID = %q", permit.DecisionEventID)
	}
	if permit.Resource != "refund/ledger-501" || permit.RiskClass != "high" {
		t.Fatalf("Permit identity = resource %q risk %q", permit.Resource, permit.RiskClass)
	}
	if permit.PermitExpiresAt != futurePermitExpiry {
		t.Fatalf("Permit.PermitExpiresAt = %q", permit.PermitExpiresAt)
	}
	if permit.PermitToken != "permit-secret-501" {
		t.Fatalf("permit token was not retained")
	}
	if !permit.GovernanceActive {
		t.Fatal("Permit.GovernanceActive = false")
	}
	if _, present := permit.ToAuditMap()["permit_token"]; present {
		t.Fatal("ToAuditMap() exposed permit_token")
	}
	encoded, err := json.Marshal(permit)
	if err != nil {
		t.Fatalf("json.Marshal(Permit) error = %v", err)
	}
	for _, representation := range []string{
		string(encoded),
		fmt.Sprintf("%v", permit),
		fmt.Sprintf("%+v", permit),
		fmt.Sprintf("%#v", permit),
	} {
		if strings.Contains(representation, "permit-secret-501") {
			t.Fatalf("permit representation exposed token: %s", representation)
		}
	}
}

func TestReportGuardOutcomeRetriesWithOneStableIdentity(t *testing.T) {
	var mu sync.Mutex
	var reportBodies []map[string]interface{}
	reportAttempts := 0

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/api/sentinel/action/guard":
			writeJSON(t, writer, http.StatusOK, governedGuardResponse("allowed"))
		case "/api/sentinel/action/guard/report":
			var body map[string]interface{}
			if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
				t.Fatalf("decode report request: %v", err)
			}
			mu.Lock()
			reportBodies = append(reportBodies, body)
			reportAttempts++
			attempt := reportAttempts
			mu.Unlock()
			if attempt == 1 {
				writeJSON(t, writer, http.StatusServiceUnavailable, map[string]string{"detail": "retry"})
				return
			}
			writeJSON(t, writer, http.StatusOK, map[string]interface{}{
				"received":         true,
				"receipt_event_id": receiptEventID,
				"receipt_hash":     "hash-receipt-551",
				"duplicate":        false,
			})
		default:
			t.Fatalf("unexpected path %q", request.URL.Path)
		}
	}))
	defer server.Close()

	client := newTestClient(t, server, 1)
	permit, err := client.GuardWithOptions(
		context.Background(),
		"refund.create",
		map[string]interface{}{"amount": 350},
		"refund:ledger-501",
		GuardOptions{AgentID: "refund-agent", Resource: "refund/ledger-501", RiskClass: "high"},
	)
	if err != nil {
		t.Fatalf("GuardWithOptions() error = %v", err)
	}

	receipt, err := client.ReportGuardOutcome(context.Background(), permit, GuardOutcomeReport{
		ReportID: "40000000-0000-4000-8000-000000000551",
		Outcome:  "success",
		Result:   map[string]interface{}{"refund_id": "refund-551"},
	})
	if err != nil {
		t.Fatalf("ReportGuardOutcome() error = %v", err)
	}
	if receipt.ReportID != "40000000-0000-4000-8000-000000000551" || receipt.ReceiptEventID != receiptEventID {
		t.Fatalf("receipt = %#v", receipt)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(reportBodies) != 2 {
		t.Fatalf("report attempts = %d", len(reportBodies))
	}
	if !reflect.DeepEqual(reportBodies[0], reportBodies[1]) {
		t.Fatalf("retry changed report identity:\nfirst=%#v\nsecond=%#v", reportBodies[0], reportBodies[1])
	}
	body := reportBodies[0]
	for field, expected := range map[string]interface{}{
		"idempotency_key": "refund:ledger-501",
		"agent_id":        "refund-agent",
		"action":          "refund.create",
		"resource":        "refund/ledger-501",
		"risk_class":      "high",
		"permit_token":    "permit-secret-501",
		"report_id":       "40000000-0000-4000-8000-000000000551",
		"outcome":         "success",
	} {
		if body[field] != expected {
			t.Fatalf("%s = %#v, want %#v", field, body[field], expected)
		}
	}
}

func TestReportGuardOutcomeAcceptsExactDuplicateReceipt(t *testing.T) {
	var reportBodies []map[string]interface{}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/api/sentinel/action/guard":
			writeJSON(t, writer, http.StatusOK, governedGuardResponse("allowed"))
		case "/api/sentinel/action/guard/report":
			var body map[string]interface{}
			if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
				t.Fatalf("decode report request: %v", err)
			}
			reportBodies = append(reportBodies, body)
			writeJSON(t, writer, http.StatusOK, map[string]interface{}{
				"received":         true,
				"receipt_event_id": receiptEventID,
				"receipt_hash":     "hash-receipt-551",
				"duplicate":        len(reportBodies) == 2,
			})
		}
	}))
	defer server.Close()

	client := newTestClient(t, server, 1)
	permit, err := client.Guard(context.Background(), "refund.create", nil, "refund:ledger-501", "refund-agent")
	if err != nil {
		t.Fatalf("Guard() error = %v", err)
	}
	report := GuardOutcomeReport{ReportID: "40000000-0000-4000-8000-000000000551", Outcome: "success"}
	first, err := client.ReportGuardOutcome(context.Background(), permit, report)
	if err != nil {
		t.Fatalf("first ReportGuardOutcome() error = %v", err)
	}
	duplicate, err := client.ReportGuardOutcome(context.Background(), permit, report)
	if err != nil {
		t.Fatalf("duplicate ReportGuardOutcome() error = %v", err)
	}
	if first.Duplicate {
		t.Fatal("first receipt marked duplicate")
	}
	if !duplicate.Duplicate {
		t.Fatal("retry receipt not marked duplicate")
	}
	if len(reportBodies) != 2 || reportBodies[0]["report_id"] != reportBodies[1]["report_id"] {
		t.Fatalf("report identities = %#v", reportBodies)
	}
}

func TestReportGuardOutcomeRetriesMalformedReceiptsThenErrors(t *testing.T) {
	tests := map[string]map[string]interface{}{
		"missing duplicate": {
			"received":         true,
			"receipt_event_id": receiptEventID,
			"receipt_hash":     "hash-receipt-551",
		},
		"non-boolean duplicate": {
			"received":         true,
			"receipt_event_id": receiptEventID,
			"receipt_hash":     "hash-receipt-551",
			"duplicate":        "false",
		},
		"missing received": {
			"receipt_event_id": receiptEventID,
			"receipt_hash":     "hash-receipt-551",
			"duplicate":        false,
		},
		"non-boolean received": {
			"received":         "true",
			"receipt_event_id": receiptEventID,
			"receipt_hash":     "hash-receipt-551",
			"duplicate":        false,
		},
		"received false": {
			"received":         false,
			"receipt_event_id": receiptEventID,
			"receipt_hash":     "hash-receipt-551",
			"duplicate":        false,
		},
		"malformed receipt event id": {
			"received":         true,
			"receipt_event_id": "not-a-uuid",
			"receipt_hash":     "hash-receipt-551",
			"duplicate":        false,
		},
		"blank receipt hash": {
			"received":         true,
			"receipt_event_id": receiptEventID,
			"receipt_hash":     " \t",
			"duplicate":        false,
		},
	}

	for name, response := range tests {
		t.Run(name, func(t *testing.T) {
			var requestBodies [][]byte
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				body, err := io.ReadAll(request.Body)
				if err != nil {
					t.Fatalf("read outcome request: %v", err)
				}
				requestBodies = append(requestBodies, append([]byte(nil), body...))
				writeJSON(t, writer, http.StatusOK, response)
			}))
			defer server.Close()

			client := newTestClient(t, server, 1)
			permit := Permit{
				Action:           "refund.create",
				AgentID:          "refund-agent",
				IdempotencyKey:   "refund:ledger-551",
				OperationID:      "10000000-0000-4000-8000-000000000551",
				PolicyVersion:    "policy-set-v3",
				DecisionEventID:  "20000000-0000-4000-8000-000000000551",
				Resource:         "refund/ledger-551",
				RiskClass:        "high",
				PermitExpiresAt:  futurePermitExpiry,
				GovernanceActive: true,
				PermitToken:      "permit-secret-551",
			}

			_, err := client.ReportGuardOutcome(
				context.Background(),
				permit,
				GuardOutcomeReport{
					ReportID: "40000000-0000-4000-8000-000000000551",
					Outcome:  "success",
					Result:   map[string]interface{}{"refund_id": "refund-551"},
				},
			)
			var reportError *OutcomeReportError
			if !errors.As(err, &reportError) {
				t.Fatalf("ReportGuardOutcome() error = %T %v, want OutcomeReportError", err, err)
			}
			if reportError.ReportID != "40000000-0000-4000-8000-000000000551" {
				t.Fatalf("OutcomeReportError.ReportID = %q", reportError.ReportID)
			}
			if len(requestBodies) != 2 {
				t.Fatalf("outcome attempts = %d, want 2", len(requestBodies))
			}
			if string(requestBodies[0]) != string(requestBodies[1]) {
				t.Fatalf("outcome retry changed body:\nfirst=%s\nsecond=%s", requestBodies[0], requestBodies[1])
			}
		})
	}
}

func TestGuardRejectsReplayTerminalStatuses(t *testing.T) {
	for _, status := range []string{"already_started", "completed"} {
		t.Run(status, func(t *testing.T) {
			response := governedGuardResponse(status)
			delete(response, "permit_token")
			delete(response, "permit_expires_at")
			response["outcome"] = "success"
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				writeJSON(t, writer, http.StatusOK, response)
			}))
			defer server.Close()

			client := newTestClient(t, server, 1)
			_, err := client.Guard(context.Background(), "refund.create", nil, "refund:ledger-501", "refund-agent")
			var terminal *ActionAlreadyStarted
			if !errors.As(err, &terminal) {
				t.Fatalf("Guard() error = %T %v", err, err)
			}
			if terminal.Status != status || terminal.OperationID != "10000000-0000-4000-8000-000000000501" {
				t.Fatalf("terminal error = %#v", terminal)
			}
		})
	}
}

func TestGuardRejectsMissingOrInvalidPermitAuthority(t *testing.T) {
	tests := map[string]func(map[string]interface{}){
		"missing token": func(response map[string]interface{}) {
			delete(response, "permit_token")
		},
		"missing expiry": func(response map[string]interface{}) {
			delete(response, "permit_expires_at")
		},
		"expiry without timezone": func(response map[string]interface{}) {
			response["permit_expires_at"] = "2099-07-28T14:30:00"
		},
		"expired permit": func(response map[string]interface{}) {
			response["permit_expires_at"] = "2000-01-01T00:00:00+00:00"
		},
		"malformed operation id": func(response map[string]interface{}) {
			response["operation_id"] = "not-a-uuid"
		},
		"malformed decision event id": func(response map[string]interface{}) {
			response["decision_event_id"] = []string{"not", "a", "uuid"}
		},
	}

	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			response := governedGuardResponse("allowed")
			mutate(response)
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				writeJSON(t, writer, http.StatusOK, response)
			}))
			defer server.Close()

			client := newTestClient(t, server, 1)
			_, err := client.Guard(context.Background(), "refund.create", nil, "refund:ledger-501")
			if err == nil {
				t.Fatal("Guard() error = nil")
			}
		})
	}
}

func TestReportGuardOutcomeRejectsMalformedCallerReportIDBeforeMutation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		t.Fatal("malformed report identity reached the network")
	}))
	defer server.Close()
	client := newTestClient(t, server, 1)

	_, err := client.ReportGuardOutcome(
		context.Background(),
		Permit{
			Action:           "refund.create",
			AgentID:          "refund-agent",
			IdempotencyKey:   "refund:ledger-551",
			OperationID:      "10000000-0000-4000-8000-000000000551",
			PolicyVersion:    "policy-set-v3",
			DecisionEventID:  "20000000-0000-4000-8000-000000000551",
			Resource:         "refund/ledger-551",
			RiskClass:        "high",
			PermitExpiresAt:  futurePermitExpiry,
			GovernanceActive: true,
			PermitToken:      "permit-secret-551",
		},
		GuardOutcomeReport{ReportID: "not-a-uuid", Outcome: "success"},
	)
	if err == nil {
		t.Fatal("ReportGuardOutcome() error = nil")
	}
}

func TestGuardFailsClosedOnErrorsEvenWhenCheckFailOpenIsEnabled(t *testing.T) {
	tests := map[string]struct {
		handler        http.Handler
		closeBeforeUse bool
	}{
		"unauthorized": {
			handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				writeJSON(t, writer, http.StatusUnauthorized, map[string]string{"detail": "unauthorized"})
			}),
		},
		"idempotency conflict": {
			handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				writeJSON(t, writer, http.StatusConflict, map[string]string{"detail": "different operation"})
			}),
		},
		"malformed success": {
			handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				writer.Header().Set("Content-Type", "application/json")
				writer.WriteHeader(http.StatusOK)
				if _, err := writer.Write([]byte("{")); err != nil {
					t.Errorf("write malformed response: %v", err)
				}
			}),
		},
		"transport failure": {
			handler:        http.NotFoundHandler(),
			closeBeforeUse: true,
		},
	}

	for name, testCase := range tests {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(testCase.handler)
			if testCase.closeBeforeUse {
				server.Close()
			} else {
				defer server.Close()
			}
			client, err := NewClient(Config{
				TenantID:   "tenant-a",
				APIKey:     "secret",
				BaseURL:    server.URL,
				RetryCount: 1,
				FailOpen:   true,
			})
			if err != nil {
				t.Fatalf("NewClient() error = %v", err)
			}
			defer client.Close()

			permit, err := client.Guard(
				context.Background(),
				"refund.create",
				map[string]interface{}{"amount": 350},
				"refund:ledger-501",
				"refund-agent",
			)
			if err == nil {
				t.Fatalf("Guard() returned executable compatibility permit: %#v", permit)
			}
			if permit.GovernanceActive || permit.Action != "" || permit.IdempotencyKey != "" {
				t.Fatalf("Guard() permit = %#v, want zero non-executable permit", permit)
			}
		})
	}
}

func TestGuardFailsClosedWhenGovernanceIsInactive(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writeJSON(t, writer, http.StatusOK, map[string]interface{}{
			"status":              "governance_inactive",
			"governance_inactive": true,
			"reason":              "trial_expired",
		})
	}))
	defer server.Close()

	client, err := NewClient(Config{
		TenantID: "tenant-a",
		APIKey:   "secret",
		BaseURL:  server.URL,
		FailOpen: true,
	})
	if err != nil {
		t.Fatalf("NewClient() error = %v", err)
	}
	defer client.Close()

	permit, err := client.Guard(
		context.Background(),
		"refund.create",
		nil,
		"refund:ledger-501",
		"refund-agent",
	)
	var denied *ActionDenied
	if !errors.As(err, &denied) {
		t.Fatalf("Guard() error = %T %v, want ActionDenied", err, err)
	}
	if permit != (Permit{}) {
		t.Fatalf("Guard() permit = %#v, want zero non-executable permit", permit)
	}
	if denied.Reason != "trial_expired" {
		t.Fatalf("ActionDenied.Reason = %q", denied.Reason)
	}
}

func TestInactivePermitCannotValidateForExecution(t *testing.T) {
	err := (Permit{GovernanceActive: false}).ValidateForExecution()
	if err == nil {
		t.Fatal("inactive permit validated as executable")
	}
}

func TestGuardDenialPreservesPolicyID(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writeJSON(t, writer, http.StatusOK, map[string]interface{}{
			"status":    "denied",
			"reason":    "refund threshold exceeded",
			"policy_id": "refund-threshold",
		})
	}))
	defer server.Close()

	client := newTestClient(t, server, 1)
	_, err := client.Guard(
		context.Background(),
		"refund.create",
		nil,
		"refund:ledger-501",
	)
	var denied *ActionDenied
	if !errors.As(err, &denied) {
		t.Fatalf("Guard() error = %T %v, want ActionDenied", err, err)
	}
	if denied.PolicyID == nil || *denied.PolicyID != "refund-threshold" {
		t.Fatalf("ActionDenied.PolicyID = %#v", denied.PolicyID)
	}
}

func TestWaitForApprovalUsesTenantScopedCanonicalRoute(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests++
		if request.URL.Path != "/api/haltstate/sentinel/approvals/30000000-0000-4000-8000-000000000501" {
			t.Fatalf("approval path = %q", request.URL.Path)
		}
		if request.URL.Query().Get("tenant_id") != "tenant-a" {
			t.Fatalf("tenant_id = %q", request.URL.Query().Get("tenant_id"))
		}
		status := "pending"
		if requests > 1 {
			status = "approved"
		}
		writeJSON(t, writer, http.StatusOK, map[string]interface{}{
			"request_id": "30000000-0000-4000-8000-000000000501",
			"status":     status,
		})
	}))
	defer server.Close()

	client := newTestClient(t, server, 1)
	decision, err := client.WaitForApproval(
		context.Background(),
		"30000000-0000-4000-8000-000000000501",
		time.Second,
		time.Nanosecond,
		time.Nanosecond,
	)
	if err != nil {
		t.Fatalf("WaitForApproval() error = %v", err)
	}
	if decision.Status != StatusApproved || requests != 2 {
		t.Fatalf("WaitForApproval() = %#v after %d requests", decision, requests)
	}
}

func TestWaitForApprovalFailOpenReturnsNonConnectionErrorsImmediately(t *testing.T) {
	tests := []struct {
		name       string
		statusCode int
		body       string
		assertErr  func(*testing.T, error)
	}{
		{
			name:       "auth",
			statusCode: http.StatusUnauthorized,
			body:       `{"detail":"unauthorized"}`,
			assertErr: func(t *testing.T, err error) {
				t.Helper()
				var target *HaltStateAuthError
				if !errors.As(err, &target) {
					t.Fatalf("error = %T %v, want HaltStateAuthError", err, err)
				}
			},
		},
		{
			name:       "rate limit",
			statusCode: http.StatusTooManyRequests,
			body:       `{"detail":"busy"}`,
			assertErr: func(t *testing.T, err error) {
				t.Helper()
				var target *HaltStateRateLimitError
				if !errors.As(err, &target) {
					t.Fatalf("error = %T %v, want HaltStateRateLimitError", err, err)
				}
			},
		},
		{
			name:       "malformed success",
			statusCode: http.StatusOK,
			body:       `{`,
			assertErr: func(t *testing.T, err error) {
				t.Helper()
				var target *json.SyntaxError
				if !errors.As(err, &target) && !errors.Is(err, io.ErrUnexpectedEOF) {
					t.Fatalf("error = %T %v, want malformed JSON error", err, err)
				}
			},
		},
		{
			name:       "protocol",
			statusCode: http.StatusInternalServerError,
			body:       `{"detail":"failed"}`,
			assertErr: func(t *testing.T, err error) {
				t.Helper()
				if reflect.TypeOf(err) != reflect.TypeOf(&HaltStateError{}) {
					t.Fatalf("error = %T %v, want HaltStateError", err, err)
				}
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			requests := 0
			server := httptest.NewServer(http.HandlerFunc(func(
				writer http.ResponseWriter,
				_ *http.Request,
			) {
				requests++
				writer.Header().Set("Content-Type", "application/json")
				writer.WriteHeader(test.statusCode)
				_, _ = io.WriteString(writer, test.body)
			}))
			defer server.Close()

			client, err := NewClient(Config{
				TenantID: "tenant-a",
				APIKey:   "secret",
				BaseURL:  server.URL,
				FailOpen: true,
			})
			if err != nil {
				t.Fatalf("NewClient() error = %v", err)
			}
			defer client.Close()

			_, err = client.WaitForApproval(
				context.Background(),
				"30000000-0000-4000-8000-000000000501",
				5*time.Millisecond,
				time.Nanosecond,
				time.Nanosecond,
			)
			if err == nil {
				t.Fatal("WaitForApproval() error = nil")
			}
			var timeoutErr *HaltStateApprovalTimeoutError
			if errors.As(err, &timeoutErr) {
				t.Fatalf("WaitForApproval() hid %s error until timeout", test.name)
			}
			test.assertErr(t, err)
			if requests != 1 {
				t.Fatalf("requests = %d, want immediate return after 1", requests)
			}
		})
	}
}

func TestWaitForApprovalFailOpenRetriesConnectionErrorThenSucceeds(t *testing.T) {
	client, err := NewClient(Config{
		TenantID: "tenant-a",
		APIKey:   "secret",
		BaseURL:  "http://haltstate-transport.test",
		FailOpen: true,
	})
	if err != nil {
		t.Fatalf("NewClient() error = %v", err)
	}
	defer client.Close()

	requests := 0
	client.httpClient.Transport = roundTripFunc(func(
		request *http.Request,
	) (*http.Response, error) {
		requests++
		if requests == 1 {
			return nil, errors.New("temporary connection failure")
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header: http.Header{
				"Content-Type": []string{"application/json"},
			},
			Body: io.NopCloser(strings.NewReader(
				`{"request_id":"30000000-0000-4000-8000-000000000501",` +
					`"status":"approved"}`,
			)),
			Request: request,
		}, nil
	})

	decision, err := client.WaitForApproval(
		context.Background(),
		"30000000-0000-4000-8000-000000000501",
		time.Second,
		time.Nanosecond,
		time.Nanosecond,
	)
	if err != nil {
		t.Fatalf("WaitForApproval() error = %v", err)
	}
	if decision.Status != StatusApproved || requests != 2 {
		t.Fatalf("WaitForApproval() = %#v after %d requests", decision, requests)
	}
}

func TestReportGuardOutcomeAcceptsCompletionAfterPermitExpiry(t *testing.T) {
	reportCalls := 0
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		reportCalls++
		writeJSON(t, writer, http.StatusOK, map[string]interface{}{
			"received":         true,
			"receipt_event_id": receiptEventID,
			"receipt_hash":     "hash-receipt-551",
			"duplicate":        false,
		})
	}))
	defer server.Close()

	client := newTestClient(t, server, 1)
	permit := Permit{
		Action:           "refund.create",
		AgentID:          "refund-agent",
		IdempotencyKey:   "refund:ledger-501",
		OperationID:      "10000000-0000-4000-8000-000000000501",
		PolicyVersion:    "policy-set-v3",
		DecisionEventID:  "20000000-0000-4000-8000-000000000501",
		Resource:         "refund/ledger-501",
		RiskClass:        "high",
		PermitExpiresAt:  "2000-01-01T00:00:00+00:00",
		GovernanceActive: true,
		PermitToken:      "permit-secret-501",
	}

	receipt, err := client.ReportGuardOutcome(context.Background(), permit, GuardOutcomeReport{
		ReportID: "40000000-0000-4000-8000-000000000551",
		Outcome:  "success",
	})
	if err != nil {
		t.Fatalf("ReportGuardOutcome() error = %T %v", err, err)
	}
	if receipt.ReceiptEventID != receiptEventID {
		t.Fatalf("receipt = %#v", receipt)
	}
	if reportCalls != 1 {
		t.Fatalf("report calls = %d", reportCalls)
	}
}

func TestLegacyGuardReportIsACompileTimeBreak(t *testing.T) {
	if _, present := reflect.TypeOf(&Client{}).MethodByName("GuardReport"); present {
		t.Fatal("Client.GuardReport still compiles; remove the nonfunctional compatibility shim")
	}
}

func TestReportGuardOutcomeSurfacesRejectionWithoutLeakingToken(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/api/sentinel/action/guard":
			writeJSON(t, writer, http.StatusOK, governedGuardResponse("allowed"))
		case "/api/sentinel/action/guard/report":
			writeJSON(t, writer, http.StatusConflict, map[string]string{
				"detail": "permit-secret-501 must never appear in the client error",
			})
		}
	}))
	defer server.Close()

	client := newTestClient(t, server, 1)
	permit, err := client.Guard(context.Background(), "refund.create", nil, "refund:ledger-501", "refund-agent")
	if err != nil {
		t.Fatalf("Guard() error = %v", err)
	}
	_, err = client.ReportGuardOutcome(context.Background(), permit, GuardOutcomeReport{
		ReportID: "40000000-0000-4000-8000-000000000551",
		Outcome:  "success",
	})
	var reportError *OutcomeReportError
	if !errors.As(err, &reportError) {
		t.Fatalf("ReportGuardOutcome() error = %T %v", err, err)
	}
	if reportError.ReportID != "40000000-0000-4000-8000-000000000551" {
		t.Fatalf("OutcomeReportError.ReportID = %q", reportError.ReportID)
	}
	if strings.Contains(err.Error(), "permit-secret-501") {
		t.Fatalf("ReportGuardOutcome() leaked permit token: %v", err)
	}
}
