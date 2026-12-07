package haltstate

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func TestRecordObservationRetriesStableEnvelopeAndReturnsReceipt(t *testing.T) {
	var mu sync.Mutex
	var bodies []map[string]interface{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/haltstate/evidence/observations" {
			t.Fatalf("path = %s", r.URL.Path)
		}
		var body map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		bodies = append(bodies, body)
		attempt := len(bodies)
		mu.Unlock()
		if attempt == 1 {
			writeJSON(t, w, http.StatusServiceUnavailable, map[string]string{"detail": "later"})
			return
		}
		writeJSON(t, w, http.StatusOK, map[string]interface{}{
			"evidence_id": "observation:1", "activity_id": "activity-1", "record_state": "recorded",
			"content_state": "available", "governance_state": "not_evaluated", "duplicate": false,
		})
	}))
	defer server.Close()
	client := newTestClient(t, server, 1)
	receipt, err := client.RecordObservation(context.Background(), Observation{
		AgentID: "signal-x", EventID: "message-7:input", Action: "x.post.create", Direction: "input",
		EvidenceContext:    map[string]string{"message_id": "message-7", "activity_id": "activity-1"},
		ExternalReferences: []ExternalReference{{Kind: "url", Value: "https://example.test/post/7"}},
		Content:            []byte(`{"content":"public text","title":"hello"}`),
	})
	if err != nil {
		t.Fatalf("RecordObservation() error = %v", err)
	}
	if receipt.EvidenceID != "observation:1" || receipt.GovernanceState != "not_evaluated" {
		t.Fatalf("receipt = %#v", receipt)
	}
	if len(bodies) != 2 || !reflect.DeepEqual(bodies[0], bodies[1]) {
		t.Fatalf("retry changed envelope: %#v", bodies)
	}
	if _, ok := bodies[0]["tenant_id"]; ok {
		t.Fatal("caller tenant leaked into observation body")
	}
	if _, ok := bodies[0]["decision"]; ok {
		t.Fatal("observation manufactured a policy decision")
	}
	want := base64.StdEncoding.EncodeToString([]byte(`{"content":"public text","title":"hello"}`))
	if bodies[0]["content_base64"] != want {
		t.Fatalf("content_base64 = %#v", bodies[0]["content_base64"])
	}
}

func TestRecordObservationRejectsOversizeBeforeTransport(t *testing.T) {
	called := false
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	defer server.Close()
	client := newTestClient(t, server, 1)
	_, err := client.RecordObservation(context.Background(), Observation{AgentID: "a", EventID: "e", Action: "message", Direction: "event", Content: []byte(strings.Repeat("x", maxObservationContentBytes+1))})
	if err == nil || !strings.Contains(err.Error(), "256 KiB") {
		t.Fatalf("error = %v", err)
	}
	if called {
		t.Fatal("oversize observation reached transport")
	}
}

func TestRecordObservationDoesNotRetryConflict(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		writeJSON(t, w, http.StatusConflict, map[string]string{"detail": "event_id_conflict"})
	}))
	defer server.Close()
	client := newTestClient(t, server, 2)
	_, err := client.RecordObservation(context.Background(), Observation{AgentID: "a", EventID: "stable", Action: "message", Direction: "event"})
	if err == nil {
		t.Fatal("expected conflict error")
	}
	if calls != 1 {
		t.Fatalf("calls = %d, want 1", calls)
	}
}

func TestEvidenceCheckAutomaticallyCapturesOnlySafePublicInput(t *testing.T) {
	var requests []map[string]interface{}
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, r.URL.Path)
		requests = append(requests, body)
		switch r.URL.Path {
		case "/api/sentinel/action/check":
			writeJSON(t, w, 200, map[string]interface{}{"decision": "ALLOW", "evidence_id": "sentinel_action:one"})
		case "/api/haltstate/evidence/attachments":
			writeJSON(t, w, 200, map[string]interface{}{"state": "available", "attachment_id": body["attachment_id"]})
		default:
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
	}))
	defer server.Close()
	client := newTestClient(t, server, 0)
	checked, err := client.CheckWithEvidence(context.Background(), "x.post.create", map[string]interface{}{"title": "Hello", "content": "Public", "api_key": "SECRET", "prompt": "PRIVATE", "history": []string{"PRIVATE"}}, EvidenceContext{CorrelationID: "corr-1"}, "signal-x")
	if err != nil {
		t.Fatal(err)
	}
	if checked.InputCapture == nil || checked.InputCapture.State != "available" {
		t.Fatalf("capture=%#v state=%q", checked.InputCapture, checked.CaptureState)
	}
	if !reflect.DeepEqual(paths, []string{"/api/sentinel/action/check", "/api/haltstate/evidence/attachments"}) {
		t.Fatalf("paths=%v", paths)
	}
	encoded := requests[1]["content_base64"].(string)
	raw, _ := base64.StdEncoding.DecodeString(encoded)
	var captured map[string]interface{}
	_ = json.Unmarshal(raw, &captured)
	if !reflect.DeepEqual(captured, map[string]interface{}{"content": "Public", "title": "Hello"}) {
		t.Fatalf("captured=%#v", captured)
	}
}

func TestEvidenceCheckCaptureFailureDoesNotRepeatBusinessCall(t *testing.T) {
	checkCalls := 0
	captureCalls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/sentinel/action/check" {
			checkCalls++
			writeJSON(t, w, 200, map[string]interface{}{"decision": "ALLOW", "evidence_id": "sentinel_action:one"})
			return
		}
		captureCalls++
		writeJSON(t, w, 503, map[string]string{"detail": "unavailable"})
	}))
	defer server.Close()
	client := newTestClient(t, server, 0)
	checked, err := client.CheckWithEvidence(context.Background(), "x.post.create", map[string]interface{}{"content": "Public"}, EvidenceContext{CorrelationID: "corr-1"}, "signal-x")
	if err != nil {
		t.Fatal(err)
	}
	if checkCalls != 1 {
		t.Fatalf("check calls=%d", checkCalls)
	}
	if captureCalls != 1 {
		t.Fatalf("capture calls=%d", captureCalls)
	}
	if checked.InputCapture == nil || checked.InputCapture.State != "error" {
		t.Fatalf("capture=%#v", checked.InputCapture)
	}
}
