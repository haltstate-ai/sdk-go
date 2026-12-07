package haltstate

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

const (
	pfReadID    = "11111111-1111-4111-8111-111111111111"
	pfReplyID   = "22222222-2222-4222-8222-222222222222"
	pfBodyHash  = "1a1c7876e092fb03f665d8d4b30c49dfde77e9f08dce9000d0f60e196bff9416"
	pfReadHash  = "8e571223d6acc342588c8729f7c95d1383f1e174292a053aa16a0850c8c44f20"
	pfReplyHash = "40020f7755ecb8dd73f61d388651184e26831aa992b2a33f72b56d7dc363dd41"
	pfToken     = "hs_prr_" + "fixture_" + "00000000000000000000000000000000000"
)

func pfResponse(phase, decision string, replay bool) map[string]any {
	id, digest, operation := pfReadID, pfReadHash, "op-1"
	var parent, reply any
	if phase == "reply" {
		id, digest, parent, reply, operation = pfReplyID, pfReplyHash, pfReadID, pfBodyHash, "op-2"
	}
	const generated = "2020-01-01T00:00:00+00:00"
	receipt := map[string]any{
		"schema_version": "haltstate.private-read-reply.v1", "receipt_id": id, "export_id": id,
		"tenant_id": "t-1", "agent_id": "agent", "operation_id": operation, "phase": phase,
		"decision": decision, "reason_code": "policy", "read_receipt_id": parent,
		"reply_sha256": reply, "request_sha256": digest, "generated_at": generated, "expires_at": "2099-01-01T00:00:00Z",
		"integrity": map[string]any{"algorithm": "SHA-256", "evidence_mode": "signed", "signed_at": generated},
		"signature": map[string]any{"algorithm": "Ed25519", "value": base64.StdEncoding.EncodeToString(make([]byte, 64)),
			"signing_key_id": "fixture", "signed_at": generated,
			"manifest": map[string]any{"schema_version": "haltstate.inline-proof-export.v1", "tenant_id": "t-1", "export_id": id,
				"signer": map[string]any{"key_id": "fixture", "public_key_fingerprint": strings.Repeat("b", 64)}}},
	}
	pfStamp(receipt)
	return map[string]any{"receipt": receipt, "decision": decision, "receipt_id": id, "may_proceed": decision == "ALLOW" && !replay, "replay": replay}
}

func pfStamp(r map[string]any) {
	p := make(map[string]any)
	for k, v := range r {
		if k != "signature" && k != "integrity" {
			p[k] = v
		}
	}
	b, _ := json.Marshal(p)
	hash := fmt.Sprintf("%x", sha256.Sum256(b))
	sig := r["signature"].(map[string]any)
	sig["manifest"].(map[string]any)["payload_sha256"] = hash
	sig["hash"], r["integrity"].(map[string]any)["hash"] = "sha256:"+hash, hash
}

func pfTestClient(t *testing.T, transport roundTripFunc) *PrivateFlowClient {
	t.Helper()
	c, err := NewPrivateFlowClient("https://governance.test/ops/", pfToken)
	if err != nil {
		t.Fatal(err)
	}
	c.httpClient.Transport = transport
	return c
}

func pfHTTP(raw string) *http.Response {
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(raw))}
}

func TestPrivateFlowAuthorizationIsBoundToScopeAndExactReplyBytes(t *testing.T) {
	for _, phase := range []string{"read", "reply"} {
		t.Run(phase, func(t *testing.T) {
			scope := PrivateFlowScope{"op-1", "ac-1", "ac-1", "msg-1"}
			if phase == "reply" {
				scope.OperationID = "op-2"
			}
			calls := 0
			c := pfTestClient(t, func(req *http.Request) (*http.Response, error) {
				calls++
				if req.Method != "POST" || req.URL.String() != "https://governance.test/ops/api/haltstate/private-flow/"+phase || req.Header.Get("Authorization") != "Bearer "+pfToken || req.Header.Get("Content-Type") != "application/json" {
					t.Fatalf("unexpected authorization request")
				}
				want := map[string]string{"operation_id": "op-1", "subject_account": "ac-1", "resource_account": "ac-1", "resource_id": "msg-1"}
				if phase == "reply" {
					want["operation_id"], want["read_receipt_id"], want["reply_sha256"] = "op-2", pfReadID, pfBodyHash
				}
				var got map[string]string
				if err := json.NewDecoder(req.Body).Decode(&got); err != nil || !reflect.DeepEqual(got, want) {
					t.Fatalf("wrong authorization body: %v", got)
				}
				raw, _ := json.Marshal(pfResponse(phase, "ALLOW", false))
				return pfHTTP(string(raw)), nil
			})
			var got PrivateFlowResult
			var err error
			if phase == "reply" {
				got, err = c.Reply(context.Background(), scope, pfReadID, []byte("reply!"))
			} else {
				got, err = c.Read(context.Background(), scope)
			}
			if err != nil || !got.MayProceed || got.Receipt["phase"] != phase || got.Decision != "ALLOW" || calls != 1 {
				t.Fatalf("no fresh %s grant: %v", phase, err)
			}
		})
	}
}

func TestPrivateFlowDenialsAndExpiredReplaysNeverProceed(t *testing.T) {
	for _, tc := range []struct {
		decision string
		replay   bool
	}{{"DENY", false}, {"DENY", true}, {"ALLOW", true}} {
		v := pfResponse("read", tc.decision, tc.replay)
		if tc.replay {
			v["receipt"].(map[string]any)["expires_at"] = "2021-01-01T00:00:00Z"
			pfStamp(v["receipt"].(map[string]any))
		}
		b, _ := json.Marshal(v)
		c := pfTestClient(t, func(*http.Request) (*http.Response, error) { return pfHTTP(string(b)), nil })
		result, err := c.Read(context.Background(), PrivateFlowScope{"op-1", "ac-1", "ac-1", "msg-1"})
		if err != nil || result.MayProceed || result.Replay != tc.replay || result.ReceiptID != pfReadID {
			t.Fatalf("lost non-authorizing evidence: %v", err)
		}
	}
}

func TestPrivateFlowRejectsMalformedOrMisboundGrant(t *testing.T) {
	for name, mutate := range map[string]func(map[string]any, map[string]any){
		"contradiction":      func(v, r map[string]any) { v["replay"] = true },
		"string bool":        func(v, r map[string]any) { v["may_proceed"] = "true" },
		"absent replay":      func(v, r map[string]any) { delete(v, "replay") },
		"decision mismatch":  func(v, r map[string]any) { r["decision"] = "DENY" },
		"missing receipt id": func(v, r map[string]any) { delete(v, "receipt_id") },
		"id mismatch":        func(v, r map[string]any) { r["receipt_id"] = pfReplyID },
		"wrong scope":        func(v, r map[string]any) { r["request_sha256"] = pfReplyHash },
		"wrong operation":    func(v, r map[string]any) { r["operation_id"] = "else" },
		"wrong phase":        func(v, r map[string]any) { r["phase"] = "reply" },
		"missing parent":     func(v, r map[string]any) { delete(r, "read_receipt_id") },
		"wrong reply":        func(v, r map[string]any) { r["reply_sha256"] = pfBodyHash },
		"unsigned":           func(v, r map[string]any) { delete(r, "signature") },
		"short signature":    func(v, r map[string]any) { r["signature"].(map[string]any)["value"] = "AA==" },
		"altered reason":     func(v, r map[string]any) { r["reason_code"] = "altered" },
		"future grant": func(v, r map[string]any) {
			r["generated_at"] = "2098-01-01T00:00:00Z"
			r["signature"].(map[string]any)["signed_at"] = r["generated_at"]
			r["integrity"].(map[string]any)["signed_at"] = r["generated_at"]
			pfStamp(r)
		},
		"stale": func(v, r map[string]any) { r["expires_at"] = "2021-01-01T00:00:00Z" },
	} {
		t.Run(name, func(t *testing.T) {
			v := pfResponse("read", "ALLOW", false)
			mutate(v, v["receipt"].(map[string]any))
			b, _ := json.Marshal(v)
			c := pfTestClient(t, func(*http.Request) (*http.Response, error) { return pfHTTP(string(b)), nil })
			res, err := c.Read(context.Background(), PrivateFlowScope{"op-1", "ac-1", "ac-1", "msg-1"})
			if err == nil || res.MayProceed {
				t.Fatal("invalid grant accepted")
			}
		})
	}
}

func TestPrivateFlowRejectsDuplicateFieldsAndTrailingJSON(t *testing.T) {
	b, _ := json.Marshal(pfResponse("read", "ALLOW", false))
	for _, raw := range []string{string(b) + "{}", strings.Replace(string(b), `"may_proceed":true`, `"may_proceed":false,"may_proceed":true`, 1)} {
		c := pfTestClient(t, func(*http.Request) (*http.Response, error) { return pfHTTP(raw), nil })
		if r, err := c.Read(context.Background(), PrivateFlowScope{"op-1", "ac-1", "ac-1", "msg-1"}); err == nil || r.MayProceed {
			t.Fatal("ambiguous grant accepted")
		}
	}
}

func TestPrivateFlowNeverFollowsRedirectsOrRetries(t *testing.T) {
	for _, status := range []int{307, 429, 503} {
		calls := 0
		c := pfTestClient(t, func(*http.Request) (*http.Response, error) {
			calls++
			response := pfHTTP("{}")
			response.StatusCode = status
			response.Header.Set("Location", "https://governance.test/untrusted")
			return response, nil
		})
		r, err := c.Read(context.Background(), PrivateFlowScope{"op-1", "ac-1", "ac-1", "msg-1"})
		if err == nil || calls != 1 || r.MayProceed {
			t.Fatalf("status %d resulted in %d calls", status, calls)
		}
	}
}

func TestPrivateFlowRejectsUnsafeCredentialsAndScopeBeforeSending(t *testing.T) {
	for _, base := range []string{"http://external.test", "https://u@external.test", "https://external.test/?q", "https://external.test/#f", "file://example.test/tmp"} {
		if _, err := NewPrivateFlowClient(base, pfToken); err == nil {
			t.Fatalf("accepted %s", base)
		}
	}
	if _, err := NewPrivateFlowClient("https://example.test/ops", "ordinary-tenant-key"); err == nil {
		t.Fatal("missing scoped credential")
	}
	c := pfTestClient(t, func(*http.Request) (*http.Response, error) { t.Fatal("invalid request transmitted"); return nil, nil })
	if _, err := c.Read(context.Background(), PrivateFlowScope{"op-1", "ac-1", "ac-2", " msg "}); err == nil {
		t.Fatal("accepted invalid scope")
	}
	if _, err := c.Reply(context.Background(), PrivateFlowScope{"op-1", "ac-1", "ac-2", "msg-1"}, "", []byte("!")); err == nil {
		t.Fatal("accepted missing parent")
	}
}
