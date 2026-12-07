package haltstate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// PrivateFlowClient requests authorization only. Construct it on a trusted
// server using a dedicated, scoped credential, never a browser or tenant API key.
type PrivateFlowClient struct {
	baseURL    string
	credential string
	httpClient *http.Client
}

// PrivateFlowScope names one phase's stable operation and resource. The reply
// uses a new OperationID but repeats the trusted subject, account and resource.
type PrivateFlowScope struct {
	OperationID     string
	SubjectAccount  string
	ResourceAccount string
	ResourceID      string
}

// PrivateFlowResult contains the service's evidence. Only MayProceed, with a
// nil error, permits the immediate business action; an ALLOW replay does not.
type PrivateFlowResult struct {
	Decision   Decision
	MayProceed bool
	Replay     bool
	ReceiptID  string
	Receipt    map[string]any
}

var (
	privateID          = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	privateSHA         = regexp.MustCompile(`^[a-f0-9]{64}$`)
	privateCredential  = regexp.MustCompile(`^hs_prr_[A-Za-z0-9_-]{43}$`)
	errPrivateResponse = errors.New("invalid private-flow authorization response")
)

// NewPrivateFlowClient never inherits a generic client's fail-open, retry or
// auth settings. BaseURL must use HTTPS (HTTP is allowed only on loopback).
func NewPrivateFlowClient(baseURL, scopedCredential string) (*PrivateFlowClient, error) {
	u, err := url.Parse(baseURL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.ForceQuery || u.RawQuery != "" || strings.Contains(baseURL, "#") ||
		(u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "localhost" || net.ParseIP(u.Hostname()).IsLoopback()))) {
		return nil, errors.New("private-flow requires HTTPS or explicit loopback HTTP without userinfo, query or fragment")
	}
	if !privateCredential.MatchString(scopedCredential) {
		return nil, errors.New("a dedicated private-flow credential is required")
	}
	return &PrivateFlowClient{baseURL: strings.TrimRight(u.String(), "/"), credential: scopedCredential, httpClient: &http.Client{
		Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// String omits the credential from ordinary client logging.
func (c PrivateFlowClient) String() string   { return "PrivateFlowClient{credential: [redacted]}" }
func (c PrivateFlowClient) GoString() string { return c.String() }

// Read asks once for authority to read the named private resource. It does
// not access the resource.
func (c *PrivateFlowClient) Read(ctx context.Context, scope PrivateFlowScope) (PrivateFlowResult, error) {
	return c.authorize(ctx, scope, "read", "", "")
}

// Reply asks once for authority to send exactly replyBytes. Only their SHA-256
// digest leaves this helper. The caller owns the actual send and its idempotency.
func (c *PrivateFlowClient) Reply(ctx context.Context, scope PrivateFlowScope, readReceiptID string, replyBytes []byte) (PrivateFlowResult, error) {
	if !canonicalPrivateUUID(readReceiptID) {
		return PrivateFlowResult{}, errors.New("invalid private-flow read receipt ID")
	}
	digest := sha256.Sum256(replyBytes)
	return c.authorize(ctx, scope, "reply", readReceiptID, hex.EncodeToString(digest[:]))
}

func canonicalPrivateUUID(value string) bool {
	return isValidUUID(value) && strings.ToLower(value) == value
}

func (c *PrivateFlowClient) authorize(ctx context.Context, scope PrivateFlowScope, phase, parent, replyHash string) (PrivateFlowResult, error) {
	var zero PrivateFlowResult
	body := map[string]string{"operation_id": scope.OperationID, "subject_account": scope.SubjectAccount, "resource_account": scope.ResourceAccount, "resource_id": scope.ResourceID}
	for _, id := range body {
		if !privateID.MatchString(id) {
			return zero, errors.New("invalid private-flow scope identifier")
		}
	}
	if phase == "reply" {
		body["read_receipt_id"], body["reply_sha256"] = parent, replyHash
	}
	// encoding/json orders map keys; all values use the contract's ASCII alphabet.
	wire, err := json.Marshal(body)
	if err != nil {
		return zero, err
	}
	binding := sha256.Sum256(wire)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/haltstate/private-flow/"+phase, bytes.NewReader(wire))
	if err != nil {
		return zero, errors.New("cannot create private-flow request")
	}
	req.Header.Set("Authorization", "Bearer "+c.credential)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return zero, errors.New("private-flow service unavailable")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return zero, fmt.Errorf("private-flow service returned HTTP %d", resp.StatusCode)
	}
	const limit = 256 * 1024
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(raw) > limit || !utf8.Valid(raw) {
		return zero, errPrivateResponse
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	value, err := privateFlowJSON(d, 0)
	if err != nil {
		return zero, errPrivateResponse
	}
	if _, err = d.Token(); err != io.EOF {
		return zero, errPrivateResponse
	}
	outer, _ := value.(map[string]any)
	return decodePrivateResult(outer, phase, scope.OperationID, parent, replyHash, hex.EncodeToString(binding[:]), time.Now())
}

// The standard map decoder accepts duplicate object keys. Reject ambiguous
// envelopes, including nested receipt fields, before consulting any grant.
func privateFlowJSON(d *json.Decoder, depth int) (any, error) {
	if depth > 32 {
		return nil, errPrivateResponse
	}
	v, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch v {
	case json.Delim('{'):
		m := map[string]any{}
		for d.More() {
			k, err := d.Token()
			if err != nil {
				return nil, err
			}
			key, ok := k.(string)
			if !ok {
				return nil, errPrivateResponse
			}
			if _, present := m[key]; present {
				return nil, errPrivateResponse
			}
			m[key], err = privateFlowJSON(d, depth+1)
			if err != nil {
				return nil, err
			}
		}
		end, err := d.Token()
		if err != nil || end != json.Delim('}') {
			return nil, errPrivateResponse
		}
		return m, nil
	case json.Delim('['):
		a := []any{}
		for d.More() {
			item, err := privateFlowJSON(d, depth+1)
			if err != nil {
				return nil, err
			}
			a = append(a, item)
		}
		end, err := d.Token()
		if err != nil || end != json.Delim(']') {
			return nil, errPrivateResponse
		}
		return a, nil
	default:
		return v, nil
	}
}

func privateText(m map[string]any, key string) string { s, _ := m[key].(string); return s }

func decodePrivateResult(outer map[string]any, phase, operationID, parent, replyHash, binding string, now time.Time) (PrivateFlowResult, error) {
	var zero PrivateFlowResult
	decision := privateText(outer, "decision")
	proceed, pok := outer["may_proceed"].(bool)
	replay, rok := outer["replay"].(bool)
	if !pok || !rok || (decision != "ALLOW" && decision != "DENY") || proceed != (decision == "ALLOW" && !replay) {
		return zero, errPrivateResponse
	}
	id := privateText(outer, "receipt_id")
	r, _ := outer["receipt"].(map[string]any)
	if !canonicalPrivateUUID(id) || r["schema_version"] != "haltstate.private-read-reply.v1" || r["receipt_id"] != id || r["export_id"] != id ||
		r["operation_id"] != operationID || r["phase"] != phase || r["request_sha256"] != binding || r["decision"] != decision ||
		strings.TrimSpace(privateText(r, "reason_code")) == "" || strings.TrimSpace(privateText(r, "agent_id")) == "" || strings.TrimSpace(privateText(r, "tenant_id")) == "" {
		return zero, errPrivateResponse
	}
	readValue, hasRead := r["read_receipt_id"]
	replyValue, hasReply := r["reply_sha256"]
	if !hasRead || !hasReply || (phase == "read" && (readValue != nil || replyValue != nil)) ||
		(phase == "reply" && (readValue != parent || replyValue != replyHash)) {
		return zero, errPrivateResponse
	}
	generated, e1 := time.Parse(time.RFC3339Nano, privateText(r, "generated_at"))
	expires, e2 := time.Parse(time.RFC3339Nano, privateText(r, "expires_at"))
	_, startOffset := generated.Zone()
	_, endOffset := expires.Zone()
	if e1 != nil || e2 != nil || startOffset != 0 || endOffset != 0 || !expires.After(generated) ||
		(proceed && (now.Before(generated) || !now.Before(expires))) || !privateSignedEnvelope(r) {
		return zero, errPrivateResponse
	}
	return PrivateFlowResult{Decision: Decision(decision), MayProceed: proceed, Replay: replay, ReceiptID: id, Receipt: r}, nil
}

// This checks the structure and cross-field bindings received over the trusted
// connection. Independent cryptographic verification needs a pinned signer key.
func privateSignedEnvelope(r map[string]any) bool {
	sig, _ := r["signature"].(map[string]any)
	integrity, _ := r["integrity"].(map[string]any)
	m, _ := sig["manifest"].(map[string]any)
	signer, _ := m["signer"].(map[string]any)
	signature := privateText(sig, "value")
	decoded, err := base64.StdEncoding.Strict().DecodeString(signature)
	payload := make(map[string]any, len(r))
	for k, v := range r {
		if k != "signature" && k != "integrity" {
			payload[k] = v
		}
	}
	var canonical bytes.Buffer
	enc := json.NewEncoder(&canonical)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(payload); err != nil {
		return false
	}
	hash := fmt.Sprintf("%x", sha256.Sum256(bytes.TrimSuffix(canonical.Bytes(), []byte{'\n'})))
	key := privateText(signer, "key_id")
	generated := privateText(r, "generated_at")
	return err == nil && len(decoded) == 64 && base64.StdEncoding.EncodeToString(decoded) == signature &&
		sig["algorithm"] == "Ed25519" && m["schema_version"] == "haltstate.inline-proof-export.v1" &&
		m["export_id"] == privateText(r, "export_id") && m["tenant_id"] == privateText(r, "tenant_id") &&
		m["payload_sha256"] == hash && strings.TrimSpace(key) != "" && privateSHA.MatchString(privateText(signer, "public_key_fingerprint")) &&
		sig["signing_key_id"] == key && sig["hash"] == "sha256:"+hash && sig["signed_at"] == generated &&
		integrity["evidence_mode"] == "signed" && integrity["algorithm"] == "SHA-256" && integrity["hash"] == hash && integrity["signed_at"] == generated
}
