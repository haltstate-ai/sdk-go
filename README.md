# HaltState Go SDK (preview)

HaltState checks an AI agent's actions against policy before they run.
It allows the action, blocks it, or holds it for a person to review.
HaltState signs each decision as a Proof Pack that can be verified offline.

[HaltState](https://haltstate.ai) · [Documentation](https://haltstate.ai/haltstate/docs/)

Every HaltState plan starts with a 14-day trial.

[Go SDK guide](https://haltstate.ai/haltstate/docs/go-sdk)

## Installation

From a Go module, install the current stable SDK:

```bash
go get github.com/haltstate-ai/sdk-go@v1.0.1
```

To use this checkout, add the module requirement and a local replacement:

```bash
go mod edit -require=github.com/haltstate-ai/sdk-go@v0.0.0
go mod edit -replace=github.com/haltstate-ai/sdk-go=../sdk-go
```

## Status
- Core flows: `Check`, `Guard`, `GuardWithOptions`, `ReportGuardOutcome`, `Report`, `WaitForApproval`, `OnApproval` (SSE listener with reconnect), `GetApprovalsSince`, `StartKillSwitch`, `Close`.
- Error types follow the contract (`ApprovalPending`, `ActionDenied`, etc.).
- HTTP: `net/http` with retries on 429. Configured fail-open compatibility applies to `Check` and advisory background flows; `Guard` always fails closed on request, authentication, conflict, and response errors.
- SSE: simple EventSource-compatible reader with tenant_id query and auth headers.
- Governed permits retain the operation, policy, resource, risk, token, and expiry identity returned by HaltState. Audit and default formatting omit the permit token.
- Outcome retries reuse one report ID and require a durable receipt. `already_started` and `completed` guard responses never return an executable permit.
- An optional `Config.IdempotencyEpoch` admits omitted guard keys into the active replay namespace as `hsr1:<epoch>:<uuidv4>`.

## Replay-ledger cutover and idempotency keys

Configure `IdempotencyEpoch` only after the controlled replay-ledger cutover:
first quiesce guarded callers, schedulers, and retry workers; then close guard
ingress, stop legacy API workers, and drain or reconcile pre-replay requests.
Apply the replay migration, deploy the matching API and SDK configuration to
every worker while ingress is closed, run the delayed/replay smoke checks, then
reopen. Use the exact epoch
issued by the activated HaltState database. The SDK validates it as a UUID and
canonicalizes hexadecimal letters to lowercase. Once any epoch-scoped work has
been admitted, do not roll workers back to a pre-replay guard binary under open
ingress; remain fail closed and use the forward-compatible recovery plan.

When `Guard` or `GuardWithOptions` receives an empty idempotency key and an
epoch is configured, the SDK generates a fresh
`hsr1:<idempotency_epoch>:<uuidv4>` key. Independent calls generate independent
keys, so delayed work and any operation that must resume with the same identity
should still create, persist, and pass an explicit stable key.

Every non-empty caller key is sent byte-for-byte unchanged, even when
`IdempotencyEpoch` is configured. This lets an operator deliberately retry or
reconcile queued pre-activation work without the SDK silently moving it into a
new replay namespace. When no epoch is configured, omitted keys retain the
pre-activation behavior and are sent as empty strings.

## Usage (sketch)
```go
import (
    "context"
    "log"
    hs "github.com/haltstate-ai/sdk-go"
)

func main() {
    const replayEpoch = "a0b1c2d3-e4f5-4a67-8b90-abcdef123456"
    client, err := hs.NewClient(hs.Config{
        TenantID:         "your-tenant",
        APIKey:           "YOUR_HALTSTATE_API_KEY",
        IdempotencyEpoch: replayEpoch,
    })
    if err != nil { log.Fatal(err) }
    defer client.Close()

    ctx := context.Background()
    destinationKey := "refund:order-501"
    guardKey := "hsr1:" + replayEpoch + ":" + destinationKey
    reportID := "40000000-0000-4000-8000-000000000501"
    permit, err := client.GuardWithOptions(
        ctx,
        "payment.refund",
        map[string]interface{}{"amount": 500},
        // Stable HaltState identity in the active replay namespace. Keep the
        // destination's own business idempotency key separately as needed.
        guardKey,
        hs.GuardOptions{
            AgentID:   "refund-agent",
            Resource:  "orders/501",
            RiskClass: "high",
        },
    )
    if err != nil { log.Fatal(err) }

    // Re-check immediately before a delayed external action.
    if err := permit.ValidateForExecution(); err != nil {
        log.Fatal(err)
    }
    if err := executeRefund(destinationKey); err != nil {
        message := err.Error()
        _, reportErr := client.ReportGuardOutcome(ctx, permit, hs.GuardOutcomeReport{
            ReportID: reportID,
            Outcome:  "error",
            Error:    &message,
        })
        if reportErr != nil { log.Fatal(reportErr) }
        log.Fatal(err)
    }
    receipt, err := client.ReportGuardOutcome(ctx, permit, hs.GuardOutcomeReport{
        ReportID: reportID,
        Outcome:  "success",
        Result:   map[string]interface{}{"refund_id": "refund-501"},
    })
    if err != nil {
        // Persist the exact permit/report envelope and retry only the report.
        // Keep the same ReportID after an uncertain transport failure.
        log.Fatal(err)
    }
    log.Printf("outcome receipt: %s", receipt.ReceiptEventID)
}
```

## TODO
- Add typed params helpers and richer backoff tuning.
- Expand the HTTP-boundary suite to the remaining non-guard contract scenarios.

## License

[MIT](LICENSE)
