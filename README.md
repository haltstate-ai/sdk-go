# HaltState Go SDK (preview)

Implements the contract in `docs/haltstate/sdk/SDK_CONTRACT.md` with a minimal stdlib-only client.

## Status
- Core flows: `Check`, `Guard`, `GuardReport` (best-effort), `Report`, `WaitForApproval`, `OnApproval` (SSE listener with reconnect), `GetApprovalsSince`, `StartKillSwitch`, `Close`.
- Error types follow the contract (`ApprovalPending`, `ActionDenied`, etc.).
- HTTP: `net/http` with retries on 429, fail-open option on network errors.
- SSE: simple EventSource-compatible reader with tenant_id query and auth headers.

## Usage (sketch)
```go
import (
    "context"
    "log"
    hs "github.com/haltstate-ai/sdk-go"
)

func main() {
    client, err := hs.NewClient(hs.Config{
        TenantID: "your-tenant",
        APIKey:   "hs_...",
    })
    if err != nil { log.Fatal(err) }
    defer client.Close()

    ctx := context.Background()
    res, err := client.Check(ctx, "payment.execute", map[string]interface{}{"amount": 500})
    if err != nil { log.Fatal(err) }
    if res.Allowed() {
        // do work
        client.Report(ctx, res, "success", nil)
    }
}
```

## TODO
- Add typed params helpers and richer backoff tuning.
- Add tests with a mock server that exercises the 10 contract scenarios.
- Run `gofmt`/`go vet`/`go test` once Go toolchain is available (not present in this environment).
