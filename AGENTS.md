# AGENTS.md — Autonomous Agent Guide for `pearl-pool-proxy`

This repository implements **Pearl Pool Proxy v1** (`github.com/NRGdigital/pearl-pool-proxy`), a zero-dependency Go 1.22+ Stratum V1 auditing proxy for the **Pearl Observer** ecosystem.

## Build & Verification Commands

- **Vet**: `go vet ./...`
- **Unit & Integration Tests**: `go test -v ./...`
- **Build Windows Binary**: `go build -o pearl-pool-proxy.exe ./cmd/pearl-pool-proxy`
- **Build Linux Binary**: `GOOS=linux GOARCH=amd64 go build -o pearl-pool-proxy ./cmd/pearl-pool-proxy`

Zero third-party Go modules are permitted. Keep `go.mod` free of external `require` entries.

## Autonomous Audit Workflow

1. **Launch proxy** before starting (or restarting) the miner:
   ```sh
   ./pearl-pool-proxy --listen 0.0.0.0:3333 --upstream stratum+tcp://prl.gpupool.org:3336 --wallet <EXPECTED_PRL_WALLET> --bzminer-url http://127.0.0.1:4014
   ```
   `binary_sha256` is auto-resolved from the running miner executable on Windows/Linux (or pass `--miner-bin <path>` explicitly).
2. **Verify liveness**: `GET http://127.0.0.1:3334/health` returns `status: "ok"` and `active_sessions`.
3. **Point miner at proxy**: configure the miner pool URL to `stratum+tcp://127.0.0.1:3333` with its HTTP API enabled on `127.0.0.1:4014` (or match `--bzminer-url`).
4. **Inspect live telemetry via MCP** (`POST http://127.0.0.1:3334/mcp`):
   - Call `get_live_audit` to verify:
     - `stratum.shares_accepted > 0`
     - `stratum.shares_dropped_stale_local` and `shares_dropped_duplicate_local`
     - `stratum.wallet_switch_alerts` is empty (or document observed unauthorized wallets)
     - `hashrate_reconciliation.miner_vs_proxy_ratio` is close to `1.00`
   - Call `check_devfee_bypass` (`{"scan_now": true}`) to confirm whether the miner process has any external TCP sockets bypassing `127.0.0.1:3333`.
5. **Save & submit signed receipt**:
   - Use `submit_audit_receipt` with `{"dry_run": true}` to persist `audit_receipt_<id>.json` locally without uploading, or `{"dry_run": false}` to POST directly to `https://api.pearl.observer/v1/audits`.

## Package Layout

- `cmd/pearl-pool-proxy/main.go`: CLI startup, signal handling, scheduled `--audit-duration` submission.
- `internal/config`: Flag parsing, upstream TCP/TLS URL normalization, `--miner-bin` SHA-256 attestation.
- `internal/stratum`: 4 MiB line framing, dual-dialect parser (GPUpool Pearl object + classic Stratum V1 arrays), exact Pearl work/difficulty math, stale/dup local dropping, wallet-switch alerting, RTT accounting.
- `internal/bzminer`: `/api/snapshot` + `/status` fallback HTTP poller + optional pool API poller.
- `internal/watchdog`: Windows (`tasklist` + `netstat -ano` + Win32 `QueryFullProcessImageNameW` / PowerShell fallback) and Linux (`ss -tnp` + `/proc/<pid>/exe`) outbound bypass & binary-attestation detector.
- `internal/audit`: Thread-safe telemetry aggregator (`timeseries`, `pearls_won`, `links`), background `api.pearl.observer` chain/won-pearl tracker (`chain.go`), `pearl.audit.v1` canonical JSON serializer, SHA-256 verification, atomic receipt persistence, and HTTP submitter.
- `internal/mcp`: Local HTTP server (`/health`, `/audit/live`, `/mcp` Streamable HTTP JSON-RPC 2.0 supporting MCP `2026-07-28` `server/discover` and `2025-11-25` `initialize`, plus zero-CDN MCP App `ui://pearl-observer/live-audit.html`).

## Protocol Invariants (Do Not Break)

- **Canonical `receipt_sha256`**: Computed over recursively key-sorted compact UTF-8 JSON with `receipt_sha256` omitted and HTML escaping disabled (`SetEscapeHTML(false)`). Any change to canonicalization must preserve exact parity with `PEARL.observer`'s TypeScript verifier.
- **4 MiB Stratum line framing**: Pearl V3 plain-proof shares can exceed 1–2 MB. Never replace `ReadLineBounded` with default `bufio.Scanner`.
- **Watchdog bypass filtering**: Never ignore an external public IP solely because its remote port equals `--listen` port; only ignore local/loopback proxy & API ports.
