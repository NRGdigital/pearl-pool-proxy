# Pearl Pool Proxy (`pearl-pool-proxy`)

Single-binary, **zero-external-dependency** Go 1.22+ Stratum V1 auditing proxy built under the **Pearl Observer** brand by **NRG Digital**.

Drop `pearl-pool-proxy` into any Windows or Linux mining rig folder, point your miner at `127.0.0.1:3333`, and autonomously audit pool honesty, stale-job efficiency, miner hashrate truthfulness, and hidden devfee bypass sockets — with a built-in Streamable HTTP **MCP server** at `http://127.0.0.1:3334/mcp`.

---

## Core Capabilities

1. **Low-Latency Stratum V1 Forwarding (`TCP_NODELAY` + TCP Keepalive)**
   - Sets `TCP_NODELAY` and 30s TCP keepalive on both miner and upstream sockets (`stratum+tcp://` and `stratum+ssl://` / `stratum+tls://`).
   - Supports **both** Pearl's GPUpool object dialect (with 4 MiB line framing for V3 plain proofs) and classic positional Stratum V1 pools.
2. **Local Stale-Job & Duplicate-Share Filtering**
   - Tracks active jobs per session and evicts superseded jobs immediately on `mining.notify` (`clean_jobs: true`).
   - Drops stale and duplicate `mining.submit` shares locally before they hit the upstream pool, replying with standard Stratum V1 JSON-RPC errors (`21` stale / `22` duplicate) so the rig avoids pool reject penalties.
3. **Full Stratum V1 Auditing & Pearl Work Math**
   - Captures `mining.subscribe` User-Agent (and falls back to BzMiner API version on authorize-first handshakes).
   - Verifies every `mining.authorize` (and wallet-prefixed `mining.submit`) against `--wallet`, logging and recording structured `wallet_switch_alerts` (observe-and-flag by default; opt-in strict blocking via `--block-unauthorized-wallet`).
   - Measures exact pool acknowledgement RTT (`min`, `avg`, `max`, `p95` ms).
   - Computes exact Pearl share work (`floor(2^256 / (target + 1))` when 256-bit `target` is signaled, or `diff * 2^256 / DIFF1` for scalar `mining.set_difficulty`), reporting `proxy_verified_hs` alongside raw `diff_per_sec`.
4. **3-Way Hashrate Reconciliation**
   - Polls BzMiner's local HTTP API (`http://127.0.0.1:4014/api/snapshot` with automatic `/status` fallback) and compares `miner_reported_hs` vs `proxy_verified_hs` (plus optional `--pool-api-url`).
5. **Cross-Platform OS Socket Watchdog (Hidden DevFee / Skimming Detection)**
   - **Windows**: `tasklist /FO CSV /NH` + `netstat -ano -p TCP`
   - **Linux**: `ss -tnp`
   - Flags any non-local outbound TCP connection from the monitored miner process (`bzminer` by default) bypassing the proxy — even if the external devfee server uses port `3333` or `443` — tracking diversion events, total seconds, percentage, and remote `ip:port` destinations.
6. **Signed `pearl.audit.v1` Receipts & Native Binary Attestation**
   - Automatically resolves the running miner executable's full path (native Win32 `QueryFullProcessImageNameW` with PowerShell/CIM fallback on Windows; `/proc/<pid>/exe` on Linux) and computes its SHA-256 once per PID when `--miner-bin` is omitted.
   - Saves canonical JSON receipts to `audit_receipt_<id>.json` with deterministic `receipt_sha256` and submits them to `https://api.pearl.observer/v1/audits` (manually via MCP or automatically after `--audit-duration`).
7. **Rolling Time-Series, Won-Pearl Tracking & Direct Explorer Links**
   - Records 1-minute rolling `timeseries` buckets (`ts`, `miner_reported_hs`, `proxy_verified_hs`, `avg_rtt_ms`, `bypass_active`), tracks `pearls_won` (shares meeting network difficulty or coinbase blocks indexed for `expected_wallet` via `api.pearl.observer`), and includes clickable `pearl.observer` deep links (`pool_mining_url`, `benchmarks_url`, `wallet_url`, `pearl_url`) in `/audit/live` and `get_live_audit`.
8. **Built-In Streamable HTTP MCP Endpoint & Interactive Dashboard (`127.0.0.1:3334`)**
   - `GET /health` — liveness & session count
   - `GET /audit/live` — full live audit snapshot (`timeseries`, `pearls_won`, `links`)
   - `POST /mcp` — Streamable HTTP JSON-RPC 2.0 MCP server supporting both MCP `2026-07-28` (`server/discover`) and `2025-11-25` (`initialize`), exposing `get_live_audit`, `check_devfee_bypass`, and `submit_audit_receipt`, plus a zero-CDN monochrome + rose MCP App dashboard at `ui://pearl-observer/live-audit.html` (`text/html;profile=mcp-app`).

---

## Quick Start

### Build (Zero Dependencies)

```powershell
go build -o pearl-pool-proxy.exe ./cmd/pearl-pool-proxy
```

Cross-compile for Linux amd64:

```powershell
$env:GOOS="linux"; $env:GOARCH="amd64"; go build -o pearl-pool-proxy ./cmd/pearl-pool-proxy
```

### Run With BzMiner (Windows Example)

1. Start `pearl-pool-proxy.exe`:

```powershell
.\pearl-pool-proxy.exe `
  --listen 0.0.0.0:3333 `
  --upstream stratum+tcp://prl.gpupool.org:3336 `
  --wallet prl1ppdrg3kh7226w5ttlrnj3jhxhwxl4arewhvgsjxu5d63vahudkneq4phzun `
  --bzminer-url http://127.0.0.1:4014 `
  --miner-bin C:\path\to\bzminer.exe
```

*(For TLS upstream pools such as `stratum+ssl://prl.gpupool.org:4445`, pass `--upstream stratum+ssl://prl.gpupool.org:4445`.)*

2. Point BzMiner at the local proxy:

```powershell
.\bzminer.exe -a pearl -p stratum+tcp://127.0.0.1:3333 `
  -w prl1ppdrg3kh7226w5ttlrnj3jhxhwxl4arewhvgsjxu5d63vahudkneq4phzun `
  --worker rig01 --set http_address=127.0.0.1 --set http_port=4014
```

3. Inspect live telemetry or call MCP tools:

```powershell
Invoke-RestMethod http://127.0.0.1:3334/health
Invoke-RestMethod http://127.0.0.1:3334/audit/live
```

---

## CLI Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--listen` | `0.0.0.0:3333` | Local Stratum V1 listen address |
| `--upstream` | `stratum+tcp://prl.gpupool.org:3336` | Upstream Stratum pool (`stratum+tcp://` or `stratum+ssl://`) |
| `--upstream-tls-insecure` | `false` | Skip TLS certificate verification on `stratum+ssl://` |
| `--wallet` | `prl1ppdrg3kh7226w5ttlrnj3jhxhwxl4arewhvgsjxu5d63vahudkneq4phzun` | Expected PRL wallet audited on every `mining.authorize` |
| `--api-listen` | `127.0.0.1:3334` | Local HTTP/MCP server address |
| `--report-url` | `https://api.pearl.observer/v1/audits` | Audit receipt submission endpoint |
| `--observer-url` | `https://pearl.observer` | Pearl Observer frontend base URL for deep links |
| `--observer-api-base` | `https://api.pearl.observer` | Pearl Observer API base URL for network difficulty & won-pearl tracking |
| `--no-observer-poll` | `false` | Disable background Pearl Observer chain/won-pearl polling |
| `--bzminer-url` | `http://127.0.0.1:4014` | BzMiner local API base URL (`/api/snapshot` -> `/status`) |
| `--pool-api-url` | `""` | Optional pool telemetry JSON URL for 3-way hashrate comparison |
| `--miner-proc` | `bzminer` | Process name substring tracked by OS socket watchdog |
| `--miner-bin` | `""` | Optional miner binary path for SHA-256 attestation |
| `--audit-duration` | `0` | Optional duration (e.g. `1h`) for scheduled receipt save & POST |
| `--receipt-dir` | `.` | Directory for `audit_receipt_<id>.json` files |
| `--pool-fee-pct` | `1.0` | Advertised pool fee % recorded in receipts |
| `--miner-devfee-pct` | `1.0` | Advertised miner devfee % recorded in receipts (BzMiner Pearl default: `1%`) |
| `--block-unauthorized-wallet` | `false` | Reject mismatched `mining.authorize` locally instead of observe-only |
| `--watchdog-interval` | `5s` | OS socket watchdog scan cadence |
| `--bzminer-interval` | `10s` | BzMiner API poll cadence |
| `--no-watchdog` | `false` | Disable OS socket watchdog |
| `--no-bzminer` | `false` | Disable BzMiner API poller |
| `--version` | `false` | Print version and exit |

---

## Local MCP Endpoint (`POST http://127.0.0.1:3334/mcp`)

| Tool | Arguments | Purpose |
| --- | --- | --- |
| `get_live_audit` | `{}` | Live Stratum counters, RTT, 3-way hashrate reconciliation, rolling 1-min `timeseries`, `pearls_won`, clickable `links`, and MCP App UI (`ui://pearl-observer/live-audit.html`) |
| `check_devfee_bypass` | `{"scan_now": true}` | Immediate OS socket scan + cumulative bypass diversion % and destinations |
| `submit_audit_receipt` | `{"dry_run": false, "report_url": "..."}` | Build canonical `pearl.audit.v1` receipt + `receipt_sha256`, save `audit_receipt_<id>.json`, and POST to Pearl Observer |

---

## Testing

```powershell
go vet ./...
go test -v ./...
```
