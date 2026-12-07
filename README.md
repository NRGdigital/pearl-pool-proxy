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
6. **Signed `pearl.audit.v1` Receipts, Statistical Verdict & Local-Only Default**
   - Automatically resolves the running miner executable's full path (native Win32 `QueryFullProcessImageNameW` with PowerShell/CIM fallback on Windows; `/proc/<pid>/exe` on Linux) and computes its SHA-256 once per PID when `--miner-bin` is omitted.
   - Computes exact two-sided 95% Poisson confidence bounds on `proxy_verified_hs` and requires a configurable baseline (`--min-baseline-sec 1200`, `--min-baseline-shares 15`, `--verified-shares 100`) before issuing `normal_within_luck` vs `investigate_gap` verdicts (accounting for advertised devfee + 2% job-switch overhead).
   - Auto-polls GPUpool's public worker API when upstream host matches `*.gpupool.org` to populate `pool_reported_hs` natively for 3-way reconciliation.
   - Runs **local-only by default** (`--no-report` behavior — no audit receipts are uploaded automatically without explicit consent; opt in via `--auto-report` for 24/7 headless rigs, or submit interactively with `submit_audit_receipt`), classifying `devfee_destinations` (`known_devfee` vs `unverified_external`) and computing deterministic `receipt_sha256`.
7. **Rolling Time-Series, Won-Pearl Tracking & Direct Explorer Links**
   - Records 1-minute rolling `timeseries` buckets (`ts`, `miner_reported_hs`, `proxy_verified_hs`, `avg_rtt_ms`, `bypass_active`), tracks `pearls_won` (shares meeting network difficulty or coinbase blocks indexed for `expected_wallet` via `api.pearl.observer`), exposes explicit hashrate window labels + `<1 ms` overhead reassurance and socket-time devfee notes (`preliminary_hourly_slice` under 60m), and includes clickable `pearl.observer` deep links (`pool_url` -> `/pool/<id>`, `pool_mining_url`, `benchmarks_url`, `wallet_url`, `pearl_url`).
8. **Built-In Streamable HTTP MCP Endpoint & Browser Live Detection (`127.0.0.1:3334`)**
   - `GET /health` & `GET /audit/live` — liveness, session count, and full audit snapshot with `Access-Control-Allow-Origin: https://pearl.observer` and `Access-Control-Allow-Private-Network: true` so `https://pearl.observer` detects your running proxy directly in your browser.
   - `POST /mcp` — Streamable HTTP JSON-RPC 2.0 MCP server supporting both MCP `2026-07-28` (`server/discover`) and `2025-11-25` (`initialize`): `check_audit_status` (no widget), `get_live_audit` (no-widget alias), `get_audit_report` (linked to zero-CDN monochrome + rose MCP App `ui://pearl-observer/live-audit.html`), `check_devfee_bypass`, and `submit_audit_receipt`.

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

### Run With BzMiner (`--mode rig` Home Setup — Windows Example)

1. Start `pearl-pool-proxy.exe`:

```powershell
.\pearl-pool-proxy.exe `
  --mode rig `
  --listen 127.0.0.1:3333 `
  --upstream stratum+tcp://prl.gpupool.org:3336 `
  --wallet prl1ppdrg3kh7226w5ttlrnj3jhxhwxl4arewhvgsjxu5d63vahudkneq4phzun `
  --bzminer-url http://127.0.0.1:4014 `
  --miner-bin C:\path\to\bzminer.exe
```

### Multi-Worker LAN Farm Gateway (`--mode server`) + Optional Rig Telemetry

```sh
./pearl-pool-proxy --mode server --listen 0.0.0.0:3333 --api-listen 0.0.0.0:3334 \
  --upstream stratum+tcp://prl.gpupool.org:3336 --wallet <YOUR_PRL_WALLET> \
  --rig rig01=http://192.168.1.50:4014 --rig rig02=http://192.168.1.51:4014
```

Or run lightweight `--agent` heartbeats directly on each rig:

```sh
./pearl-pool-proxy --agent --proxy-url http://192.168.1.10:3334 \
  --worker-prefix rig01 --bzminer-url http://127.0.0.1:4014 --miner-bin ./bzminer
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
| `--mode` | auto (`rig` or `server`) | `rig` (loopback, local miner API, OS socket watchdog, binary SHA-256) or `server` (LAN gateway `0.0.0.0`, per-worker tracking, watchdog skipped) |
| `--rig` | repeatable | Attach remote rig miner API (`<worker_prefix>=http://<rig-ip>:4014`) in `server` mode |
| `--agent` | `false` | Run lightweight heartbeat agent pushing GPU & watchdog telemetry to `--proxy-url` (`/agent/heartbeat`) |
| `--proxy-url` | `""` | Server proxy HTTP base URL used by `--agent` |
| `--worker-prefix` | hostname | Worker prefix attributed by `--agent` |
| `--listen` | `127.0.0.1:3333` (`rig`) / `0.0.0.0:3333` (`server`) | Local Stratum V1 listen address |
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
| `--min-baseline-sec` | `1200` | Minimum active mining seconds required before statistical verdict & full dashboard report |
| `--min-baseline-shares` | `15` | Minimum accepted shares required before statistical verdict & full dashboard report |
| `--verified-shares` | `100` | Accepted shares threshold for `high_confidence` verdict |
| `--report-interval` | `1h` | Periodic checkpoint upload interval after baseline completion (when `--auto-report` is enabled) |
| `--auto-report` | `false` | Opt in to automatic periodic checkpoint uploads to Pearl Observer (for 24/7 headless rigs) |
| `--no-report` | `true` (default) | Keep local-only mode without automatic checkpoint uploads |
| `--no-pool-api` | `false` | Disable automatic GPUpool public worker API polling |
| `--audit-duration` | `0` | Optional duration (e.g. `1h`) for one-shot scheduled receipt save & POST |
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
| `check_audit_status` | `{}` | Live proxy/miner health, baseline progress, `proxy_value_saved`, `devfee_destinations`, and 95% Poisson CI verdict (no widget) |
| `get_audit_report` | `{"force_preview": false}` | Full audit receipt, verdict badge, devfee endpoints table, and MCP App UI (`ui://pearl-observer/live-audit.html`) once baseline completes (or preview) |
| `get_live_audit` | `{}` | Widget-free alias for `check_audit_status` |
| `check_devfee_bypass` | `{"scan_now": true}` | Immediate OS socket scan + cumulative bypass diversion %, and `devfee_destinations` (`known_devfee` vs `unverified_external`) |
| `submit_audit_receipt` | `{"dry_run": false, "report_url": "..."}` | Build canonical `pearl.audit.v1` receipt + `receipt_sha256`, save `audit_receipt_<id>.json`, and POST to Pearl Observer |

---

## Testing

```powershell
go vet ./...
go test -v ./...
```
