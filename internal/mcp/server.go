package mcp

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/NRGdigital/pearl-pool-proxy/internal/audit"
	"github.com/NRGdigital/pearl-pool-proxy/internal/config"
	"github.com/NRGdigital/pearl-pool-proxy/internal/watchdog"
)

const (
	defaultProtocolVersion = "2025-11-25"
	latestProtocolVersion  = "2026-07-28"
	maxMCPBodyBytes        = 1 * 1024 * 1024
	maxHeartbeatBodyBytes  = 256 * 1024
)

// Server serves /health, /audit/live, and Streamable HTTP JSON-RPC 2.0 /mcp.
type Server struct {
	cfg        *config.Config
	state      *audit.State
	wd         *watchdog.Watchdog
	httpClient *http.Client
	logger     *log.Logger
	server     *http.Server
	sessionID  string
}

// NewServer constructs the local HTTP/MCP API server.
func NewServer(cfg *config.Config, state *audit.State, wd *watchdog.Watchdog, logger *log.Logger) *Server {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	var b [12]byte
	_, _ = rand.Read(b[:])
	s := &Server{
		cfg:        cfg,
		state:      state,
		wd:         wd,
		httpClient: &http.Client{Timeout: 15 * time.Second},
		logger:     logger,
		sessionID:  hex.EncodeToString(b[:]),
	}
	s.server = &http.Server{
		Addr:              cfg.APIListenAddr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	return s
}

// Handler returns the http.Handler (exported for direct httptest verification).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", s.handleHealth)
	mux.HandleFunc("/audit/live", s.handleAuditLive)
	mux.HandleFunc("/agent/heartbeat", s.handleAgentHeartbeat)
	mux.HandleFunc("/mcp", s.handleMCP)
	return mux
}

// Start binds and serves the HTTP/MCP server until ctx is canceled.
func (s *Server) Start(ctx context.Context) (net.Addr, error) {
	ln, err := net.Listen("tcp", s.cfg.APIListenAddr)
	if err != nil {
		return nil, fmt.Errorf("api listen %s: %w", s.cfg.APIListenAddr, err)
	}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = s.server.Shutdown(shutCtx)
	}()
	go func() {
		if err := s.server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.logger.Printf("[mcp] server error: %v", err)
		}
	}()
	return ln.Addr(), nil
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	setBrowserCORS(w, r)
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	now := time.Now().UTC()
	snap := s.state.LiveSnapshot(now)
	writeJSON(w, http.StatusOK, map[string]any{
		"status":          "ok",
		"service":         "pearl-pool-proxy",
		"proxy_version":   config.Version,
		"setup_mode":      snap.SetupMode,
		"uptime_sec":      snap.UptimeSec,
		"listen":          s.cfg.ListenAddr,
		"upstream":        s.cfg.UpstreamURL,
		"expected_wallet": s.cfg.ExpectedWallet,
		"active_sessions": snap.ActiveSessions,
		"worker_count":    snap.WorkerCount,
		"workers":         snap.Workers,
		"gpus":            snap.GPUs,
		"capabilities":    snap.Capabilities,
		"warnings":        snap.Warnings,
	})
}

func (s *Server) handleAgentHeartbeat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxHeartbeatBodyBytes+1))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "failed to read heartbeat body"})
		return
	}
	if len(body) > maxHeartbeatBodyBytes {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "heartbeat payload too large"})
		return
	}
	var hb audit.AgentHeartbeat
	if err := json.Unmarshal(body, &hb); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "malformed heartbeat JSON"})
		return
	}
	if strings.TrimSpace(hb.WorkerPrefix) == "" && strings.TrimSpace(hb.Hostname) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "worker_prefix or hostname is required"})
		return
	}
	gpuCount, matched := s.state.RecordAgentHeartbeat(hb)
	if matched == nil {
		matched = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":          "ok",
		"worker_prefix":   strings.ToLower(strings.TrimSpace(hb.WorkerPrefix)),
		"gpu_count":       gpuCount,
		"matched_workers": matched,
	})
}

func (s *Server) handleAuditLive(w http.ResponseWriter, r *http.Request) {
	setBrowserCORS(w, r)
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, s.state.LiveSnapshot(time.Now().UTC()))
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	setCORS(w)
	w.Header().Set("Mcp-Session-Id", s.sessionID)

	switch r.Method {
	case http.MethodOptions:
		w.WriteHeader(http.StatusNoContent)
		return
	case http.MethodDelete:
		w.WriteHeader(http.StatusNoContent)
		return
	case http.MethodPost:
		// handled below
	default:
		w.Header().Set("Allow", "POST, DELETE, OPTIONS")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, maxMCPBodyBytes+1))
	if err != nil {
		writeRPCError(w, http.StatusBadRequest, json.RawMessage("null"), -32700, "Failed to read request body", err.Error())
		return
	}
	if len(body) > maxMCPBodyBytes {
		writeRPCError(w, http.StatusRequestEntityTooLarge, json.RawMessage("null"), -32600, "Request payload too large", nil)
		return
	}

	var req rpcRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeRPCError(w, http.StatusBadRequest, json.RawMessage("null"), -32700, "Parse error", err.Error())
		return
	}
	if req.JSONRPC != "" && req.JSONRPC != "2.0" {
		writeRPCError(w, http.StatusBadRequest, req.ID, -32600, "Invalid Request: jsonrpc must be 2.0", nil)
		return
	}
	if strings.TrimSpace(req.Method) == "" {
		writeRPCError(w, http.StatusBadRequest, req.ID, -32600, "Invalid Request: method is required", nil)
		return
	}

	// JSON-RPC notifications (no id) require HTTP 202 Accepted with empty body in Streamable HTTP MCP.
	isNotification := len(strings.TrimSpace(string(req.ID))) == 0
	if isNotification {
		if req.Method == "notifications/initialized" || req.Method == "notifications/cancelled" {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}

	switch req.Method {
	case "server/discover":
		writeRPCResult(w, req.ID, map[string]any{
			"protocolVersion": latestProtocolVersion,
			"capabilities":    serverCapabilities(),
			"serverInfo": map[string]any{
				"name":    "pearl-pool-proxy",
				"version": config.Version,
			},
			"tools":     toolDefinitions(),
			"resources": resourceDefinitions(),
		})

	case "initialize":
		proto := defaultProtocolVersion
		var initParams struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if len(req.Params) > 0 && json.Unmarshal(req.Params, &initParams) == nil && initParams.ProtocolVersion != "" {
			switch initParams.ProtocolVersion {
			case "2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25", "2026-07-28":
				proto = initParams.ProtocolVersion
			}
		}
		writeRPCResult(w, req.ID, map[string]any{
			"protocolVersion": proto,
			"capabilities":    serverCapabilities(),
			"serverInfo": map[string]any{
				"name":    "pearl-pool-proxy",
				"version": config.Version,
			},
		})

	case "ping":
		writeRPCResult(w, req.ID, map[string]any{})

	case "tools/list":
		writeRPCResult(w, req.ID, map[string]any{
			"tools": toolDefinitions(),
		})

	case "resources/list":
		writeRPCResult(w, req.ID, map[string]any{
			"resources": resourceDefinitions(),
		})

	case "resources/read":
		s.handleResourceRead(w, req)

	case "tools/call":
		s.handleToolCall(r.Context(), w, req)

	default:
		writeRPCError(w, http.StatusOK, req.ID, -32601, "Method not found: "+req.Method, nil)
	}
}

func serverCapabilities() map[string]any {
	return map[string]any{
		"tools": map[string]any{
			"listChanged": false,
		},
		"resources": map[string]any{
			"subscribe":   false,
			"listChanged": false,
		},
	}
}

func resourceDefinitions() []map[string]any {
	return []map[string]any{
		{
			"uri":         LiveAuditResourceURI,
			"name":        "Pearl Pool Proxy Live Audit Dashboard",
			"description": "Interactive monochrome + rose dashboard rendering 3-way hashrate bars, RTT sparkline, devfee timeline, won pearls, and pearl.observer links.",
			"mimeType":    MCPAppMIMEType,
			"_meta": map[string]any{
				"ui": map[string]any{
					"prefersBorder": false,
				},
			},
		},
	}
}

func (s *Server) handleResourceRead(w http.ResponseWriter, req rpcRequest) {
	var params struct {
		URI string `json:"uri"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.URI) == "" {
		writeRPCError(w, http.StatusOK, req.ID, -32602, "Invalid params: expected {uri}", nil)
		return
	}
	if params.URI != LiveAuditResourceURI {
		writeRPCError(w, http.StatusOK, req.ID, -32602, "Unknown resource URI: "+params.URI, nil)
		return
	}
	writeRPCResult(w, req.ID, map[string]any{
		"contents": []map[string]any{
			{
				"uri":      LiveAuditResourceURI,
				"mimeType": MCPAppMIMEType,
				"text":     LiveAuditAppHTML,
				"_meta": map[string]any{
					"ui": map[string]any{
						"prefersBorder": false,
					},
				},
			},
		},
	})
}

func (s *Server) handleToolCall(ctx context.Context, w http.ResponseWriter, req rpcRequest) {
	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil || params.Name == "" {
		writeRPCError(w, http.StatusOK, req.ID, -32602, "Invalid params: expected {name, arguments}", nil)
		return
	}

	switch params.Name {
	case "check_audit_status", "get_live_audit":
		snap := s.state.LiveSnapshot(time.Now().UTC())
		writeToolSuccess(w, req.ID, snap)

	case "get_audit_report":
		args := struct {
			ForcePreview bool `json:"force_preview"`
		}{}
		if len(params.Arguments) > 0 {
			if err := json.Unmarshal(params.Arguments, &args); err != nil {
				writeRPCError(w, http.StatusOK, req.ID, -32602, "Invalid get_audit_report arguments", err.Error())
				return
			}
		}
		now := time.Now().UTC()
		snap := s.state.LiveSnapshot(now)
		reportReady := snap.Verdict.BaselineReady
		if !reportReady && !args.ForcePreview {
			rem := audit.FormatDurationShort(snap.Verdict.EstimatedRemainingSec)
			if rem == "0s" && snap.Stratum.SharesAccepted < int64(snap.Verdict.MinBaselineShares) {
				rem = fmt.Sprintf("until %d/%d shares", snap.Stratum.SharesAccepted, snap.Verdict.MinBaselineShares)
			}
			msg := fmt.Sprintf(
				"Baseline not yet complete (%s active / %ds min, %d / %d shares, %.1f%% complete). Estimated remaining: %s. Re-check later or pass {\"force_preview\": true} to preview early telemetry.",
				audit.FormatDurationShort(snap.ActiveMiningSec),
				snap.Verdict.MinBaselineSec,
				snap.Stratum.SharesAccepted,
				snap.Verdict.MinBaselineShares,
				snap.Verdict.ProgressPct,
				rem,
			)
			writeToolSuccess(w, req.ID, map[string]any{
				"report_ready":            false,
				"preview_mode":            false,
				"message":                 msg,
				"status":                  snap.Status,
				"proxy_version":           snap.ProxyVersion,
				"setup_mode":              snap.SetupMode,
				"started_at":              snap.StartedAt,
				"captured_at":             snap.CapturedAt,
				"uptime_sec":              snap.UptimeSec,
				"active_mining_sec":       snap.ActiveMiningSec,
				"active_sessions":         snap.ActiveSessions,
				"worker_count":            snap.WorkerCount,
				"pool":                    snap.Pool,
				"miner":                   snap.Miner,
				"stratum":                 snap.Stratum,
				"workers":                 snap.Workers,
				"gpus":                    snap.GPUs,
				"capabilities":            snap.Capabilities,
				"warnings":                snap.Warnings,
				"hashrate_reconciliation": snap.HashrateReconciliation,
				"devfee_watchdog":         snap.DevFeeWatchdog,
				"devfee_destinations":     snap.DevFeeDestinations,
				"proxy_value_saved":       snap.ProxyValueSaved,
				"verdict":                 snap.Verdict,
				"auto_report":             snap.AutoReport,
				"miner_latest_api":        snap.MinerLatestAPI,
				"timeseries":              snap.Timeseries,
				"pearls_won":              snap.PearlsWon,
				"links":                   snap.Links,
			})
			return
		}
		receipt, err := s.state.BuildReceipt(now)
		if err != nil {
			writeToolError(w, req.ID, map[string]any{"error": err.Error()})
			return
		}
		writeToolSuccess(w, req.ID, map[string]any{
			"report_ready":            reportReady,
			"preview_mode":            !reportReady && args.ForcePreview,
			"status":                  snap.Status,
			"proxy_version":           snap.ProxyVersion,
			"setup_mode":              snap.SetupMode,
			"started_at":              snap.StartedAt,
			"captured_at":             snap.CapturedAt,
			"uptime_sec":              snap.UptimeSec,
			"active_mining_sec":       snap.ActiveMiningSec,
			"active_sessions":         snap.ActiveSessions,
			"worker_count":            snap.WorkerCount,
			"pool":                    snap.Pool,
			"miner":                   snap.Miner,
			"stratum":                 snap.Stratum,
			"workers":                 snap.Workers,
			"gpus":                    snap.GPUs,
			"capabilities":            snap.Capabilities,
			"warnings":                snap.Warnings,
			"hashrate_reconciliation": snap.HashrateReconciliation,
			"devfee_watchdog":         snap.DevFeeWatchdog,
			"devfee_destinations":     snap.DevFeeDestinations,
			"proxy_value_saved":       snap.ProxyValueSaved,
			"verdict":                 snap.Verdict,
			"auto_report":             snap.AutoReport,
			"miner_latest_api":        snap.MinerLatestAPI,
			"timeseries":              snap.Timeseries,
			"pearls_won":              snap.PearlsWon,
			"links":                   snap.Links,
			"receipt":                 receipt,
		})

	case "check_devfee_bypass":
		args := struct {
			ScanNow *bool `json:"scan_now"`
		}{}
		if len(params.Arguments) > 0 {
			_ = json.Unmarshal(params.Arguments, &args)
		}
		scanNow := true
		if args.ScanNow != nil {
			scanNow = *args.ScanNow
		}
		var active []watchdog.SocketRecord
		var scanErr string
		if scanNow && s.wd != nil {
			recs, err := s.wd.ScanOnce(ctx)
			active = recs
			if err != nil {
				scanErr = err.Error()
			}
		}
		if active == nil {
			active = []watchdog.SocketRecord{}
		}
		now := time.Now().UTC()
		snap := s.state.LiveSnapshot(now)
		stats := snap.DevFeeWatchdog
		verdict := "clean"
		note := stats.DevFeeNote
		if len(active) > 0 || stats.BypassEventsCount > 0 {
			verdict = "bypass_detected"
		} else if snap.SetupMode == config.ModeServer && s.wd == nil && stats.PollsTotal == 0 {
			verdict = "not_applicable_server_mode"
			note = "Server gateway mode disables local OS socket watching; attach --agent on individual rigs to forward per-rig socket telemetry."
		}
		payload := map[string]any{
			"setup_mode":            snap.SetupMode,
			"capabilities":          snap.Capabilities,
			"verdict":               verdict,
			"measurement_basis":     stats.MeasurementBasis,
			"devfee_status":         stats.DevFeeStatus,
			"devfee_note":           note,
			"process_filter":        s.cfg.MinerProc,
			"proxy_port":            s.cfg.ListenPort,
			"active_bypass_sockets": active,
			"watchdog_stats":        stats,
			"devfee_destinations":   snap.DevFeeDestinations,
		}
		if scanErr != "" {
			payload["scan_error"] = scanErr
		}
		writeToolSuccess(w, req.ID, payload)

	case "submit_audit_receipt":
		args := struct {
			DryRun    bool   `json:"dry_run"`
			ReportURL string `json:"report_url"`
		}{}
		if len(params.Arguments) > 0 {
			if err := json.Unmarshal(params.Arguments, &args); err != nil {
				writeRPCError(w, http.StatusOK, req.ID, -32602, "Invalid submit_audit_receipt arguments", err.Error())
				return
			}
		}
		targetURL := s.cfg.ReportURL
		if strings.TrimSpace(args.ReportURL) != "" {
			targetURL = strings.TrimSpace(args.ReportURL)
		}
		receipt, res, err := audit.PersistAndSubmit(ctx, s.httpClient, s.state, s.cfg.ReceiptDir, targetURL, args.DryRun)
		if err != nil {
			writeToolError(w, req.ID, map[string]any{"error": err.Error()})
			return
		}
		writeToolSuccess(w, req.ID, map[string]any{
			"result":  res,
			"receipt": receipt,
		})

	default:
		writeRPCError(w, http.StatusOK, req.ID, -32602, "Unknown tool: "+params.Name, nil)
	}
}

func toolDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name":        "check_audit_status",
			"description": "Return live Pearl Pool Proxy telemetry including setup_mode (rig vs server), worker_count, workers[], share-calibrated gpus[], capabilities, baseline readiness, proxy_value_saved, devfee_destinations, and 95% Poisson CI verdict without rendering a dashboard widget.",
			"annotations": map[string]any{
				"readOnlyHint":    true,
				"destructiveHint": false,
				"idempotentHint":  true,
				"openWorldHint":   false,
			},
			"inputSchema": map[string]any{
				"type":                 "object",
				"properties":           map[string]any{},
				"additionalProperties": false,
			},
		},
		{
			"name":        "get_audit_report",
			"description": "Return the full Pearl Pool Proxy audit report, signed pearl.audit.v1 receipt, setup_mode/workers/gpus breakdown, statistical Poisson verdict, devfee stratum table, and interactive MCP App dashboard once baseline is ready (or when force_preview is true).",
			"annotations": map[string]any{
				"readOnlyHint":    true,
				"destructiveHint": false,
				"idempotentHint":  true,
				"openWorldHint":   false,
			},
			"_meta": map[string]any{
				"ui": map[string]any{
					"resourceUri": LiveAuditResourceURI,
				},
				"ui/resourceUri": LiveAuditResourceURI,
			},
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"force_preview": map[string]any{
						"type":        "boolean",
						"description": "If true, render the full report & dashboard preview even before min-baseline thresholds are reached.",
						"default":     false,
					},
				},
				"additionalProperties": false,
			},
		},
		{
			"name":        "get_live_audit",
			"description": "Alias for check_audit_status (no dashboard widget). Prefer check_audit_status while collecting baseline and get_audit_report after baseline completion.",
			"annotations": map[string]any{
				"readOnlyHint":    true,
				"destructiveHint": false,
				"idempotentHint":  true,
				"openWorldHint":   false,
			},
			"inputSchema": map[string]any{
				"type":                 "object",
				"properties":           map[string]any{},
				"additionalProperties": false,
			},
		},
		{
			"name":        "check_devfee_bypass",
			"description": "Run an immediate cross-platform OS socket scan (netstat/tasklist on Windows, ss -tnp on Linux) for the monitored miner process and return all outbound TCP sockets bypassing the local proxy port alongside verified vs unverified devfee_destinations.",
			"annotations": map[string]any{
				"readOnlyHint":    true,
				"destructiveHint": false,
				"idempotentHint":  true,
				"openWorldHint":   false,
			},
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"scan_now": map[string]any{
						"type":        "boolean",
						"description": "Run an immediate OS socket scan before returning results (default true).",
						"default":     true,
					},
				},
				"additionalProperties": false,
			},
		},
		{
			"name":        "submit_audit_receipt",
			"description": "Finalize a canonical pearl.audit.v1 receipt with SHA-256 integrity digest, persist audit_receipt_<id>.json locally, and POST it to Pearl Observer (or save locally only when dry_run is true).",
			"annotations": map[string]any{
				"readOnlyHint":    false,
				"destructiveHint": false,
				"idempotentHint":  false,
				"openWorldHint":   true,
			},
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"dry_run": map[string]any{
						"type":        "boolean",
						"description": "If true, compute SHA-256 and save audit_receipt_<id>.json locally without POSTing to the remote API.",
						"default":     false,
					},
					"report_url": map[string]any{
						"type":        "string",
						"description": "Optional override URL for audit submission (defaults to --report-url).",
					},
				},
				"additionalProperties": false,
			},
		},
	}
}

func writeToolSuccess(w http.ResponseWriter, id json.RawMessage, payload any) {
	pretty, _ := json.MarshalIndent(payload, "", "  ")
	writeRPCResult(w, id, map[string]any{
		"content": []map[string]any{
			{
				"type": "text",
				"text": string(pretty),
			},
		},
		"structuredContent": payload,
		"isError":           false,
	})
}

func writeToolError(w http.ResponseWriter, id json.RawMessage, payload any) {
	pretty, _ := json.MarshalIndent(payload, "", "  ")
	writeRPCResult(w, id, map[string]any{
		"content": []map[string]any{
			{
				"type": "text",
				"text": string(pretty),
			},
		},
		"structuredContent": payload,
		"isError":           true,
	})
}

func writeRPCResult(w http.ResponseWriter, id json.RawMessage, result any) {
	writeJSON(w, http.StatusOK, rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result:  result,
	})
}

func writeRPCError(w http.ResponseWriter, httpStatus int, id json.RawMessage, code int, msg string, data any) {
	if len(strings.TrimSpace(string(id))) == 0 {
		id = json.RawMessage("null")
	}
	writeJSON(w, httpStatus, rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error: &rpcError{
			Code:    code,
			Message: msg,
			Data:    data,
		},
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func setCORS(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Accept, MCP-Protocol-Version, Mcp-Session-Id")
}

// setBrowserCORS configures CORS and Private Network Access (PNA) headers so https://pearl.observer
// (and local dev servers) can detect http://127.0.0.1:3334 without preflight failure.
func setBrowserCORS(w http.ResponseWriter, r *http.Request) {
	allowedOrigin := config.DefaultObserverURL
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == config.DefaultObserverURL ||
		strings.HasPrefix(origin, "http://127.0.0.1:") ||
		strings.HasPrefix(origin, "http://localhost:") {
		allowedOrigin = origin
	}
	w.Header().Set("Access-Control-Allow-Origin", allowedOrigin)
	w.Header().Set("Access-Control-Allow-Private-Network", "true")
	w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Accept")
	w.Header().Add("Vary", "Origin")
	w.Header().Add("Vary", "Access-Control-Request-Private-Network")
}
