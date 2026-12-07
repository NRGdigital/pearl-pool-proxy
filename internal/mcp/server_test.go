package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/NRGdigital/pearl-pool-proxy/internal/audit"
	"github.com/NRGdigital/pearl-pool-proxy/internal/config"
	"github.com/NRGdigital/pearl-pool-proxy/internal/watchdog"
)

type mockScanner struct {
	recs []watchdog.SocketRecord
}

func (m mockScanner) Scan(_ context.Context, _ string) ([]watchdog.SocketRecord, error) {
	return m.recs, nil
}

func postMCP(t *testing.T, handler http.Handler, payload string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestMCPEndpointsAndTools(t *testing.T) {
	dir := t.TempDir()
	reportSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"status":"accepted"}`))
	}))
	defer reportSrv.Close()

	cfg, err := config.Parse([]string{
		"--receipt-dir", dir,
		"--report-url", reportSrv.URL,
		"--no-bzminer",
	})
	if err != nil {
		t.Fatalf("config.Parse: %v", err)
	}
	state := audit.NewState(cfg)
	wd := watchdog.NewWatchdog("bzminer", 3333, 3334, 4014, 5*time.Second, state, nil)
	wd.SetScanner(mockScanner{
		recs: []watchdog.SocketRecord{
			{PID: 4242, Process: "bzminer.exe", LocalAddr: "192.168.1.9:55111", RemoteAddr: "198.51.100.77:4444", State: "ESTABLISHED"},
		},
	})

	srv := NewServer(cfg, state, wd, nil)
	h := srv.Handler()

	// 1. /health (GET + CORS & Private Network Access headers)
	healthReq := httptest.NewRequest(http.MethodGet, "/health", nil)
	healthReq.Header.Set("Origin", "https://pearl.observer")
	healthRec := httptest.NewRecorder()
	h.ServeHTTP(healthRec, healthReq)
	if healthRec.Code != http.StatusOK || !strings.Contains(healthRec.Body.String(), `"status":"ok"`) {
		t.Fatalf("unexpected /health response: %d %s", healthRec.Code, healthRec.Body.String())
	}
	if healthRec.Header().Get("Access-Control-Allow-Origin") != "https://pearl.observer" ||
		healthRec.Header().Get("Access-Control-Allow-Private-Network") != "true" {
		t.Fatalf("missing CORS/PNA headers on /health: origin=%q pna=%q",
			healthRec.Header().Get("Access-Control-Allow-Origin"),
			healthRec.Header().Get("Access-Control-Allow-Private-Network"))
	}

	// 2. /audit/live (GET + OPTIONS PNA preflight for https://pearl.observer)
	preflightReq := httptest.NewRequest(http.MethodOptions, "/audit/live", nil)
	preflightReq.Header.Set("Origin", "https://pearl.observer")
	preflightReq.Header.Set("Access-Control-Request-Private-Network", "true")
	preflightRec := httptest.NewRecorder()
	h.ServeHTTP(preflightRec, preflightReq)
	if preflightRec.Code != http.StatusNoContent ||
		preflightRec.Header().Get("Access-Control-Allow-Origin") != "https://pearl.observer" ||
		preflightRec.Header().Get("Access-Control-Allow-Private-Network") != "true" {
		t.Fatalf("unexpected OPTIONS /audit/live PNA response: %d origin=%q pna=%q",
			preflightRec.Code,
			preflightRec.Header().Get("Access-Control-Allow-Origin"),
			preflightRec.Header().Get("Access-Control-Allow-Private-Network"))
	}

	liveReq := httptest.NewRequest(http.MethodGet, "/audit/live", nil)
	liveReq.Header.Set("Origin", "https://pearl.observer")
	liveRec := httptest.NewRecorder()
	h.ServeHTTP(liveRec, liveReq)
	if liveRec.Code != http.StatusOK || !strings.Contains(liveRec.Body.String(), `"proxy_version"`) {
		t.Fatalf("unexpected /audit/live response: %d %s", liveRec.Code, liveRec.Body.String())
	}
	if liveRec.Header().Get("Access-Control-Allow-Origin") != "https://pearl.observer" ||
		liveRec.Header().Get("Access-Control-Allow-Private-Network") != "true" {
		t.Fatalf("missing CORS/PNA headers on /audit/live: origin=%q pna=%q",
			liveRec.Header().Get("Access-Control-Allow-Origin"),
			liveRec.Header().Get("Access-Control-Allow-Private-Network"))
	}

	// 3. MCP 2026-07-28 stateless server/discover
	discRec := postMCP(t, h, `{"jsonrpc":"2.0","id":10,"method":"server/discover","params":{}}`)
	if discRec.Code != http.StatusOK || !strings.Contains(discRec.Body.String(), `"2026-07-28"`) || !strings.Contains(discRec.Body.String(), LiveAuditResourceURI) {
		t.Fatalf("server/discover failed: %d %s", discRec.Code, discRec.Body.String())
	}

	// 4. MCP 2025-11-25 initialize (backward-compatible)
	initRec := postMCP(t, h, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}`)
	if initRec.Code != http.StatusOK || initRec.Header().Get("Mcp-Session-Id") == "" {
		t.Fatalf("initialize failed: %d %s", initRec.Code, initRec.Body.String())
	}
	if !strings.Contains(initRec.Body.String(), `"pearl-pool-proxy"`) || !strings.Contains(initRec.Body.String(), `"2025-11-25"`) || !strings.Contains(initRec.Body.String(), `"resources"`) {
		t.Fatalf("missing serverInfo/protocol/resources capability in initialize: %s", initRec.Body.String())
	}

	// 5. resources/list and resources/read for MCP App ui://pearl-observer/live-audit.html
	resList := postMCP(t, h, `{"jsonrpc":"2.0","id":11,"method":"resources/list"}`)
	if resList.Code != http.StatusOK || !strings.Contains(resList.Body.String(), LiveAuditResourceURI) || !strings.Contains(resList.Body.String(), MCPAppMIMEType) {
		t.Fatalf("resources/list failed: %s", resList.Body.String())
	}
	resRead := postMCP(t, h, `{"jsonrpc":"2.0","id":12,"method":"resources/read","params":{"uri":"ui://pearl-observer/live-audit.html"}}`)
	if resRead.Code != http.StatusOK || !strings.Contains(resRead.Body.String(), MCPAppMIMEType) || !strings.Contains(resRead.Body.String(), `#e5b8b8`) {
		t.Fatalf("resources/read failed: %s", resRead.Body.String())
	}

	// 6. MCP notifications/initialized -> 202 Accepted
	notifRec := postMCP(t, h, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if notifRec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for notification, got %d", notifRec.Code)
	}

	// 7. MCP tools/list -> check_audit_status & get_live_audit carry NO UI widget; get_audit_report carries _meta.ui.resourceUri
	listRec := postMCP(t, h, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if !strings.Contains(listRec.Body.String(), `"resourceUri":"ui://pearl-observer/live-audit.html"`) {
		t.Fatalf("tools/list missing _meta.ui.resourceUri on get_audit_report: %s", listRec.Body.String())
	}
	var listResp struct {
		Result struct {
			Tools []struct {
				Name string         `json:"name"`
				Meta map[string]any `json:"_meta"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshal tools/list: %v", err)
	}
	toolMeta := make(map[string]map[string]any)
	for _, tool := range listResp.Result.Tools {
		toolMeta[tool.Name] = tool.Meta
	}
	for _, want := range []string{"check_audit_status", "get_audit_report", "get_live_audit", "check_devfee_bypass", "submit_audit_receipt"} {
		if _, ok := toolMeta[want]; !ok {
			t.Fatalf("tools/list missing %q; got %+v", want, listResp.Result.Tools)
		}
	}
	if toolMeta["check_audit_status"] != nil || toolMeta["get_live_audit"] != nil {
		t.Fatalf("expected check_audit_status and get_live_audit to omit _meta.ui so premature charts never render; got status=%+v alias=%+v", toolMeta["check_audit_status"], toolMeta["get_live_audit"])
	}
	if toolMeta["get_audit_report"] == nil {
		t.Fatalf("expected _meta.ui on get_audit_report")
	}

	// 8. tools/call: check_audit_status (baseline pending) & get_live_audit alias
	statusCall := postMCP(t, h, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"check_audit_status","arguments":{}}}`)
	if statusCall.Code != http.StatusOK || !strings.Contains(statusCall.Body.String(), `"collecting_baseline"`) || !strings.Contains(statusCall.Body.String(), `"proxy_value_saved"`) {
		t.Fatalf("check_audit_status failed: %s", statusCall.Body.String())
	}
	liveCall := postMCP(t, h, `{"jsonrpc":"2.0","id":31,"method":"tools/call","params":{"name":"get_live_audit","arguments":{}}}`)
	if liveCall.Code != http.StatusOK || !strings.Contains(liveCall.Body.String(), `"hashrate_reconciliation"`) {
		t.Fatalf("get_live_audit alias failed: %s", liveCall.Body.String())
	}

	// 9. tools/call: get_audit_report before baseline -> report_ready:false; force_preview:true -> returns receipt
	reportPending := postMCP(t, h, `{"jsonrpc":"2.0","id":32,"method":"tools/call","params":{"name":"get_audit_report","arguments":{}}}`)
	if reportPending.Code != http.StatusOK || !strings.Contains(reportPending.Body.String(), `"report_ready":false`) {
		t.Fatalf("expected report_ready:false before baseline, got: %s", reportPending.Body.String())
	}
	reportPreview := postMCP(t, h, `{"jsonrpc":"2.0","id":33,"method":"tools/call","params":{"name":"get_audit_report","arguments":{"force_preview":true}}}`)
	if reportPreview.Code != http.StatusOK || !strings.Contains(reportPreview.Body.String(), `"preview_mode":true`) || !strings.Contains(reportPreview.Body.String(), `"receipt_sha256"`) {
		t.Fatalf("expected force_preview receipt in get_audit_report, got: %s", reportPreview.Body.String())
	}

	// 10. UI App HTML sanity (zero external CDN, calm verdict badge, Proxy Value Saved, devfee table, overhead note)
	if !strings.Contains(LiveAuditAppHTML, "Proxy Value Saved") || !strings.Contains(LiveAuditAppHTML, "WITHIN LUCK RANGE") || !strings.Contains(LiveAuditAppHTML, "destTableBody") || !strings.Contains(LiveAuditAppHTML, "overheadNote") || !strings.Contains(LiveAuditAppHTML, "devfeeNote") || !strings.Contains(LiveAuditAppHTML, "links.pool_url") || strings.Contains(LiveAuditAppHTML, "https://cdn") {
		t.Fatalf("LiveAuditAppHTML missing upgraded sections or uses external CDN")
	}

	// 11. tools/call: check_devfee_bypass
	bypassCall := postMCP(t, h, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"check_devfee_bypass","arguments":{"scan_now":true}}}`)
	if bypassCall.Code != http.StatusOK || !strings.Contains(bypassCall.Body.String(), `"bypass_detected"`) || !strings.Contains(bypassCall.Body.String(), `198.51.100.77:4444`) || !strings.Contains(bypassCall.Body.String(), `"unverified_external"`) || !strings.Contains(bypassCall.Body.String(), `"socket_time_not_hashrate"`) || !strings.Contains(bypassCall.Body.String(), `"preliminary_hourly_slice"`) {
		t.Fatalf("check_devfee_bypass failed: %s", bypassCall.Body.String())
	}

	// 8. tools/call: submit_audit_receipt
	submitCall := postMCP(t, h, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"submit_audit_receipt","arguments":{"dry_run":false}}}`)
	if submitCall.Code != http.StatusOK || !strings.Contains(submitCall.Body.String(), `"submitted":true`) || !strings.Contains(submitCall.Body.String(), `"receipt_sha256"`) {
		t.Fatalf("submit_audit_receipt failed: %s", submitCall.Body.String())
	}

	// 9. Unknown method returns JSON-RPC -32601
	unknownRec := postMCP(t, h, `{"jsonrpc":"2.0","id":6,"method":"does/not/exist"}`)
	if !bytes.Contains(unknownRec.Body.Bytes(), []byte(`"-32601"`)) && !bytes.Contains(unknownRec.Body.Bytes(), []byte(`-32601`)) {
		t.Fatalf("expected -32601 error, got %s", unknownRec.Body.String())
	}

	// 10. Malformed JSON returns -32700
	badJSON := postMCP(t, h, `{bad json`)
	if badJSON.Code != http.StatusBadRequest || !strings.Contains(badJSON.Body.String(), `-32700`) {
		t.Fatalf("expected 400/-32700 for malformed JSON, got %d %s", badJSON.Code, badJSON.Body.String())
	}

	// 11. POST /agent/heartbeat ingests GPU devices cleanly and surfaces them in /health & /audit/live
	hbBody := `{"worker_prefix":"rig01","software_name":"BzMiner","software_version":"100.82","hashrate_hs":55000000000000,"devices":[{"index":0,"gpu_name":"NVIDIA GeForce RTX 5060 Laptop GPU","vendor":"NVIDIA","reported_hs":55000000000000,"power_w":72.4}]}`
	hbReq := httptest.NewRequest(http.MethodPost, "/agent/heartbeat", strings.NewReader(hbBody))
	hbReq.Header.Set("Content-Type", "application/json")
	hbRec := httptest.NewRecorder()
	h.ServeHTTP(hbRec, hbReq)
	if hbRec.Code != http.StatusOK || !strings.Contains(hbRec.Body.String(), `"gpu_count":1`) {
		t.Fatalf("POST /agent/heartbeat failed: %d %s", hbRec.Code, hbRec.Body.String())
	}
	healthAfter := httptest.NewRecorder()
	h.ServeHTTP(healthAfter, httptest.NewRequest(http.MethodGet, "/health", nil))
	if !strings.Contains(healthAfter.Body.String(), `"setup_mode"`) || !strings.Contains(healthAfter.Body.String(), `NVIDIA GeForce RTX 5060 Laptop GPU`) {
		t.Fatalf("expected setup_mode and GPU telemetry in /health, got %s", healthAfter.Body.String())
	}
}
