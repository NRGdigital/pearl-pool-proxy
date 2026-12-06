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

	// 1. /health
	healthRec := httptest.NewRecorder()
	h.ServeHTTP(healthRec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if healthRec.Code != http.StatusOK || !strings.Contains(healthRec.Body.String(), `"status":"ok"`) {
		t.Fatalf("unexpected /health response: %d %s", healthRec.Code, healthRec.Body.String())
	}

	// 2. /audit/live
	liveRec := httptest.NewRecorder()
	h.ServeHTTP(liveRec, httptest.NewRequest(http.MethodGet, "/audit/live", nil))
	if liveRec.Code != http.StatusOK || !strings.Contains(liveRec.Body.String(), `"proxy_version"`) {
		t.Fatalf("unexpected /audit/live response: %d %s", liveRec.Code, liveRec.Body.String())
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

	// 7. MCP tools/list -> exposes all 3 required tools + _meta.ui.resourceUri on get_live_audit
	listRec := postMCP(t, h, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if !strings.Contains(listRec.Body.String(), `"resourceUri":"ui://pearl-observer/live-audit.html"`) {
		t.Fatalf("tools/list missing _meta.ui.resourceUri: %s", listRec.Body.String())
	}
	var listResp struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshal tools/list: %v", err)
	}
	names := make(map[string]bool)
	for _, tool := range listResp.Result.Tools {
		names[tool.Name] = true
	}
	for _, want := range []string{"get_live_audit", "check_devfee_bypass", "submit_audit_receipt"} {
		if !names[want] {
			t.Fatalf("tools/list missing %q; got %+v", want, listResp.Result.Tools)
		}
	}

	// 6. tools/call: get_live_audit
	liveCall := postMCP(t, h, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_live_audit","arguments":{}}}`)
	if liveCall.Code != http.StatusOK || !strings.Contains(liveCall.Body.String(), `"hashrate_reconciliation"`) {
		t.Fatalf("get_live_audit failed: %s", liveCall.Body.String())
	}

	// 7. tools/call: check_devfee_bypass
	bypassCall := postMCP(t, h, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"check_devfee_bypass","arguments":{"scan_now":true}}}`)
	if bypassCall.Code != http.StatusOK || !strings.Contains(bypassCall.Body.String(), `"bypass_detected"`) || !strings.Contains(bypassCall.Body.String(), `198.51.100.77:4444`) {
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
}
