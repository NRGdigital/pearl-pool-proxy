package audit

import (
	"context"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NRGdigital/pearl-pool-proxy/internal/config"
)

func TestReceiptCanonicalSHA256AndTamperDetection(t *testing.T) {
	cfg, err := config.Parse([]string{"--no-watchdog", "--no-bzminer"})
	if err != nil {
		t.Fatalf("config.Parse: %v", err)
	}
	state := NewState(cfg)
	state.RecordUserAgent("BzMiner/100.82")
	state.RecordWorker("r9700-pearl1")
	state.RecordNotify(true)
	state.RecordShareSubmitted()
	state.RecordShareForwarded()
	state.RecordShareAck(true, 42*time.Millisecond, 1024.5, big.NewInt(4400000000000))

	rec, err := state.BuildReceipt(time.Now().UTC().Add(10 * time.Second))
	if err != nil {
		t.Fatalf("BuildReceipt: %v", err)
	}
	if rec.Miner.AdvertisedDevFeePct != 1.0 {
		t.Fatalf("expected default advertised_devfee_pct=1.0 for BzMiner Pearl, got %v", rec.Miner.AdvertisedDevFeePct)
	}
	if rec.SchemaVersion != SchemaVersion {
		t.Fatalf("expected schema %s, got %s", SchemaVersion, rec.SchemaVersion)
	}
	if len(rec.ReceiptSHA256) != 64 {
		t.Fatalf("expected 64-hex sha256, got %q", rec.ReceiptSHA256)
	}

	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	claimed, computed, ok, err := VerifyReceiptSHA256(raw)
	if err != nil || !ok || claimed != computed {
		t.Fatalf("VerifyReceiptSHA256 failed: ok=%v claimed=%s computed=%s err=%v", ok, claimed, computed, err)
	}

	// Tampering with any field must invalidate SHA-256.
	tampered := strings.Replace(string(raw), `"r9700-pearl1"`, `"tampered-rig"`, 1)
	_, _, okTampered, err := VerifyReceiptSHA256([]byte(tampered))
	if err != nil {
		t.Fatalf("VerifyReceiptSHA256 tampered err: %v", err)
	}
	if okTampered {
		t.Fatalf("expected tampered receipt verification to fail")
	}
}

func TestCanonicalJSONGoldenCrossLanguageVector(t *testing.T) {
	// Deterministic fixture reused in PEARL.observer Node 24 tests to prove cross-language SHA-256 parity.
	fixture := `{
		"schema_version": "pearl.audit.v1",
		"receipt_id": "0123456789abcdef0123456789abcdef",
		"proxy_version": "1.0.0",
		"started_at": 1796520000,
		"captured_at": 1796523600,
		"duration_sec": 3600,
		"active_mining_sec": 3600,
		"pool": {"url":"stratum+tcp://prl.gpupool.org:3336","host":"prl.gpupool.org","port":3336,"tls":false,"advertised_fee_pct":1},
		"miner": {"expected_wallet":"prl1ppdrg3kh7226w5ttlrnj3jhxhwxl4arewhvgsjxu5d63vahudkneq4phzun","worker_name":"rig01","user_agent":"BzMiner/100.82","software_name":"BzMiner","software_version":"100.82","process_name":"bzminer","binary_sha256":null,"gpu_models":["AMD Radeon AI PRO R9700"],"advertised_devfee_pct":1},
		"stratum": {"sessions_total":1,"upstream_reconnects":0,"notify_jobs_total":10,"clean_jobs_total":4,"shares_submitted_to_proxy":100,"shares_forwarded_upstream":98,"shares_accepted":97,"shares_rejected_by_pool":1,"shares_dropped_stale_local":2,"shares_dropped_duplicate_local":0,"accepted_diff_sum":100000.5,"accepted_work_sum":"429505430816415","diff_per_sec":27.7779,"ack_rtt_ms":{"samples":98,"min":35.1,"avg":41.25,"max":82.4,"p95":51.2},"wallet_switch_alerts":[]},
		"hashrate_reconciliation": {"proxy_verified_hs":119307064115.6708,"miner_reported_hs":120500000000,"pool_reported_hs":null,"miner_api_samples":60,"miner_vs_proxy_ratio":1.01,"miner_inflation_pct":1},
		"devfee_watchdog": {"os":"windows","polls_total":720,"poll_interval_sec":5,"bypass_events_count":0,"bypass_duration_sec":0,"bypass_pct":0,"destinations":[]}
	}`
	digest1, err := ComputeRawReceiptSHA256([]byte(fixture))
	if err != nil {
		t.Fatalf("ComputeRawReceiptSHA256: %v", err)
	}
	// Same fixture with different key ordering and whitespace must yield the exact same digest.
	reordered := `{"devfee_watchdog":{"destinations":[],"bypass_pct":0,"bypass_duration_sec":0,"bypass_events_count":0,"poll_interval_sec":5,"polls_total":720,"os":"windows"},"receipt_sha256":"ignored","schema_version":"pearl.audit.v1","receipt_id":"0123456789abcdef0123456789abcdef","proxy_version":"1.0.0","started_at":1796520000,"captured_at":1796523600,"duration_sec":3600,"active_mining_sec":3600,"pool":{"advertised_fee_pct":1,"tls":false,"port":3336,"host":"prl.gpupool.org","url":"stratum+tcp://prl.gpupool.org:3336"},"miner":{"advertised_devfee_pct":1,"gpu_models":["AMD Radeon AI PRO R9700"],"binary_sha256":null,"process_name":"bzminer","software_version":"100.82","software_name":"BzMiner","user_agent":"BzMiner/100.82","worker_name":"rig01","expected_wallet":"prl1ppdrg3kh7226w5ttlrnj3jhxhwxl4arewhvgsjxu5d63vahudkneq4phzun"},"stratum":{"wallet_switch_alerts":[],"ack_rtt_ms":{"p95":51.2,"max":82.4,"avg":41.25,"min":35.1,"samples":98},"diff_per_sec":27.7779,"accepted_work_sum":"429505430816415","accepted_diff_sum":100000.5,"shares_dropped_duplicate_local":0,"shares_dropped_stale_local":2,"shares_rejected_by_pool":1,"shares_accepted":97,"shares_forwarded_upstream":98,"shares_submitted_to_proxy":100,"clean_jobs_total":4,"notify_jobs_total":10,"upstream_reconnects":0,"sessions_total":1},"hashrate_reconciliation":{"miner_inflation_pct":1,"miner_vs_proxy_ratio":1.01,"miner_api_samples":60,"pool_reported_hs":null,"miner_reported_hs":120500000000,"proxy_verified_hs":119307064115.6708}}`
	digest2, err := ComputeRawReceiptSHA256([]byte(reordered))
	if err != nil {
		t.Fatalf("ComputeRawReceiptSHA256 reordered: %v", err)
	}
	if digest1 != digest2 {
		t.Fatalf("canonical digest mismatch across key orders: %s != %s", digest1, digest2)
	}
	const wantCrossLangSHA = "0c91e06c3b50519e1d70eb60052e12f438d31ccebbf394e0cf56a58429984a2d"
	if digest1 != wantCrossLangSHA {
		t.Fatalf("cross-language SHA-256 mismatch with PEARL.observer Node verifier: got %s want %s", digest1, wantCrossLangSHA)
	}
}

func TestActiveMiningSecDenominatorExcludesIdleTime(t *testing.T) {
	cfg, _ := config.Parse([]string{"--no-watchdog", "--no-bzminer"})
	state := NewState(cfg)
	t0 := state.StartedAt()

	// Proxy sits idle for 50s before a miner connects for 10s.
	state.OnSessionStartAt(t0.Add(50 * time.Second))
	state.RecordShareAck(true, 40*time.Millisecond, 1000.0, big.NewInt(1_000_000_000))
	state.RecordWatchdogPoll(t0.Add(55*time.Second), 2*time.Second, []string{"172.255.125.146:1200"}, nil)

	snap := state.LiveSnapshot(t0.Add(60 * time.Second))
	if snap.UptimeSec != 60 || snap.ActiveMiningSec != 10 {
		t.Fatalf("expected uptime=60s active_mining_sec=10s, got uptime=%d active=%d", snap.UptimeSec, snap.ActiveMiningSec)
	}
	// Must divide by active_mining_sec (10s), NOT uptime_sec (60s).
	if snap.Stratum.DiffPerSec != 100.0 {
		t.Fatalf("expected diff_per_sec=100.0 (1000/10s), got %v", snap.Stratum.DiffPerSec)
	}
	if snap.HashrateReconciliation.ProxyVerifiedHS != 100_000_000.0 {
		t.Fatalf("expected proxy_verified_hs=1e8 (1e9/10s), got %v", snap.HashrateReconciliation.ProxyVerifiedHS)
	}
	if snap.DevFeeWatchdog.BypassPct != 20.0 {
		t.Fatalf("expected bypass_pct=20.0 (2s/10s), got %v", snap.DevFeeWatchdog.BypassPct)
	}
	if len(snap.Timeseries) == 0 {
		t.Fatalf("expected rolling 1-minute timeseries populated")
	}
	if snap.Links.PoolURL != "https://pearl.observer/pool/gpupool" {
		t.Fatalf("unexpected pool_url: %q", snap.Links.PoolURL)
	}
	if snap.Links.PoolMiningURL != "https://pearl.observer/mining?pool=gpupool" {
		t.Fatalf("unexpected pool_mining_url: %q", snap.Links.PoolMiningURL)
	}
	if snap.Links.BenchmarksURL != "https://pearl.observer/benchmarks" {
		t.Fatalf("unexpected benchmarks_url: %q", snap.Links.BenchmarksURL)
	}
	if snap.Links.WalletURL != "https://pearl.observer/address/"+config.DefaultWallet {
		t.Fatalf("unexpected wallet_url: %q", snap.Links.WalletURL)
	}
}

func TestChainTrackerDetectsIndexedWonPearlAndNetworkDiff(t *testing.T) {
	nowUnix := time.Now().UTC().Unix()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/state":
			_, _ = w.Write([]byte(`{"sim":false,"recent":[{"height":154000,"hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","difficulty":5000000000000}]}`))
		case strings.HasPrefix(r.URL.Path, "/api/address/"):
			_, _ = w.Write([]byte(`{"rows":[{"id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","height":154000,"time":` + jsonInt(nowUnix+5) + `,"amount":1800}]}`))
		case r.URL.Path == "/api/pearl/154000":
			_, _ = w.Write([]byte(`{"p":{"height":154000,"hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","time":` + jsonInt(nowUnix+5) + `},"rows":[{"id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg, _ := config.Parse([]string{"--no-watchdog", "--no-bzminer", "--no-observer-poll"})
	state := NewState(cfg)
	tracker := NewChainTracker(srv.URL, cfg.ExpectedWallet, time.Minute, state, nil)
	tracker.PollOnce(context.Background())

	if state.NetworkDifficulty() != 5000000000000 {
		t.Fatalf("expected network difficulty updated, got %v", state.NetworkDifficulty())
	}
	snap := state.LiveSnapshot(time.Now().UTC())
	if len(snap.PearlsWon) != 1 || snap.PearlsWon[0].Height != 154000 {
		t.Fatalf("expected 1 won pearl at height 154000, got %+v", snap.PearlsWon)
	}
	if snap.PearlsWon[0].PearlURL != "https://pearl.observer/pearl/154000" {
		t.Fatalf("unexpected pearl_url: %q", snap.PearlsWon[0].PearlURL)
	}
}

func jsonInt(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestPersistAndSubmitReceipt(t *testing.T) {
	var receivedBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("expected POST, got %s", r.Method)
		}
		receivedBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"status":"accepted"}`))
	}))
	defer srv.Close()

	dir := t.TempDir()
	cfg, _ := config.Parse([]string{"--no-watchdog", "--no-bzminer", "--receipt-dir", dir, "--report-url", srv.URL})
	state := NewState(cfg)

	rec, res, err := PersistAndSubmit(context.Background(), srv.Client(), state, dir, srv.URL, false)
	if err != nil {
		t.Fatalf("PersistAndSubmit: %v", err)
	}
	if !res.Submitted || res.HTTPStatus != http.StatusCreated {
		t.Fatalf("expected submitted HTTP 201, got %+v", res)
	}
	expectedFile := filepath.Join(dir, "audit_receipt_"+rec.ReceiptID+".json")
	if res.SavedPath != expectedFile {
		t.Fatalf("unexpected saved path: %s", res.SavedPath)
	}
	diskBytes, err := os.ReadFile(expectedFile)
	if err != nil {
		t.Fatalf("read saved receipt: %v", err)
	}
	_, _, okDisk, err := VerifyReceiptSHA256(diskBytes)
	if err != nil || !okDisk {
		t.Fatalf("saved receipt failed SHA-256 verification: ok=%v err=%v", okDisk, err)
	}
	_, _, okNet, err := VerifyReceiptSHA256(receivedBody)
	if err != nil || !okNet {
		t.Fatalf("POSTed receipt failed SHA-256 verification: ok=%v err=%v", okNet, err)
	}
}
