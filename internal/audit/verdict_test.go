package audit

import (
	"context"
	"encoding/json"
	"io"
	"math"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NRGdigital/pearl-pool-proxy/internal/config"
)

func TestPoisson95CIAndVerdictTransitions(t *testing.T) {
	// Verify exact two-sided Garwood Poisson bounds at k=1, k=15, and k=100.
	lo1, hi1 := Poisson95CI(1)
	if math.Abs(lo1-0.025318) > 0.001 || math.Abs(hi1-5.57164) > 0.001 {
		t.Fatalf("Poisson95CI(1) unexpected: low=%.6f high=%.6f", lo1, hi1)
	}
	lo15, hi15 := Poisson95CI(15)
	if math.Abs(lo15-8.395) > 0.01 || math.Abs(hi15-24.74) > 0.01 {
		t.Fatalf("Poisson95CI(15) unexpected: low=%.4f high=%.4f", lo15, hi15)
	}
	lo100, hi100 := Poisson95CI(100)
	if math.Abs(lo100-81.36) > 0.05 || math.Abs(hi100-121.63) > 0.05 {
		t.Fatalf("Poisson95CI(100) unexpected: low=%.4f high=%.4f", lo100, hi100)
	}

	cfg, err := config.Parse([]string{"--no-watchdog", "--no-bzminer"})
	if err != nil {
		t.Fatalf("config.Parse: %v", err)
	}
	minerHS := 100e12 // 100 TH/s

	// 1. Before baseline thresholds -> collecting_baseline & pending_baseline
	v0 := ComputeVerdict(cfg, 60, 3, 45e12, &minerHS, nil)
	if v0.BaselineReady || v0.Stage != "collecting_baseline" || v0.AccuracyStatus != "pending_baseline" {
		t.Fatalf("expected collecting_baseline/pending_baseline, got %+v", v0)
	}
	if v0.ProgressPct != 5.0 || v0.EstimatedRemainingSec <= 0 {
		t.Fatalf("expected ~5%% progress and positive ETA, got progress=%.1f rem=%d", v0.ProgressPct, v0.EstimatedRemainingSec)
	}

	// 2. Baseline ready (1200s, 15 shares): miner 100 TH/s, proxy 80 TH/s falls cleanly within k=15 Poisson CI [44.8, 131.9]
	v1 := ComputeVerdict(cfg, 1200, 15, 80e12, &minerHS, nil)
	if !v1.BaselineReady || v1.Stage != "baseline_ready" || v1.AccuracyStatus != "normal_within_luck" {
		t.Fatalf("expected baseline_ready + normal_within_luck, got %+v", v1)
	}

	// 3. High confidence (100 shares): proxy 96.5 TH/s matches 100 TH/s minus 1% devfee - 2% overhead (~97 TH/s expected)
	v2 := ComputeVerdict(cfg, 2400, 100, 96.5e12, &minerHS, nil)
	if !v2.BaselineReady || v2.Stage != "high_confidence" || v2.AccuracyStatus != "normal_within_luck" {
		t.Fatalf("expected high_confidence + normal_within_luck, got %+v", v2)
	}

	// 4. Severe gap outside 95% Poisson CI at high confidence (100 shares at 50 TH/s vs 100 TH/s miner) -> investigate_gap
	v3 := ComputeVerdict(cfg, 2400, 100, 50e12, &minerHS, nil)
	if v3.AccuracyStatus != "investigate_gap" {
		t.Fatalf("expected investigate_gap, got %+v", v3)
	}
}

func TestDevFeeDestinationClassificationAndReceiptIntegrity(t *testing.T) {
	cfg, _ := config.Parse([]string{"--no-watchdog", "--no-bzminer"})
	state := NewState(cfg)
	state.RecordUserAgent("BzMiner/100.82")
	t0 := state.StartedAt()
	state.OnSessionStartAt(t0)
	state.RecordWatchdogPoll(t0.Add(5*time.Second), 5*time.Second, []string{"172.255.125.146:1200", "198.51.100.77:4444"}, nil)
	state.RecordNotify(true)
	state.RecordShareSubmitted()
	state.RecordShareDroppedStale()
	state.RecordShareSubmitted()
	state.RecordShareForwarded()
	state.RecordShareAck(true, 40*time.Millisecond, 1000, big.NewInt(1_000_000_000))

	snap := state.LiveSnapshot(t0.Add(100 * time.Second))
	if len(snap.DevFeeDestinations) != 2 {
		t.Fatalf("expected 2 devfee_destinations, got %+v", snap.DevFeeDestinations)
	}
	if snap.DevFeeWatchdog.MeasurementBasis != "socket_time_not_hashrate" || snap.DevFeeWatchdog.DevFeeStatus != "preliminary_hourly_slice" {
		t.Fatalf("expected preliminary_hourly_slice socket_time_not_hashrate for <60m session, got basis=%q status=%q", snap.DevFeeWatchdog.MeasurementBasis, snap.DevFeeWatchdog.DevFeeStatus)
	}
	if !strings.Contains(snap.DevFeeWatchdog.DevFeeNote, "upfront ~36s hourly") {
		t.Fatalf("expected hourly slice explanation in DevFeeNote, got %q", snap.DevFeeWatchdog.DevFeeNote)
	}
	if !strings.Contains(snap.HashrateReconciliation.ProxyOverheadNote, "<1 ms") || snap.HashrateReconciliation.ProxyWindowLabel == "" {
		t.Fatalf("expected window labels and <1 ms proxy_overhead_note, got %+v", snap.HashrateReconciliation)
	}

	// Verify amortized statuses at >= 3600s active mining.
	stateHourly, _ := NewState(cfg), 0
	tH := stateHourly.StartedAt()
	stateHourly.OnSessionStartAt(tH)
	stateHourly.RecordWatchdogPoll(tH.Add(10*time.Second), 36*time.Second, []string{"172.255.125.146:1200"}, nil)
	snapNormal := stateHourly.LiveSnapshot(tH.Add(3600 * time.Second))
	if snapNormal.DevFeeWatchdog.DevFeeStatus != "normal_amortized" {
		t.Fatalf("expected normal_amortized for 36s/3600s (1%%), got %q", snapNormal.DevFeeWatchdog.DevFeeStatus)
	}
	stateHourly.RecordWatchdogPoll(tH.Add(2000*time.Second), 144*time.Second, []string{"198.51.100.77:4444"}, nil)
	snapElevated := stateHourly.LiveSnapshot(tH.Add(3600 * time.Second))
	if snapElevated.DevFeeWatchdog.DevFeeStatus != "elevated_investigate" {
		t.Fatalf("expected elevated_investigate for 180s/3600s (5%%), got %q", snapElevated.DevFeeWatchdog.DevFeeStatus)
	}
	byAddr := map[string]DevFeeDestination{}
	for _, d := range snap.DevFeeDestinations {
		byAddr[d.RemoteAddr] = d
	}
	if byAddr["172.255.125.146:1200"].Classification != "known_devfee" {
		t.Fatalf("expected known_devfee for 172.255.125.146:1200, got %+v", byAddr["172.255.125.146:1200"])
	}
	if byAddr["198.51.100.77:4444"].Classification != "unverified_external" {
		t.Fatalf("expected unverified_external for 198.51.100.77:4444, got %+v", byAddr["198.51.100.77:4444"])
	}
	if snap.ProxyValueSaved.TotalRejectsPrevented != 1 || snap.ProxyValueSaved.StalesDroppedLocal != 1 {
		t.Fatalf("unexpected proxy_value_saved: %+v", snap.ProxyValueSaved)
	}

	rec, err := state.BuildReceipt(t0.Add(100 * time.Second))
	if err != nil {
		t.Fatalf("BuildReceipt: %v", err)
	}
	if len(rec.DevFeeDestinations) != 2 {
		t.Fatalf("expected devfee_destinations included in signed receipt, got %+v", rec.DevFeeDestinations)
	}
	raw, _ := json.Marshal(rec)
	_, _, ok, err := VerifyReceiptSHA256(raw)
	if err != nil || !ok {
		t.Fatalf("VerifyReceiptSHA256 failed on receipt with devfee_destinations: ok=%v err=%v", ok, err)
	}
}

func TestAutoReporterRespectsBaselineIntervalAndOptOut(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		hits.Add(1)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"status":"accepted"}`))
	}))
	defer srv.Close()

	dir := t.TempDir()

	// Default configuration must remain local-only (no automatic uploads without explicit --auto-report).
	cfgDefault, err := config.Parse([]string{
		"--no-watchdog",
		"--no-bzminer",
		"--receipt-dir", dir,
		"--report-url", srv.URL,
		"--min-baseline-sec", "0",
		"--min-baseline-shares", "0",
	})
	if err != nil {
		t.Fatalf("config.Parse default: %v", err)
	}
	if !cfgDefault.DisableAutoReport {
		t.Fatalf("expected default mode to be local-only (DisableAutoReport=true)")
	}
	stateDefault := NewState(cfgDefault)
	repDefault := NewAutoReporter(cfgDefault, stateDefault, srv.Client(), time.Second, nil)
	if _, sent := repDefault.Step(context.Background(), time.Now().UTC().Add(time.Minute)); sent || hits.Load() != 0 {
		t.Fatalf("default local-only mode submitted unexpectedly without --auto-report")
	}

	cfg, err := config.Parse([]string{
		"--no-watchdog",
		"--no-bzminer",
		"--auto-report",
		"--receipt-dir", dir,
		"--report-url", srv.URL,
		"--min-baseline-sec", "10",
		"--min-baseline-shares", "2",
		"--report-interval", "30s",
	})
	if err != nil {
		t.Fatalf("config.Parse: %v", err)
	}
	if cfg.DisableAutoReport {
		t.Fatalf("expected --auto-report to enable periodic reporting")
	}
	state := NewState(cfg)
	t0 := state.StartedAt()
	state.OnSessionStartAt(t0)

	rep := NewAutoReporter(cfg, state, srv.Client(), time.Second, nil)

	// Not ready at +5s with 1 share -> must NOT submit.
	state.RecordShareAck(true, 20*time.Millisecond, 100, big.NewInt(1000))
	if _, sent := rep.Step(context.Background(), t0.Add(5*time.Second)); sent || hits.Load() != 0 {
		t.Fatalf("auto-reporter submitted prematurely before baseline completion")
	}

	// Baseline met at +12s with 2 shares -> submits checkpoint #1.
	state.RecordShareAck(true, 20*time.Millisecond, 100, big.NewInt(1000))
	res1, sent := rep.Step(context.Background(), t0.Add(12*time.Second))
	if !sent || res1 == nil || hits.Load() != 1 {
		t.Fatalf("expected initial checkpoint submission once baseline met, sent=%v hits=%d", sent, hits.Load())
	}

	// Before 30s report interval elapses (+25s) -> skips.
	if _, sent := rep.Step(context.Background(), t0.Add(25*time.Second)); sent || hits.Load() != 1 {
		t.Fatalf("auto-reporter submitted before report interval elapsed")
	}

	// After 30s interval (+45s) -> submits checkpoint #2.
	if _, sent := rep.Step(context.Background(), t0.Add(45*time.Second)); !sent || hits.Load() != 2 {
		t.Fatalf("expected periodic checkpoint #2 after interval, sent=%v hits=%d", sent, hits.Load())
	}

	snap := state.LiveSnapshot(t0.Add(45 * time.Second))
	if snap.AutoReport.CheckpointsSubmitted != 2 || snap.AutoReport.LastReceiptID == "" {
		t.Fatalf("unexpected auto_report snapshot: %+v", snap.AutoReport)
	}

	// --no-report explicitly overrides --auto-report and must never submit.
	cfgOff, _ := config.Parse([]string{"--no-watchdog", "--no-bzminer", "--auto-report", "--no-report", "--report-url", srv.URL, "--min-baseline-sec", "0", "--min-baseline-shares", "0"})
	stateOff := NewState(cfgOff)
	repOff := NewAutoReporter(cfgOff, stateOff, srv.Client(), time.Second, nil)
	if _, sent := repOff.Step(context.Background(), time.Now().UTC().Add(time.Minute)); sent || hits.Load() != 2 {
		t.Fatalf("--no-report submitted unexpectedly")
	}
}
