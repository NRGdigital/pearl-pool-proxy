package bzminer

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/NRGdigital/pearl-pool-proxy/internal/audit"
	"github.com/NRGdigital/pearl-pool-proxy/internal/config"
)

func TestPollerSnapshotPrimaryAndStatusFallback(t *testing.T) {
	t.Run("snapshot_endpoint_preferred", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/snapshot" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{
					"bzminer_version": "100.82",
					"watchdog_restarts": 0,
					"pools": [
						{"algorithm": "pearl", "hashrate": 115504951323165.0, "valid_solutions": 621, "rejected_solutions": 12, "stale_solutions": 2, "invalid_solutions": 0, "average_latency": 41.2}
					],
					"devices": [
						{"name": "AMD Radeon AI PRO R9700", "power": 210.5, "hashrate": [115504951323165.0]}
					]
				}`))
				return
			}
			http.NotFound(w, r)
		}))
		defer srv.Close()

		cfg, _ := config.Parse([]string{"--no-watchdog", "--bzminer-url", srv.URL})
		state := audit.NewState(cfg)
		p := NewPoller(srv.URL, "", time.Second, state, nil)
		sample, err := p.FetchOnce(context.Background())
		if err != nil {
			t.Fatalf("FetchOnce: %v", err)
		}
		if sample.HashrateHS != 115504951323165.0 || sample.ValidSolutions != 621 || sample.Version != "100.82" {
			t.Fatalf("unexpected sample: %+v", sample)
		}
		if len(sample.GPUModels) != 1 || sample.GPUModels[0] != "AMD Radeon AI PRO R9700" {
			t.Fatalf("unexpected GPU models: %v", sample.GPUModels)
		}
	})

	t.Run("fallback_to_status_on_404", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/status" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{
					"bzminer_version": "100.82",
					"watchdog_restarts": 1,
					"pools": [
						{"algo": "pearl", "hashrate": 60123456789000.0, "valid_solutions": 48, "rejected_solutions": 0, "invalid_solutions": 0, "average_latency": 39.5}
					],
					"devices": [
						{"name": "NVIDIA GeForce RTX 5060 Laptop GPU", "power": 95.0}
					]
				}`))
				return
			}
			http.NotFound(w, r)
		}))
		defer srv.Close()

		cfg, _ := config.Parse([]string{"--no-watchdog", "--bzminer-url", srv.URL})
		state := audit.NewState(cfg)
		p := NewPoller(srv.URL, "", time.Second, state, nil)
		sample, err := p.FetchOnce(context.Background())
		if err != nil {
			t.Fatalf("FetchOnce fallback: %v", err)
		}
		if sample.HashrateHS != 60123456789000.0 || sample.WatchdogRestarts != 1 {
			t.Fatalf("unexpected fallback sample: %+v", sample)
		}
		state.RecordBzMinerSample(sample)
		snap := state.LiveSnapshot(time.Now().UTC())
		if snap.HashrateReconciliation.MinerReportedHS == nil || *snap.HashrateReconciliation.MinerReportedHS != 60123456789000.0 {
			t.Fatalf("expected miner_reported_hs populated, got %+v", snap.HashrateReconciliation)
		}
	})
}
