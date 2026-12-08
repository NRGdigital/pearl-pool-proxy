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
		p := NewPoller(srv.URL, nil, time.Second, state, nil)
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
		p := NewPoller(srv.URL, nil, time.Second, state, nil)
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

	t.Run("snapshot_merges_missing_version_power_latency_from_status", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/api/snapshot":
				// Simulates /api/snapshot returning hashrate without version, power, or latency.
				_, _ = w.Write([]byte(`{
					"pools": [{"algo": "pearl", "hashrate": 61000000000000.0, "valid_solutions": 12}],
					"gpus": [{"name": "NVIDIA GeForce RTX 5060 Laptop GPU"}]
				}`))
			case "/status":
				// /status supplies bzminer_version, device power (72.4w), and average_latency (348ms).
				_, _ = w.Write([]byte(`{
					"bzminer_version": "100.82",
					"pools": [{"algorithm": "pearl", "hashrate": 61000000000000.0, "average_latency": "348ms"}],
					"devices": [{"name": "NVIDIA GeForce RTX 5060 Laptop GPU", "power": "72.4w"}]
				}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		cfg, _ := config.Parse([]string{"--no-watchdog", "--bzminer-url", srv.URL})
		state := audit.NewState(cfg)
		p := NewPoller(srv.URL, nil, time.Second, state, nil)
		sample, err := p.FetchOnce(context.Background())
		if err != nil {
			t.Fatalf("FetchOnce merge: %v", err)
		}
		if sample.Version != "100.82" || sample.PowerWatts != 72.4 || sample.AverageLatencyMS != 348.0 {
			t.Fatalf("expected merged version=100.82 power=72.4 latency=348, got %+v", sample)
		}
		state.RecordBzMinerSample(sample)
		snap := state.LiveSnapshot(time.Now().UTC())
		if snap.Miner.SoftwareName != "BzMiner" || snap.Miner.SoftwareVersion != "100.82" || snap.Miner.UserAgent != "BzMiner/100.82" {
			t.Fatalf("expected BzMiner/100.82 identification, got %+v", snap.Miner)
		}
		if snap.MinerLatestAPI == nil || snap.MinerLatestAPI.PowerWatts != 72.4 || snap.MinerLatestAPI.AverageLatencyMS != 348.0 {
			t.Fatalf("expected power=72.4 and latency=348 in MinerLatestAPI, got %+v", snap.MinerLatestAPI)
		}
	})

	t.Run("gpupool_auto_discovery_and_worker_matching", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"coin": "prl",
				"hashrate5m": 42000000000000.0,
				"workers": [
					{"name": "otherRig", "hashrate5m": 12000000000000.0},
					{"name": "rig01", "hashrate5m": 30000000000000.0}
				]
			}`))
		}))
		defer srv.Close()

		cfg, _ := config.Parse([]string{"--no-watchdog", "--upstream", "stratum+tcp://prl.gpupool.org:3336", "--wallet", config.DefaultWallet})
		cands := cfg.PoolAPICandidates()
		if len(cands) < 2 || cands[0] != "https://prl.gpupool.org/prlpool/api/v1/prl/miners/"+config.DefaultWallet {
			t.Fatalf("unexpected GPUpool auto-discovered candidates: %v", cands)
		}
		cfgNonGPUpool, _ := config.Parse([]string{"--no-watchdog", "--upstream", "stratum+tcp://prl.herominers.com:1147"})
		if nonCands := cfgNonGPUpool.PoolAPICandidates(); len(nonCands) != 0 {
			t.Fatalf("expected no auto pool candidates for non-gpupool host, got %v", nonCands)
		}

		state := audit.NewState(cfg)
		state.RecordWorker("rig01")
		p := NewPoller("", []string{"http://127.0.0.1:1/dead", srv.URL}, time.Second, state, nil)
		sample, err := p.FetchPoolOnce(context.Background())
		if err != nil {
			t.Fatalf("FetchPoolOnce: %v", err)
		}
		if sample.HashrateHS != 30000000000000.0 || sample.WindowLabel != "5m rolling" {
			t.Fatalf("expected worker rig01 hashrate 30T (5m rolling), got hs=%v win=%q", sample.HashrateHS, sample.WindowLabel)
		}
		state.RecordPoolAPISample(sample)
		snap := state.LiveSnapshot(time.Now().UTC())
		if snap.HashrateReconciliation.PoolReportedHS == nil || *snap.HashrateReconciliation.PoolReportedHS != 30000000000000.0 || snap.HashrateReconciliation.PoolWindowLabel != "5m rolling" {
			t.Fatalf("expected pool_reported_hs=30T and pool_window_label=5m rolling in snapshot, got %+v", snap.HashrateReconciliation)
		}
	})

	t.Run("multi_worker_server_pool_summing_and_per_device_extraction", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/api/snapshot":
				_, _ = w.Write([]byte(`{
					"bzminer_version": "100.82",
					"pools": [{"algo": "pearl", "hashrate": 100000000000000.0}],
					"devices": [
						{"id": 0, "name": "ASUS GeForce RTX 4090", "power": 300, "hashrate": 60000000000000.0},
						{"id": 1, "name": "Sapphire AMD Radeon AI PRO R9700", "power": 210, "hashrate": 40000000000000.0}
					]
				}`))
			case "/pool":
				_, _ = w.Write([]byte(`{
					"hashrate5m": 150000000000000.0,
					"workers": [
						{"name": "rig01", "hashrate5m": 60000000000000.0},
						{"name": "rig02", "hashrate5m": 40000000000000.0},
						{"name": "unrelated", "hashrate5m": 50000000000000.0}
					]
				}`))
			}
		}))
		defer srv.Close()

		sample, err := FetchFromURL(context.Background(), nil, srv.URL)
		if err != nil {
			t.Fatalf("FetchFromURL: %v", err)
		}
		if len(sample.Devices) != 2 || sample.Devices[0].GPUName != "NVIDIA GeForce RTX 4090" || sample.Devices[1].Vendor != "AMD" {
			t.Fatalf("unexpected per-device extraction: %+v", sample.Devices)
		}

		cfg, _ := config.Parse([]string{"--mode", "server"})
		state := audit.NewState(cfg)
		state.BindSessionWorker(state.OnSessionStart(), "rig01")
		state.BindSessionWorker(state.OnSessionStart(), "rig02")
		p := NewPoller("", []string{srv.URL + "/pool"}, time.Second, state, nil)
		poolSample, err := p.FetchPoolOnce(context.Background())
		if err != nil {
			t.Fatalf("FetchPoolOnce server: %v", err)
		}
		if poolSample.HashrateHS != 100000000000000.0 {
			t.Fatalf("expected sum(rig01+rig02)=100T, got %v", poolSample.HashrateHS)
		}
	})

	t.Run("amd_gfx1201_vram_pci_enrichment_and_srbminer_fallback", func(t *testing.T) {
		bzSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/api/snapshot":
				_, _ = w.Write([]byte(`{
					"bzminer_version": "100.82",
					"pools": [{"algo": "pearl", "hashrate": 121000000000000.0, "average_latency": 44.0}],
					"devices": [{"id": 0, "name": "gfx1201", "power": 208.0, "hashrate": 121000000000000.0}]
				}`))
			case "/status":
				_, _ = w.Write([]byte(`{
					"bzminer_version": "100.82",
					"devices": [{
						"id": 0,
						"name": "gfx1201",
						"total_memory": 34359738368,
						"pci_bus_id": "0000:03:00.0",
						"pci_vendor_id": "1002",
						"pci_device_id": "0x7550"
					}]
				}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer bzSrv.Close()

		bzSample, err := FetchFromURL(context.Background(), nil, bzSrv.URL)
		if err != nil {
			t.Fatalf("FetchFromURL bzminer gfx1201: %v", err)
		}
		if len(bzSample.Devices) != 1 {
			t.Fatalf("expected 1 device, got %+v", bzSample.Devices)
		}
		dev := bzSample.Devices[0]
		if dev.RawDeviceName != "gfx1201" || dev.GPUName != "AMD Radeon AI PRO R9700 32GB" || dev.Vendor != "AMD" {
			t.Fatalf("unexpected gfx1201 normalization: %+v", dev)
		}
		if dev.VRAMBytes != 34359738368 || dev.PCIBusID != "0000:03:00.0" || dev.PCIDeviceID != "1002:7550" {
			t.Fatalf("unexpected VRAM/PCI extraction: %+v", dev)
		}

		srbSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/api" {
				_, _ = w.Write([]byte(`{
					"miner_version": "2.7.5",
					"algorithms": [{
						"name": "pearl",
						"hashrate": {"gpu": {"gpu0": 88000000000000.0, "total": 88000000000000.0}, "1min": 88000000000000.0},
						"shares": {"accepted": 30, "rejected": 0, "stale": 0}
					}],
					"gpu_devices": [{
						"id": 0,
						"bus_id": 3,
						"device": "gfx1201",
						"device_id": "0x7550",
						"memory": 16384,
						"gpu_power": 220
					}]
				}`))
				return
			}
			http.NotFound(w, r)
		}))
		defer srbSrv.Close()

		srbSample, err := FetchFromURL(context.Background(), nil, srbSrv.URL)
		if err != nil {
			t.Fatalf("FetchFromURL srbminer fallback: %v", err)
		}
		if srbSample.SoftwareName != "SRBMiner-MULTI" || srbSample.ValidSolutions != 30 || len(srbSample.Devices) != 1 {
			t.Fatalf("unexpected SRBMiner sample: %+v", srbSample)
		}
		srbDev := srbSample.Devices[0]
		if srbDev.RawDeviceName != "gfx1201" || srbDev.GPUName != "AMD Radeon RX 9070 XT / 9070 16GB" || srbDev.Vendor != "AMD" {
			t.Fatalf("unexpected SRBMiner GPU normalization: %+v", srbDev)
		}
		if srbDev.VRAMBytes != 17179869184 || srbDev.PCIBusID != "0000:03:00.0" {
			t.Fatalf("expected 16GiB & 0000:03:00.0, got %+v", srbDev)
		}
	})
}
