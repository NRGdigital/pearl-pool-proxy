package audit

import (
	"encoding/json"
	"math"
	"math/big"
	"testing"
	"time"

	"github.com/NRGdigital/pearl-pool-proxy/internal/config"
)

func TestNormalizeGPUNameAndPrefixMatching(t *testing.T) {
	cases := []struct {
		raw    string
		want   string
		vendor string
	}{
		{"ASUS GeForce RTX(TM) 4090", "NVIDIA GeForce RTX 4090", "NVIDIA"},
		{"NVIDIA GeForce RTX 5060 Laptop GPU", "NVIDIA GeForce RTX 5060 Laptop GPU", "NVIDIA"},
		{"Sapphire AMD Radeon AI PRO R9700", "AMD Radeon AI PRO R9700", "AMD"},
		{"Advanced Micro Devices, Inc. [AMD/ATI] Radeon RX 7900 XTX", "AMD Radeon RX 7900 XTX", "AMD"},
		{"Intel(R) Arc(TM) B580 Graphics", "Intel Arc B580 Graphics", "Intel"},
	}
	for _, tc := range cases {
		gotName, gotVendor := NormalizeGPUName(tc.raw)
		if gotName != tc.want || gotVendor != tc.vendor {
			t.Errorf("NormalizeGPUName(%q) = (%q, %q), want (%q, %q)", tc.raw, gotName, gotVendor, tc.want, tc.vendor)
		}
	}

	rigKeys := []string{"rig01", "rig01-bay2"}
	if got := SelectLongestRigPrefix("rig01-bay2-workerA", rigKeys); got != "rig01-bay2" {
		t.Fatalf("expected longest rig prefix rig01-bay2, got %q", got)
	}
	if got := SelectLongestRigPrefix("rig01.gpu", rigKeys); got != "rig01" {
		t.Fatalf("expected rig01 prefix, got %q", got)
	}
	if got := SelectLongestRigPrefix("rig010", rigKeys); got != "" {
		t.Fatalf("expected no boundary match for rig010, got %q", got)
	}
}

func TestShareCalibratedGPUsAndNoDoubleCounting(t *testing.T) {
	// Rig mode: miner reports inflated 2x hashrate across 2 unequal GPUs; calibrated_hs must scale back to proxy_verified_hs.
	cfg, err := config.Parse([]string{"--mode", "rig", "--no-watchdog", "--bzminer-url", "http://127.0.0.1:4014"})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	state := NewState(cfg)
	t0 := state.StartedAt()
	sID, _ := state.OnSessionStartAtRemote(t0, "127.0.0.1:50000")
	state.BindSessionWorker(sID, "homeRig")
	// 1e14 work / 10s = 10 TH/s proxy_verified_hs
	state.RecordShareAckForWorker("homeRig", true, 25*time.Millisecond, 1000, new(big.Int).SetUint64(100_000_000_000_000))
	sample := BzMinerSample{
		Timestamp:    t0.Add(5 * time.Second),
		SoftwareName: "BzMiner",
		Version:      "100.82",
		HashrateHS:   20e12, // inflated 2x vs 10 TH/s proxy verified!
		PowerWatts:   300,
		Devices: []GPUDeviceSample{
			{Index: 0, RawName: "ASUS GeForce RTX 4090", ReportedHS: 15e12, PowerW: 200},
			{Index: 1, RawName: "MSI GeForce RTX 4070", ReportedHS: 5e12, PowerW: 100},
		},
	}
	// Multiple polls + multiple worker sessions should average without duplicating GPUs.
	state.RecordBzMinerSample(sample)
	state.RecordBzMinerSample(sample)

	snap := state.LiveSnapshot(t0.Add(10 * time.Second))
	if snap.SetupMode != config.ModeRig || len(snap.GPUs) != 2 {
		t.Fatalf("expected mode=rig and 2 deduplicated GPUs, got mode=%s gpus=%+v", snap.SetupMode, snap.GPUs)
	}
	// Total calibrated hashrate = 10 TH/s (GPU0 = 7.5 TH/s @ 200W -> 0.0375 TH/W; GPU1 = 2.5 TH/s @ 100W -> 0.025 TH/W).
	if math.Abs(snap.GPUs[0].CalibratedHS-7.5e12) > 1e9 || math.Abs(snap.GPUs[1].CalibratedHS-2.5e12) > 1e9 {
		t.Fatalf("unexpected share calibration: gpu0=%v gpu1=%v", snap.GPUs[0].CalibratedHS, snap.GPUs[1].CalibratedHS)
	}
	if snap.GPUs[0].EfficiencyTHW == nil || math.Abs(*snap.GPUs[0].EfficiencyTHW-0.0375) > 0.001 {
		t.Fatalf("unexpected GPU0 efficiency: %+v", snap.GPUs[0].EfficiencyTHW)
	}

	// Server mode with multi-worker farm agent heartbeat: no double counting across 2 worker names on the same rig, and no required devfee_watchdog.
	srvCfg, err := config.Parse([]string{"--mode", "server"})
	if err != nil {
		t.Fatalf("Parse server: %v", err)
	}
	srvState := NewState(srvCfg)
	t1 := srvState.StartedAt()
	sA, _ := srvState.OnSessionStartAtRemote(t1, "192.168.1.50:40001")
	srvState.BindSessionWorker(sA, "farm01-gpuA")
	sB, _ := srvState.OnSessionStartAtRemote(t1, "192.168.1.50:40002")
	srvState.BindSessionWorker(sB, "farm01-gpuB")
	srvState.RecordShareAckForWorker("farm01-gpuA", true, 30*time.Millisecond, 1000, new(big.Int).SetUint64(60_000_000_000_000))
	srvState.RecordShareAckForWorker("farm01-gpuB", true, 35*time.Millisecond, 1000, new(big.Int).SetUint64(40_000_000_000_000))

	gpuCount, matched := srvState.RecordAgentHeartbeat(AgentHeartbeat{
		WorkerPrefix:    "farm01",
		Timestamp:       t1.Add(5 * time.Second).Unix(),
		SoftwareName:    "BzMiner",
		SoftwareVersion: "100.82",
		BinarySHA256:    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		HashrateHS:      10e12,
		Devices: []GPUDeviceSample{
			{Index: 0, GPUName: "AMD Radeon AI PRO R9700", Vendor: "AMD", ReportedHS: 10e12, PowerW: 210},
		},
	})
	if gpuCount != 1 || len(matched) != 2 {
		t.Fatalf("expected 1 GPU and 2 matched workers, got gpus=%d matched=%v", gpuCount, matched)
	}
	rec, err := srvState.BuildReceipt(t1.Add(10 * time.Second))
	if err != nil {
		t.Fatalf("BuildReceipt server: %v", err)
	}
	if rec.SetupMode != config.ModeServer || rec.WorkerCount != 2 || len(rec.GPUs) != 1 || rec.DevFeeWatchdog != nil {
		t.Fatalf("unexpected server receipt: mode=%s workers=%d gpus=%d wd=%+v", rec.SetupMode, rec.WorkerCount, len(rec.GPUs), rec.DevFeeWatchdog)
	}
	if math.Abs(rec.GPUs[0].CalibratedHS-10e12) > 1e9 {
		t.Fatalf("expected farm01 calibrated HS = 10 TH/s across both workers without double counting, got %v", rec.GPUs[0].CalibratedHS)
	}
	raw, _ := json.Marshal(rec)
	if _, _, ok, err := VerifyReceiptSHA256(raw); err != nil || !ok {
		t.Fatalf("server receipt canonical SHA-256 verify failed: ok=%v err=%v", ok, err)
	}
}

func TestNormalizeGPUModelROCmAndPCIMapping(t *testing.T) {
	const gib32 = int64(32) * 1024 * 1024 * 1024
	const gib16 = int64(16) * 1024 * 1024 * 1024

	cases := []struct {
		raw       string
		vram      int64
		pci       string
		wantName  string
		wantVend  string
		wantRawID string
	}{
		{"gfx1201", gib32, "1002:7550", "AMD Radeon AI PRO R9700 32GB", "AMD", "gfx1201"},
		{"gfx1201", gib16, "1002:7550", "AMD Radeon RX 9070 XT / 9070 16GB", "AMD", "gfx1201"},
		{"gfx1201", 0, "", "AMD Radeon AI PRO R9700 / RX 9070 Series (Navi 48)", "AMD", "gfx1201"},
		{"gfx1200", 0, "", "AMD Radeon RX 9060 Series (Navi 44)", "AMD", "gfx1200"},
		{"gfx1100", 0, "", "AMD Radeon RX 7900 Series / PRO W7900 (Navi 31)", "AMD", "gfx1100"},
		{"gfx1101", 0, "", "AMD Radeon RX 7800 / 7700 XT (Navi 32)", "AMD", "gfx1101"},
		{"gfx1102", 0, "", "AMD Radeon RX 7600 Series (Navi 33)", "AMD", "gfx1102"},
		{"gfx1030", 0, "", "AMD Radeon RX 6900 / 6800 Series (Navi 21)", "AMD", "gfx1030"},
		{"gfx1031", 0, "", "AMD Radeon RX 6700 Series (Navi 22)", "AMD", "gfx1031"},
		{"gfx1032", 0, "", "AMD Radeon RX 6600 Series (Navi 23)", "AMD", "gfx1032"},
		{"gfx942", 0, "", "AMD Instinct MI300X / MI300A", "AMD", "gfx942"},
		{"gfx90a", 0, "", "AMD Instinct MI250X / MI210", "AMD", "gfx90a"},
		{"1002:7550", gib32, "", "AMD Radeon AI PRO R9700 32GB", "AMD", "1002:7550"},
	}
	for _, tc := range cases {
		gotName, gotVendor, gotRaw := NormalizeGPUModel(tc.raw, tc.vram, tc.pci)
		if gotName != tc.wantName || gotVendor != tc.wantVend || gotRaw != tc.wantRawID {
			t.Errorf("NormalizeGPUModel(%q, %d, %q) = (%q, %q, %q), want (%q, %q, %q)",
				tc.raw, tc.vram, tc.pci, gotName, gotVendor, gotRaw, tc.wantName, tc.wantVend, tc.wantRawID)
		}
	}

	// Verify receipt preserves untouched raw_device_name + optional VRAM/PCI metadata and canonical SHA-256 verifies.
	cfg, err := config.Parse([]string{"--mode", "rig", "--no-watchdog", "--bzminer-url", "http://127.0.0.1:4014"})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	state := NewState(cfg)
	t0 := state.StartedAt()
	sid, _ := state.OnSessionStartAtRemote(t0, "127.0.0.1:50001")
	state.BindSessionWorker(sid, "rig-amd")
	state.RecordShareAckForWorker("rig-amd", true, 20*time.Millisecond, 1000, new(big.Int).SetUint64(120_000_000_000_000))
	state.RecordBzMinerSample(BzMinerSample{
		Timestamp:    t0.Add(5 * time.Second),
		SoftwareName: "BzMiner",
		Version:      "100.82",
		HashrateHS:   120e12,
		PowerWatts:   210,
		Devices: []GPUDeviceSample{
			{
				Index:         0,
				RawName:       "gfx1201",
				RawDeviceName: "gfx1201",
				GPUName:       "AMD Radeon AI PRO R9700 32GB",
				Vendor:        "AMD",
				VRAMBytes:     gib32,
				PCIBusID:      "0000:03:00.0",
				PCIDeviceID:   "1002:7550",
				ReportedHS:    120e12,
				PowerW:        210,
			},
		},
	})
	rec, err := state.BuildReceipt(t0.Add(10 * time.Second))
	if err != nil {
		t.Fatalf("BuildReceipt: %v", err)
	}
	if len(rec.GPUs) != 1 || rec.GPUs[0].RawDeviceName != "gfx1201" || rec.GPUs[0].VRAMBytes != gib32 || rec.GPUs[0].PCIBusID != "0000:03:00.0" || rec.GPUs[0].PCIDeviceID != "1002:7550" {
		t.Fatalf("expected raw_device_name and metadata preserved, got %+v", rec.GPUs)
	}
	if rec.GPUs[0].GPUName != "AMD Radeon AI PRO R9700 32GB" || rec.GPUs[0].Vendor != "AMD" {
		t.Fatalf("expected normalized R9700 name & AMD vendor, got %+v", rec.GPUs[0])
	}
	raw, _ := json.Marshal(rec)
	if _, _, ok, err := VerifyReceiptSHA256(raw); err != nil || !ok {
		t.Fatalf("receipt SHA-256 verification failed: ok=%v err=%v", ok, err)
	}
}
