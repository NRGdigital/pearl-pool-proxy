package watchdog

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/NRGdigital/pearl-pool-proxy/internal/audit"
	"github.com/NRGdigital/pearl-pool-proxy/internal/config"
)

func TestParseWindowsTasklistAndNetstat(t *testing.T) {
	tasklistOut := `"System Idle Process","0","Services","0","8 K"
"bzminer.exe","4820","Console","1","412,500 K"
"chrome.exe","9112","Console","1","200,000 K"
`
	pids := ParseWindowsTasklistCSV(tasklistOut, "bzminer")
	if len(pids) != 1 || pids[4820] != "bzminer.exe" {
		t.Fatalf("expected PID 4820 for bzminer.exe, got %+v", pids)
	}

	netstatOut := `
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    127.0.0.1:54102        127.0.0.1:3333         ESTABLISHED     4820
  TCP    192.168.1.50:54199     198.51.100.24:4444     ESTABLISHED     4820
  TCP    192.168.1.50:54201     203.0.113.10:3333      SYN_SENT        4820
  TCP    192.168.1.50:54300     1.1.1.1:443            ESTABLISHED     9112
  TCP    127.0.0.1:4014         0.0.0.0:0              LISTENING       4820
`
	recs := ParseWindowsNetstat(netstatOut, pids)
	if len(recs) != 3 {
		t.Fatalf("expected 3 active sockets for bzminer, got %d: %+v", len(recs), recs)
	}

	cfg, _ := config.Parse([]string{"--listen", "0.0.0.0:3333"})
	state := audit.NewState(cfg)
	wd := NewWatchdog("bzminer", 3333, 3334, 4014, 5*time.Second, state, nil)
	bypasses := wd.FilterBypassSockets(recs)
	if len(bypasses) != 2 {
		t.Fatalf("expected 2 external bypass sockets (even external :3333), got %+v", bypasses)
	}
	if bypasses[0].RemoteAddr != "198.51.100.24:4444" || bypasses[1].RemoteAddr != "203.0.113.10:3333" {
		t.Fatalf("unexpected bypass destinations: %+v", bypasses)
	}
}

func TestParseLinuxSS(t *testing.T) {
	ssOut := `State      Recv-Q Send-Q Local Address:Port               Peer Address:Port              Process
ESTAB      0      0      127.0.0.1:49210                  127.0.0.1:3333                 users:(("bzminer",pid=2104,fd=12))
ESTAB      0      0      10.0.0.15:51234                  198.51.100.44:4445             users:(("bzminer",pid=2104,fd=15))
ESTAB      0      0      10.0.0.15:51240                  93.184.216.34:443              users:(("curl",pid=2200,fd=4))
`
	recs := ParseLinuxSS(ssOut, "bzminer")
	if len(recs) != 2 {
		t.Fatalf("expected 2 sockets from ss -tnp, got %+v", recs)
	}
	cfg, _ := config.Parse([]string{"--listen", "0.0.0.0:3333"})
	state := audit.NewState(cfg)
	wd := NewWatchdog("bzminer", 3333, 3334, 4014, 5*time.Second, state, nil)
	bypasses := wd.FilterBypassSockets(recs)
	if len(bypasses) != 1 || bypasses[0].RemoteAddr != "198.51.100.44:4445" {
		t.Fatalf("expected single bypass 198.51.100.44:4445, got %+v", bypasses)
	}
}

type stubScanner struct {
	results [][]SocketRecord
	idx     int
}

func (s *stubScanner) Scan(_ context.Context, _ string) ([]SocketRecord, error) {
	if s.idx >= len(s.results) {
		return nil, nil
	}
	r := s.results[s.idx]
	s.idx++
	return r, nil
}

func TestWatchdogBypassAccumulation(t *testing.T) {
	cfg, _ := config.Parse([]string{"--listen", "0.0.0.0:3333", "--watchdog-interval", "5s"})
	state := audit.NewState(cfg)
	wd := NewWatchdog("bzminer", 3333, 3334, 4014, 5*time.Second, state, nil)
	wd.SetScanner(&stubScanner{
		results: [][]SocketRecord{
			{{PID: 100, Process: "bzminer.exe", LocalAddr: "127.0.0.1:50000", RemoteAddr: "127.0.0.1:3333", State: "ESTABLISHED"}},
			{{PID: 100, Process: "bzminer.exe", LocalAddr: "192.168.1.5:50001", RemoteAddr: "198.51.100.99:4444", State: "ESTABLISHED"}},
			{{PID: 100, Process: "bzminer.exe", LocalAddr: "192.168.1.5:50001", RemoteAddr: "198.51.100.99:4444", State: "ESTABLISHED"}},
			{},
			{{PID: 100, Process: "bzminer.exe", LocalAddr: "192.168.1.5:50002", RemoteAddr: "198.51.100.99:4444", State: "ESTABLISHED"}},
		},
	})

	for i := 0; i < 5; i++ {
		if _, err := wd.ScanOnce(context.Background()); err != nil {
			t.Fatalf("ScanOnce #%d: %v", i, err)
		}
	}

	stats := state.WatchdogSnapshot(time.Now().UTC())
	if stats.PollsTotal != 5 {
		t.Fatalf("expected 5 polls, got %d", stats.PollsTotal)
	}
	// Two contiguous bypass episodes: polls #2-#3 (10s) and poll #5 (5s) => 2 events, 15s total.
	if stats.BypassEventsCount != 2 || stats.BypassDurationSec != 15.0 {
		t.Fatalf("expected 2 bypass events / 15s, got %+v", stats)
	}
	if len(stats.Destinations) != 1 || stats.Destinations[0].Hits != 3 || stats.Destinations[0].ObservedSec != 15.0 {
		t.Fatalf("unexpected destinations: %+v", stats.Destinations)
	}
}

type stubExeResolver struct {
	path string
}

func (s stubExeResolver) ResolvePath(_ context.Context, _ int) (string, error) {
	return s.path, nil
}

func TestWatchdogAutoAttestsRunningMinerBinary(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "bzminer_v100.82_windows")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	fakeBin := filepath.Join(dir, "bzminer.exe")
	if err := os.WriteFile(fakeBin, []byte("fake-bzminer-binary-bytes"), 0o644); err != nil {
		t.Fatalf("write fake bin: %v", err)
	}
	wantSHA, err := config.FileSHA256(fakeBin)
	if err != nil {
		t.Fatalf("FileSHA256: %v", err)
	}

	cfg, _ := config.Parse([]string{"--listen", "0.0.0.0:3333"})
	state := audit.NewState(cfg)
	wd := NewWatchdog("bzminer", 3333, 3334, 4014, 5*time.Second, state, nil)
	wd.SetScanner(&stubScanner{
		results: [][]SocketRecord{
			{{PID: 7777, Process: "bzminer.exe", LocalAddr: "127.0.0.1:50000", RemoteAddr: "127.0.0.1:3333", State: "ESTABLISHED"}},
		},
	})
	wd.SetExePathResolver(stubExeResolver{path: fakeBin})

	if _, err := wd.ScanOnce(context.Background()); err != nil {
		t.Fatalf("ScanOnce: %v", err)
	}
	snap := state.LiveSnapshot(time.Now().UTC())
	if snap.Miner.BinarySHA256 == nil || *snap.Miner.BinarySHA256 != wantSHA {
		t.Fatalf("expected auto-attested binary_sha256=%s, got %v", wantSHA, snap.Miner.BinarySHA256)
	}
	if snap.Miner.SoftwareName != "BzMiner" || snap.Miner.SoftwareVersion != "100.82" {
		t.Fatalf("expected inferred BzMiner/100.82 from path, got %+v", snap.Miner)
	}
}

func TestNativeOSProcessPathResolverOnCurrentProcess(t *testing.T) {
	p, err := resolveOSProcessPath(context.Background(), os.Getpid())
	if err != nil {
		t.Fatalf("resolveOSProcessPath(self): %v", err)
	}
	if p == "" {
		t.Fatalf("expected non-empty executable path for current process")
	}
	sha, err := config.FileSHA256(p)
	if err != nil || len(sha) != 64 {
		t.Fatalf("failed to SHA-256 hash resolved executable %q: sha=%q err=%v", p, sha, err)
	}
}

func TestInferMinerFromPathAllMiners(t *testing.T) {
	cases := []struct {
		exePath  string
		procName string
		wantName string
		wantVer  string
	}{
		{`C:\miners\bzminer_v100.93_windows\bzminer.exe`, "bzminer.exe", "BzMiner", "100.93"},
		{`C:\miners\SRBMiner-Multi-3-9-3\SRBMiner-MULTI.exe`, "SRBMiner-MULTI.exe", "SRBMiner-MULTI", "3.9.3"},
		{`C:\miners\dynohash-0.1.13\dynohash.exe`, "dynohash.exe", "DynoHash", "0.1.13"},
		{`C:\miners\tw-pearl-miner-3.6.0\pearl-gpu-miner.exe`, "pearl-gpu-miner.exe", "tw-pearl-miner", "3.6.0"},
		{`C:\miners\six-pearl-miner-0.1.6\six-pearl-miner.exe`, "six-pearl-miner.exe", "six-pearl-miner", "0.1.6"},
		{`C:\miners\onezerominer-1.8.7\onezerominer.exe`, "onezerominer.exe", "OneZeroMiner", "1.8.7"},
		{`C:\miners\peakminer-2.22.3\peakminer.exe`, "peakminer.exe", "PeakMiner", "2.22.3"},
		{`C:\miners\ForgeMiner-2.1.4\forge.exe`, "forge.exe", "ForgeMiner", "2.1.4"},
	}
	for _, tc := range cases {
		gotName, gotVer := InferMinerFromPath(tc.exePath, tc.procName)
		if gotName != tc.wantName || gotVer != tc.wantVer {
			t.Fatalf("InferMinerFromPath(%q): got (%q, %q), want (%q, %q)",
				tc.exePath, gotName, gotVer, tc.wantName, tc.wantVer)
		}
	}
}
