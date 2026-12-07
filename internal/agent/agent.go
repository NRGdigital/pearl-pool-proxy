package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/NRGdigital/pearl-pool-proxy/internal/audit"
	"github.com/NRGdigital/pearl-pool-proxy/internal/bzminer"
	"github.com/NRGdigital/pearl-pool-proxy/internal/config"
	"github.com/NRGdigital/pearl-pool-proxy/internal/watchdog"
)

// Run executes lightweight `--agent` mode on a farm mining rig, periodically polling
// the local miner HTTP API, binary SHA-256, and optional socket watchdog, then pushing
// AgentHeartbeat updates to `<cfg.ProxyURL>/agent/heartbeat`.
func Run(ctx context.Context, cfg *config.Config, logger *log.Logger) error {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	targetURL := strings.TrimRight(strings.TrimSpace(cfg.ProxyURL), "/") + "/agent/heartbeat"
	interval := cfg.BzMinerInterval
	if interval <= 0 {
		interval = 10 * time.Second
	}

	hostname, _ := os.Hostname()
	localState := audit.NewState(cfg)
	var wd *watchdog.Watchdog
	if !cfg.DisableWatchdog {
		wd = watchdog.NewWatchdog(
			cfg.MinerProc,
			cfg.ListenPort,
			cfg.APIPort,
			cfg.BzMinerPort,
			interval,
			localState,
			logger,
		)
	}

	client := &http.Client{Timeout: 5 * time.Second}
	var prevPolls int64
	var prevBypassSec float64

	logger.Printf("Pearl Pool Proxy v%s --agent started", config.Version)
	logger.Printf("  Worker prefix  : %s (hostname=%s)", cfg.WorkerPrefix, hostname)
	logger.Printf("  Server proxy   : %s", targetURL)
	if !cfg.DisableBzMiner && cfg.BzMinerURL != "" {
		logger.Printf("  Miner API      : %s (every %s)", cfg.BzMinerURL, interval)
	}
	if cfg.MinerBinarySHA256 != "" {
		logger.Printf("  Miner binary   : %s (sha256=%s)", cfg.MinerBinPath, cfg.MinerBinarySHA256)
	}

	sendOnce := func() {
		now := time.Now().UTC()
		hb := audit.AgentHeartbeat{
			WorkerPrefix: cfg.WorkerPrefix,
			Timestamp:    now.Unix(),
			Hostname:     hostname,
			BinarySHA256: cfg.MinerBinarySHA256,
			OS:           runtime.GOOS,
		}

		if !cfg.DisableBzMiner && strings.TrimSpace(cfg.BzMinerURL) != "" {
			if sample, err := bzminer.FetchFromURL(ctx, client, cfg.BzMinerURL); err == nil {
				hb.SoftwareName = sample.SoftwareName
				hb.SoftwareVersion = sample.Version
				hb.HashrateHS = sample.HashrateHS
				hb.PowerWatts = sample.PowerWatts
				hb.Devices = sample.Devices
			} else {
				logger.Printf("[agent] miner API %s failed: %v", cfg.BzMinerURL, err)
			}
		}

		if wd != nil {
			recs, err := wd.ScanOnce(ctx)
			if err == nil && len(recs) > 0 {
				addrs := make([]string, 0, len(recs))
				for _, r := range recs {
					addrs = append(addrs, r.RemoteAddr)
				}
				hb.BypassDestinations = addrs
			}
			snap := localState.LiveSnapshot(now)
			if snap.DevFeeWatchdog.PollsTotal > prevPolls {
				hb.WatchdogPollsDelta = snap.DevFeeWatchdog.PollsTotal - prevPolls
				prevPolls = snap.DevFeeWatchdog.PollsTotal
			}
			if snap.DevFeeWatchdog.BypassDurationSec > prevBypassSec {
				hb.BypassDurationDelta = snap.DevFeeWatchdog.BypassDurationSec - prevBypassSec
				prevBypassSec = snap.DevFeeWatchdog.BypassDurationSec
			}
			if hb.BinarySHA256 == "" && snap.Miner.BinarySHA256 != nil {
				hb.BinarySHA256 = *snap.Miner.BinarySHA256
			}
			if hb.SoftwareName == "" && snap.Miner.SoftwareName != "unknown" {
				hb.SoftwareName = snap.Miner.SoftwareName
			}
			if hb.SoftwareVersion == "" && snap.Miner.SoftwareVersion != "unknown" {
				hb.SoftwareVersion = snap.Miner.SoftwareVersion
			}
		}

		body, err := json.Marshal(hb)
		if err != nil {
			logger.Printf("[agent] marshal heartbeat: %v", err)
			return
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(body))
		if err != nil {
			logger.Printf("[agent] build heartbeat request: %v", err)
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "pearl-pool-proxy-agent/"+config.Version)
		resp, err := client.Do(req)
		if err != nil {
			logger.Printf("[agent] POST %s failed: %v", targetURL, err)
			return
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			logger.Printf("[agent] POST %s returned HTTP %d", targetURL, resp.StatusCode)
		}
	}

	sendOnce()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			logger.Printf("[agent] shutting down...")
			return nil
		case <-ticker.C:
			sendOnce()
		}
	}
}

func FormatSummary(cfg *config.Config) string {
	return fmt.Sprintf("agent(prefix=%s -> %s)", cfg.WorkerPrefix, cfg.ProxyURL)
}
