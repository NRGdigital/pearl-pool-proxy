package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/NRGdigital/pearl-pool-proxy/internal/agent"
	"github.com/NRGdigital/pearl-pool-proxy/internal/audit"
	"github.com/NRGdigital/pearl-pool-proxy/internal/bzminer"
	"github.com/NRGdigital/pearl-pool-proxy/internal/config"
	"github.com/NRGdigital/pearl-pool-proxy/internal/mcp"
	"github.com/NRGdigital/pearl-pool-proxy/internal/stratum"
	"github.com/NRGdigital/pearl-pool-proxy/internal/watchdog"
)

func main() {
	cfg, err := config.Parse(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "pearl-pool-proxy: %v\n", err)
		os.Exit(2)
	}
	if cfg.ShowVersion {
		fmt.Printf("pearl-pool-proxy v%s (Pearl Observer / NRG Digital)\n", config.Version)
		return
	}

	logger := log.New(os.Stdout, "", log.LstdFlags|log.LUTC)
	state := audit.NewState(cfg)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if cfg.AgentMode {
		if err := agent.Run(ctx, cfg, logger); err != nil {
			logger.Fatalf("agent failed: %v", err)
		}
		return
	}

	proxy := stratum.NewProxy(cfg, state, logger)
	stratumAddr, err := proxy.Start(ctx)
	if err != nil {
		logger.Fatalf("failed to start stratum proxy: %v", err)
	}

	var wd *watchdog.Watchdog
	if !cfg.DisableWatchdog {
		wd = watchdog.NewWatchdog(
			cfg.MinerProc,
			cfg.ListenPort,
			cfg.APIPort,
			cfg.BzMinerPort,
			cfg.WatchdogInterval,
			state,
			logger,
		)
		go wd.Run(ctx)
	}

	poolURLs := cfg.PoolAPICandidates()
	bzBaseURL := cfg.BzMinerURL
	if cfg.DisableBzMiner {
		bzBaseURL = ""
	}
	if bzBaseURL != "" || len(poolURLs) > 0 || len(cfg.RigEndpoints) > 0 {
		poller := bzminer.NewPoller(bzBaseURL, poolURLs, cfg.BzMinerInterval, state, logger)
		poller.SetRigEndpoints(cfg.RigEndpoints)
		go poller.Run(ctx)
	}

	if !cfg.DisableObserverPoll {
		tracker := audit.NewChainTracker(cfg.ObserverAPIBase, cfg.ExpectedWallet, 60*time.Second, state, logger)
		go tracker.Run(ctx)
	}

	if !cfg.DisableAutoReport {
		reporter := audit.NewAutoReporter(cfg, state, nil, 15*time.Second, logger)
		go reporter.Run(ctx)
	}

	mcpServer := mcp.NewServer(cfg, state, wd, logger)
	apiAddr, err := mcpServer.Start(ctx)
	if err != nil {
		logger.Fatalf("failed to start local MCP/API server: %v", err)
	}

	logger.Printf("Pearl Pool Proxy v%s started (mode=%s)", config.Version, cfg.Mode)
	logger.Printf("  Stratum listen : %s -> upstream %s (tls=%v)", stratumAddr, cfg.UpstreamURL, cfg.UpstreamTLS)
	logger.Printf("  Expected wallet: %s (block_unauthorized=%v)", cfg.ExpectedWallet, cfg.BlockUnauthorizedWallet)
	logger.Printf("  Local MCP/API  : http://%s (/mcp, /audit/live, /health, /agent/heartbeat)", apiAddr)
	logger.Printf("  Baseline gates : min_sec=%ds min_shares=%d verified_shares=%d", cfg.MinBaselineSec, cfg.MinBaselineShares, cfg.VerifiedShares)
	if len(cfg.RigEndpoints) > 0 {
		logger.Printf("  Attached rigs  : %d endpoint(s) via --rig", len(cfg.RigEndpoints))
	}
	if len(poolURLs) > 0 {
		logger.Printf("  Pool telemetry : %s", poolURLs[0])
	}
	if !cfg.DisableAutoReport {
		logger.Printf("  Auto-report    : enabled via --auto-report (every %s after baseline -> %s)", cfg.ReportInterval, cfg.ReportURL)
		logger.Printf("  Value exchange : local stale/duplicate share dropping protects your rig in exchange for anonymous pearl.audit.v1 benchmark checkpoints")
	} else {
		logger.Printf("  Auto-report    : local-only (default — no receipts uploaded without explicit consent; pass --auto-report for 24/7 headless checkpoints)")
	}
	if !cfg.DisableBzMiner {
		logger.Printf("  BzMiner poller : %s (every %s)", cfg.BzMinerURL, cfg.BzMinerInterval)
	}
	if !cfg.DisableWatchdog {
		logger.Printf("  Socket watchdog: process=%q (every %s)", cfg.MinerProc, cfg.WatchdogInterval)
	}
	if cfg.MinerBinarySHA256 != "" {
		logger.Printf("  Miner binary   : %s (sha256=%s)", cfg.MinerBinPath, cfg.MinerBinarySHA256)
	}
	if cfg.AuditDuration > 0 {
		logger.Printf("  Auto-submit    : scheduled in %s -> dir=%s", cfg.AuditDuration, cfg.ReceiptDir)
		go runScheduledSubmission(ctx, cfg, state, logger)
	}

	<-ctx.Done()
	logger.Printf("shutting down pearl-pool-proxy...")
	_ = proxy.Close()
}

func runScheduledSubmission(ctx context.Context, cfg *config.Config, state *audit.State, logger *log.Logger) {
	timer := time.NewTimer(cfg.AuditDuration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return
	case <-timer.C:
		submitCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		_, res, err := audit.PersistAndSubmit(submitCtx, &http.Client{Timeout: 15 * time.Second}, state, cfg.ReceiptDir, cfg.ReportURL, false)
		if err != nil {
			logger.Printf("[audit] scheduled receipt failed: %v", err)
			return
		}
		logger.Printf("[audit] scheduled receipt saved=%s id=%s sha256=%s submitted=%v status=%d err=%s",
			res.SavedPath, res.ReceiptID, res.ReceiptSHA256, res.Submitted, res.HTTPStatus, res.SubmitError)
	}
}
