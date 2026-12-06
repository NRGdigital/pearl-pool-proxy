package audit

import (
	"context"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/NRGdigital/pearl-pool-proxy/internal/config"
)

// AutoReporter automatically persists and submits signed pearl.audit.v1 checkpoints
// once the configured baseline thresholds are met and every ReportInterval thereafter.
type AutoReporter struct {
	cfg           *config.Config
	state         *State
	client        *http.Client
	checkInterval time.Duration
	logger        *log.Logger

	lastSubmittedAt    time.Time
	nextAllowedAttempt time.Time
}

// NewAutoReporter constructs a periodic checkpoint reporter.
func NewAutoReporter(cfg *config.Config, state *State, client *http.Client, checkInterval time.Duration, logger *log.Logger) *AutoReporter {
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	if checkInterval <= 0 {
		checkInterval = 15 * time.Second
	}
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	return &AutoReporter{
		cfg:           cfg,
		state:         state,
		client:        client,
		checkInterval: checkInterval,
		logger:        logger,
	}
}

// Run polls baseline readiness and submits periodic checkpoints until ctx is canceled.
func (r *AutoReporter) Run(ctx context.Context) {
	if r.cfg == nil || r.cfg.DisableAutoReport || strings.TrimSpace(r.cfg.ReportURL) == "" {
		return
	}
	r.Step(ctx, time.Now().UTC())
	ticker := time.NewTicker(r.checkInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.Step(ctx, time.Now().UTC())
		}
	}
}

// Step evaluates readiness and submits a checkpoint if due (exported for deterministic tests).
func (r *AutoReporter) Step(ctx context.Context, now time.Time) (*SubmitResult, bool) {
	if r.cfg == nil || r.cfg.DisableAutoReport || strings.TrimSpace(r.cfg.ReportURL) == "" {
		return nil, false
	}
	if !r.nextAllowedAttempt.IsZero() && now.Before(r.nextAllowedAttempt) {
		return nil, false
	}

	snap := r.state.LiveSnapshot(now)
	if !snap.Verdict.BaselineReady {
		return nil, false
	}

	interval := r.cfg.ReportInterval
	if interval <= 0 {
		interval = config.DefaultReportInterval
	}
	if !r.lastSubmittedAt.IsZero() && now.Sub(r.lastSubmittedAt) < interval {
		return nil, false
	}

	submitCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	_, res, err := PersistAndSubmit(submitCtx, r.client, r.state, r.cfg.ReceiptDir, r.cfg.ReportURL, false)
	r.state.RecordAutoReport(now, res, err)
	if err == nil && res != nil && res.Submitted {
		r.lastSubmittedAt = now
		r.nextAllowedAttempt = time.Time{}
		r.logger.Printf("[audit] periodic checkpoint submitted id=%s sha256=%s path=%s status=%d",
			res.ReceiptID, res.ReceiptSHA256, res.SavedPath, res.HTTPStatus)
		return res, true
	}

	backoff := 5 * time.Minute
	if interval < backoff {
		backoff = interval
	}
	if backoff < 10*time.Millisecond {
		backoff = 10 * time.Millisecond
	}
	r.nextAllowedAttempt = now.Add(backoff)
	if err != nil {
		r.logger.Printf("[audit] periodic checkpoint failed: %v", err)
	} else if res != nil && res.SubmitError != "" {
		r.logger.Printf("[audit] periodic checkpoint upload failed: %s", res.SubmitError)
	}
	return res, false
}
