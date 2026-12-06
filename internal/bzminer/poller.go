package bzminer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/NRGdigital/pearl-pool-proxy/internal/audit"
)

// Poller periodically queries the BzMiner local HTTP API (/api/snapshot with /status fallback)
// and optionally an upstream pool HTTP API for 3-way hashrate reconciliation.
type Poller struct {
	baseURL    string
	poolAPIURL string
	interval   time.Duration
	client     *http.Client
	state      *audit.State
	logger     *log.Logger
}

// NewPoller creates a BzMiner telemetry poller.
func NewPoller(baseURL, poolAPIURL string, interval time.Duration, state *audit.State, logger *log.Logger) *Poller {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	if interval <= 0 {
		interval = 10 * time.Second
	}
	return &Poller{
		baseURL:    strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		poolAPIURL: strings.TrimSpace(poolAPIURL),
		interval:   interval,
		client:     &http.Client{Timeout: 4 * time.Second},
		state:      state,
		logger:     logger,
	}
}

// Run polls until ctx is canceled.
func (p *Poller) Run(ctx context.Context) {
	p.pollAll(ctx)
	ticker := time.NewTicker(p.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p.pollAll(ctx)
		}
	}
}

func (p *Poller) pollAll(ctx context.Context) {
	if p.baseURL != "" {
		sample, err := p.FetchOnce(ctx)
		if err != nil {
			p.state.RecordBzMinerError(err)
		} else {
			p.state.RecordBzMinerSample(sample)
		}
	}
	if p.poolAPIURL != "" {
		if sample, err := p.FetchPoolOnce(ctx); err == nil && sample.HashrateHS > 0 {
			p.state.RecordPoolAPISample(sample)
		}
	}
}

// FetchOnce tries /api/snapshot first and falls back to /status on error or non-2xx response.
func (p *Poller) FetchOnce(ctx context.Context) (audit.BzMinerSample, error) {
	if p.baseURL == "" {
		return audit.BzMinerSample{}, errors.New("bzminer URL not configured")
	}

	endpoints := []string{p.baseURL + "/api/snapshot", p.baseURL + "/status"}
	var lastErr error
	for _, ep := range endpoints {
		body, err := p.httpGet(ctx, ep)
		if err != nil {
			lastErr = fmt.Errorf("%s: %w", ep, err)
			continue
		}
		sample, err := ParsePayload(ep, body, time.Now().UTC())
		if err != nil {
			lastErr = fmt.Errorf("%s parse: %w", ep, err)
			continue
		}
		return sample, nil
	}
	if lastErr == nil {
		lastErr = errors.New("bzminer API unreachable")
	}
	return audit.BzMinerSample{}, lastErr
}

// FetchPoolOnce fetches an optional pool telemetry JSON endpoint (e.g. GPUpool /api/v1/prl/miners/<addr>).
func (p *Poller) FetchPoolOnce(ctx context.Context) (audit.PoolAPISample, error) {
	body, err := p.httpGet(ctx, p.poolAPIURL)
	if err != nil {
		return audit.PoolAPISample{}, err
	}
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		return audit.PoolAPISample{}, err
	}
	for _, k := range []string{"hashrate1h", "hashrate5m", "hashrate", "hashrate_hs", "poolHashrate"} {
		if f, ok := toFloat(raw[k]); ok && f > 0 {
			return audit.PoolAPISample{Timestamp: time.Now().UTC(), HashrateHS: f}, nil
		}
	}
	return audit.PoolAPISample{}, errors.New("no recognizable hashrate field in pool API response")
}

func (p *Poller) httpGet(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
}

// ParsePayload parses BzMiner /api/snapshot or /status JSON payloads flexibly across versions.
func ParsePayload(endpoint string, data []byte, now time.Time) (audit.BzMinerSample, error) {
	var root map[string]any
	if err := json.Unmarshal(data, &root); err != nil {
		return audit.BzMinerSample{}, err
	}
	if len(root) == 0 {
		return audit.BzMinerSample{}, errors.New("empty JSON object")
	}

	// Unwrap optional nested envelope (e.g. {"status": {...}} or {"miner": {...}}).
	doc := root
	for _, wrap := range []string{"status", "miner", "data"} {
		if nested, ok := root[wrap].(map[string]any); ok && len(nested) > 0 {
			if _, hasPools := nested["pools"]; hasPools {
				doc = nested
				break
			}
			if _, hasDevices := nested["devices"]; hasDevices {
				doc = nested
				break
			}
		}
	}

	sample := audit.BzMinerSample{
		Timestamp: now,
		Endpoint:  endpoint,
	}

	for _, vk := range []string{"bzminer_version", "version", "miner_version"} {
		if v, ok := doc[vk].(string); ok && strings.TrimSpace(v) != "" {
			sample.Version = strings.TrimSpace(v)
			break
		}
	}
	if wr, ok := toInt64(doc["watchdog_restarts"]); ok {
		sample.WatchdogRestarts = wr
	}

	// Parse pools[] (BzMiner v100.82+ primary telemetry source).
	var poolsHashrate float64
	var pearlPoolHashrate float64
	var foundPearlPool bool
	if pools, ok := doc["pools"].([]any); ok {
		for _, item := range pools {
			pm, ok := item.(map[string]any)
			if !ok {
				continue
			}
			algo := strings.ToLower(firstString(pm, "algorithm", "algo", "coin"))
			hr := extractHashrateField(pm["hashrate"])
			isPearl := strings.Contains(algo, "pearl") || strings.Contains(algo, "prl")

			if isPearl {
				foundPearlPool = true
				pearlPoolHashrate += hr
				sample.ValidSolutions += firstInt64(pm, "valid_solutions", "accepted", "accepted_shares")
				sample.RejectedSols += firstInt64(pm, "rejected_solutions", "rejected", "rejected_shares")
				sample.StaleSolutions += firstInt64(pm, "stale_solutions", "stale", "stale_shares")
				sample.InvalidSolutions += firstInt64(pm, "invalid_solutions", "invalid")
				if lat, ok := toFloat(pm["average_latency"]); ok && lat > 0 {
					sample.AverageLatencyMS = lat
				}
			} else if !foundPearlPool {
				poolsHashrate += hr
				sample.ValidSolutions += firstInt64(pm, "valid_solutions", "accepted", "accepted_shares")
				sample.RejectedSols += firstInt64(pm, "rejected_solutions", "rejected", "rejected_shares")
				sample.StaleSolutions += firstInt64(pm, "stale_solutions", "stale", "stale_shares")
				sample.InvalidSolutions += firstInt64(pm, "invalid_solutions", "invalid")
				if lat, ok := toFloat(pm["average_latency"]); ok && lat > 0 && sample.AverageLatencyMS == 0 {
					sample.AverageLatencyMS = lat
				}
			}
		}
	}

	if foundPearlPool {
		sample.HashrateHS = pearlPoolHashrate
	} else if poolsHashrate > 0 {
		sample.HashrateHS = poolsHashrate
	}

	// Parse devices[] for GPU models, power, and fallback hashrate.
	var devHashrate float64
	seenModels := make(map[string]struct{})
	if devices, ok := doc["devices"].([]any); ok {
		for _, item := range devices {
			dm, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if name := firstString(dm, "name", "model", "gpu_name"); name != "" {
				if _, dup := seenModels[name]; !dup {
					seenModels[name] = struct{}{}
					sample.GPUModels = append(sample.GPUModels, name)
				}
			}
			if pw, ok := toFloat(dm["power"]); ok && pw > 0 {
				sample.PowerWatts += pw
			}
			devHashrate += extractHashrateField(dm["hashrate"])
		}
	}

	// Fallback to top-level flat hashrate or summed device hashrate if pools[] didn't supply one.
	if sample.HashrateHS <= 0 {
		if flat := extractHashrateField(doc["hashrate"]); flat > 0 {
			sample.HashrateHS = flat
		} else if flat := extractHashrateField(doc["total_hashrate"]); flat > 0 {
			sample.HashrateHS = flat
		} else if devHashrate > 0 {
			sample.HashrateHS = devHashrate
		}
	}

	if sample.HashrateHS <= 0 && sample.Version == "" && len(sample.GPUModels) == 0 && sample.ValidSolutions == 0 {
		return audit.BzMinerSample{}, errors.New("unrecognized bzminer payload")
	}
	return sample, nil
}

func extractHashrateField(v any) float64 {
	if f, ok := toFloat(v); ok && f > 0 {
		return f
	}
	if arr, ok := v.([]any); ok {
		var sum float64
		for _, item := range arr {
			if f, ok := toFloat(item); ok && f > 0 {
				sum += f
			}
		}
		return sum
	}
	return 0
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func firstInt64(m map[string]any, keys ...string) int64 {
	for _, k := range keys {
		if v, ok := toInt64(m[k]); ok {
			return v
		}
	}
	return 0
}

func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		if !math.IsNaN(n) && !math.IsInf(n, 0) {
			return n, true
		}
	case int64:
		return float64(n), true
	case int:
		return float64(n), true
	}
	return 0, false
}

func toInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		if !math.IsNaN(n) && !math.IsInf(n, 0) {
			return int64(n), true
		}
	case int64:
		return n, true
	case int:
		return int64(n), true
	}
	return 0, false
}
