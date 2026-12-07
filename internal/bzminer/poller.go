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
	"strconv"
	"strings"
	"time"

	"github.com/NRGdigital/pearl-pool-proxy/internal/audit"
)

// Poller periodically queries the BzMiner local HTTP API (/api/snapshot with /status merge & fallback)
// and optionally an upstream pool HTTP API for 3-way hashrate reconciliation.
type Poller struct {
	baseURL     string
	poolAPIURLs []string
	interval    time.Duration
	client      *http.Client
	state       *audit.State
	logger      *log.Logger
}

// NewPoller creates a BzMiner & optional pool API telemetry poller.
func NewPoller(baseURL string, poolAPIURLs []string, interval time.Duration, state *audit.State, logger *log.Logger) *Poller {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	if interval <= 0 {
		interval = 10 * time.Second
	}
	urls := make([]string, 0, len(poolAPIURLs))
	for _, u := range poolAPIURLs {
		u = strings.TrimSpace(u)
		if u != "" {
			urls = append(urls, u)
		}
	}
	return &Poller{
		baseURL:     strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		poolAPIURLs: urls,
		interval:    interval,
		client:      &http.Client{Timeout: 4 * time.Second},
		state:       state,
		logger:      logger,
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
	if len(p.poolAPIURLs) > 0 {
		if sample, err := p.FetchPoolOnce(ctx); err == nil && sample.HashrateHS > 0 {
			p.state.RecordPoolAPISample(sample)
		}
	}
}

// FetchOnce queries /api/snapshot first and falls back to /status on error.
// If /api/snapshot succeeds but omits version, power_watts, average_latency_ms, or GPU models,
// supplemental fields from /status are merged automatically.
func (p *Poller) FetchOnce(ctx context.Context) (audit.BzMinerSample, error) {
	if p.baseURL == "" {
		return audit.BzMinerSample{}, errors.New("bzminer URL not configured")
	}

	snapEP := p.baseURL + "/api/snapshot"
	statusEP := p.baseURL + "/status"

	var snapSample audit.BzMinerSample
	var snapErr error
	if body, err := p.httpGet(ctx, snapEP); err != nil {
		snapErr = fmt.Errorf("%s: %w", snapEP, err)
	} else if parsed, err := ParsePayload(snapEP, body, time.Now().UTC()); err != nil {
		snapErr = fmt.Errorf("%s parse: %w", snapEP, err)
	} else {
		snapSample = parsed
	}

	needStatus := snapErr != nil ||
		snapSample.Version == "" ||
		snapSample.PowerWatts <= 0 ||
		snapSample.AverageLatencyMS <= 0 ||
		len(snapSample.GPUModels) == 0 ||
		snapSample.HashrateHS <= 0

	if !needStatus {
		return snapSample, nil
	}

	statusBody, statusErr := p.httpGet(ctx, statusEP)
	if statusErr == nil {
		if statusSample, parseErr := ParsePayload(statusEP, statusBody, time.Now().UTC()); parseErr == nil {
			if snapErr != nil {
				return statusSample, nil
			}
			return mergeSamples(snapSample, statusSample), nil
		} else if snapErr != nil {
			return audit.BzMinerSample{}, fmt.Errorf("%s parse: %w", statusEP, parseErr)
		}
	}

	if snapErr == nil {
		return snapSample, nil
	}
	if statusErr != nil {
		return audit.BzMinerSample{}, fmt.Errorf("%s: %w", statusEP, statusErr)
	}
	return audit.BzMinerSample{}, snapErr
}

func mergeSamples(primary, fallback audit.BzMinerSample) audit.BzMinerSample {
	out := primary
	if out.SoftwareName == "" {
		out.SoftwareName = fallback.SoftwareName
	}
	if out.Version == "" {
		out.Version = fallback.Version
	}
	if out.HashrateHS <= 0 {
		out.HashrateHS = fallback.HashrateHS
	}
	if out.PowerWatts <= 0 {
		out.PowerWatts = fallback.PowerWatts
	}
	if out.AverageLatencyMS <= 0 {
		out.AverageLatencyMS = fallback.AverageLatencyMS
	}
	if len(out.GPUModels) == 0 && len(fallback.GPUModels) > 0 {
		out.GPUModels = append([]string(nil), fallback.GPUModels...)
	}
	if out.ValidSolutions == 0 && fallback.ValidSolutions > 0 {
		out.ValidSolutions = fallback.ValidSolutions
		out.RejectedSols = fallback.RejectedSols
		out.StaleSolutions = fallback.StaleSolutions
		out.InvalidSolutions = fallback.InvalidSolutions
	}
	if out.WatchdogRestarts == 0 && fallback.WatchdogRestarts > 0 {
		out.WatchdogRestarts = fallback.WatchdogRestarts
	}
	return out
}

// FetchPoolOnce fetches pool telemetry from the configured or auto-discovered pool API endpoints
// (e.g. GPUpool /api/v1/prl/miners/<addr>), matching the active worker when available and failing gracefully.
func (p *Poller) FetchPoolOnce(ctx context.Context) (audit.PoolAPISample, error) {
	if len(p.poolAPIURLs) == 0 {
		return audit.PoolAPISample{}, errors.New("no pool API URL configured")
	}
	var lastErr error
	worker := ""
	if p.state != nil {
		worker = strings.TrimSpace(p.state.WorkerName())
	}
	for _, endpoint := range p.poolAPIURLs {
		body, err := p.httpGet(ctx, endpoint)
		if err != nil {
			lastErr = err
			continue
		}
		var raw map[string]any
		if err := json.Unmarshal(body, &raw); err != nil {
			lastErr = err
			continue
		}
		hs, winLabel := extractPoolHashrate(raw, worker)
		if hs > 0 {
			return audit.PoolAPISample{
				Timestamp:   time.Now().UTC(),
				HashrateHS:  hs,
				WindowLabel: winLabel,
			}, nil
		}
		lastErr = errors.New("pool API reported 0 or no matching hashrate")
	}
	if lastErr == nil {
		lastErr = errors.New("pool API unavailable")
	}
	return audit.PoolAPISample{}, lastErr
}

func poolWindowLabel(key string) string {
	switch key {
	case "hashrate5m":
		return "5m rolling"
	case "hashrate1h":
		return "1h rolling"
	case "hashrate24h":
		return "24h rolling"
	default:
		return "pool API reported"
	}
}

func extractPoolHashrate(raw map[string]any, worker string) (float64, string) {
	if raw == nil {
		return 0, ""
	}
	keys := []string{"hashrate5m", "hashrate1h", "hashrate", "hashrate_hs", "poolHashrate", "hashrate24h"}
	if worker != "" {
		if arr, ok := raw["workers"].([]any); ok {
			for _, item := range arr {
				wm, ok := item.(map[string]any)
				if !ok {
					continue
				}
				name, _ := wm["name"].(string)
				if strings.EqualFold(strings.TrimSpace(name), worker) {
					for _, k := range keys {
						if f, ok := toFloatFlexible(wm[k]); ok && f > 0 {
							return f, poolWindowLabel(k)
						}
					}
				}
			}
		}
	}
	for _, k := range keys {
		if f, ok := toFloatFlexible(raw[k]); ok && f > 0 {
			return f, poolWindowLabel(k)
		}
	}
	return 0, ""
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

	// Unwrap optional nested envelope (e.g. {"status": {...}}, {"snapshot": {...}}, {"data": {...}}).
	doc := root
	for _, wrap := range []string{"status", "snapshot", "miner", "data"} {
		if nested, ok := root[wrap].(map[string]any); ok && len(nested) > 0 {
			if hasAnyKey(nested, "pools", "devices", "gpus", "cards", "algorithms", "algos") {
				doc = nested
				break
			}
		}
	}

	sample := audit.BzMinerSample{
		Timestamp:    now,
		Endpoint:     endpoint,
		SoftwareName: "BzMiner",
	}

	// Extract version from root, unwrapped doc, or nested metadata blocks (miner/info/system/meta/bzminer).
	sample.Version = extractVersion(doc)
	if sample.Version == "" && doc != nil {
		sample.Version = extractVersion(root)
	}
	if wr, ok := firstInt64OK(doc, "watchdog_restarts", "restarts"); ok {
		sample.WatchdogRestarts = wr
	}

	// Parse pools[] / algorithms[] / algos[] (BzMiner /status and /api/snapshot pool telemetry).
	var poolsHashrate float64
	var pearlPoolHashrate float64
	var foundPearlPool bool
	poolList := firstSlice(doc, "pools", "algorithms", "algos", "stratum_pools")
	for _, item := range poolList {
		pm, ok := item.(map[string]any)
		if !ok {
			continue
		}
		algo := strings.ToLower(firstString(pm, "algorithm", "algo", "coin", "name"))
		hr := extractHashrateField(firstAny(pm, "hashrate", "hashrate_hs", "hr", "speed"))
		lat := extractLatencyMS(pm)
		isPearl := strings.Contains(algo, "pearl") || strings.Contains(algo, "prl")

		if isPearl {
			if !foundPearlPool {
				// Reset non-Pearl accumulators when we locate the explicit Pearl pool entry.
				sample.ValidSolutions = 0
				sample.RejectedSols = 0
				sample.StaleSolutions = 0
				sample.InvalidSolutions = 0
				sample.AverageLatencyMS = 0
			}
			foundPearlPool = true
			pearlPoolHashrate += hr
			sample.ValidSolutions += firstInt64(pm, "valid_solutions", "accepted", "accepted_shares", "valid_shares", "shares_accepted")
			sample.RejectedSols += firstInt64(pm, "rejected_solutions", "rejected", "rejected_shares", "shares_rejected")
			sample.StaleSolutions += firstInt64(pm, "stale_solutions", "stale", "stale_shares", "shares_stale")
			sample.InvalidSolutions += firstInt64(pm, "invalid_solutions", "invalid", "invalid_shares")
			if lat > 0 {
				sample.AverageLatencyMS = lat
			}
		} else if !foundPearlPool {
			poolsHashrate += hr
			sample.ValidSolutions += firstInt64(pm, "valid_solutions", "accepted", "accepted_shares", "valid_shares", "shares_accepted")
			sample.RejectedSols += firstInt64(pm, "rejected_solutions", "rejected", "rejected_shares", "shares_rejected")
			sample.StaleSolutions += firstInt64(pm, "stale_solutions", "stale", "stale_shares", "shares_stale")
			sample.InvalidSolutions += firstInt64(pm, "invalid_solutions", "invalid", "invalid_shares")
			if lat > 0 && sample.AverageLatencyMS == 0 {
				sample.AverageLatencyMS = lat
			}
		}
	}

	if foundPearlPool {
		sample.HashrateHS = pearlPoolHashrate
	} else if poolsHashrate > 0 {
		sample.HashrateHS = poolsHashrate
	}

	// Parse devices[] / gpus[] / cards[] for GPU models, power draw (W), fallback latency, and fallback hashrate.
	var devHashrate float64
	seenModels := make(map[string]struct{})
	devList := firstSlice(doc, "devices", "gpus", "cards", "workers")
	for _, item := range devList {
		dm, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if name := firstString(dm, "name", "model", "gpu_name", "device_name"); name != "" {
			if _, dup := seenModels[name]; !dup {
				seenModels[name] = struct{}{}
				sample.GPUModels = append(sample.GPUModels, name)
			}
		}
		if pw := extractPowerWatts(dm); pw > 0 {
			sample.PowerWatts += pw
		}
		if sample.AverageLatencyMS <= 0 {
			if lat := extractLatencyMS(dm); lat > 0 {
				sample.AverageLatencyMS = lat
			}
		}
		devHashrate += extractHashrateField(firstAny(dm, "hashrate", "hashrate_hs", "hr", "speed"))
	}

	// Root/summary-level fallbacks for power, latency, solutions, and hashrate.
	if sample.PowerWatts <= 0 {
		if pw := extractPowerWatts(doc); pw > 0 {
			sample.PowerWatts = pw
		} else if pw := extractPowerWatts(root); pw > 0 {
			sample.PowerWatts = pw
		}
	}
	if sample.AverageLatencyMS <= 0 {
		if lat := extractLatencyMS(doc); lat > 0 {
			sample.AverageLatencyMS = lat
		} else if lat := extractLatencyMS(root); lat > 0 {
			sample.AverageLatencyMS = lat
		}
	}
	if sample.HashrateHS <= 0 {
		if flat := extractHashrateField(firstAny(doc, "hashrate", "total_hashrate", "hashrate_hs", "rig_hashrate")); flat > 0 {
			sample.HashrateHS = flat
		} else if devHashrate > 0 {
			sample.HashrateHS = devHashrate
		}
	}
	if sample.ValidSolutions == 0 {
		sample.ValidSolutions = firstInt64(doc, "valid_solutions", "accepted", "accepted_shares", "total_valid_solutions")
		sample.RejectedSols = firstInt64(doc, "rejected_solutions", "rejected", "rejected_shares", "total_rejected_solutions")
		sample.StaleSolutions = firstInt64(doc, "stale_solutions", "stale", "stale_shares")
		sample.InvalidSolutions = firstInt64(doc, "invalid_solutions", "invalid")
	}

	if sample.HashrateHS <= 0 && sample.Version == "" && len(sample.GPUModels) == 0 && sample.ValidSolutions == 0 && sample.PowerWatts <= 0 {
		return audit.BzMinerSample{}, errors.New("unrecognized bzminer payload")
	}
	return sample, nil
}

func extractVersion(m map[string]any) string {
	if m == nil {
		return ""
	}
	for _, vk := range []string{"bzminer_version", "version", "miner_version", "app_version", "ver"} {
		if v, ok := m[vk].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimPrefix(strings.TrimSpace(v), "v")
		}
	}
	for _, sub := range []string{"miner", "bzminer", "info", "system", "meta", "summary"} {
		if nested, ok := m[sub].(map[string]any); ok {
			for _, vk := range []string{"bzminer_version", "version", "miner_version", "app_version", "ver"} {
				if v, ok := nested[vk].(string); ok && strings.TrimSpace(v) != "" {
					return strings.TrimPrefix(strings.TrimSpace(v), "v")
				}
			}
		}
	}
	return ""
}

func extractPowerWatts(m map[string]any) float64 {
	if m == nil {
		return 0
	}
	for _, k := range []string{"power", "power_watts", "power_w", "power_draw", "board_power", "pwr", "watts", "total_power", "total_power_w", "rig_power"} {
		if v, exists := m[k]; exists {
			if f, ok := toFloatFlexible(v); ok && f > 0 {
				return f
			}
		}
	}
	for _, sub := range []string{"sensors", "metrics", "stats", "telemetry", "summary"} {
		if nested, ok := m[sub].(map[string]any); ok {
			for _, k := range []string{"power", "power_watts", "power_w", "power_draw", "board_power", "pwr", "watts", "total_power"} {
				if v, exists := nested[k]; exists {
					if f, ok := toFloatFlexible(v); ok && f > 0 {
						return f
					}
				}
			}
		}
	}
	return 0
}

func extractLatencyMS(m map[string]any) float64 {
	if m == nil {
		return 0
	}
	for _, k := range []string{
		"average_latency", "average_latency_ms", "avg_latency", "avg_latency_ms",
		"latency_ms", "latency", "pool_latency", "pool_latency_ms", "share_latency", "share_latency_ms",
		"ping_ms", "ping", "rtt_ms", "avg_rtt_ms",
	} {
		if v, exists := m[k]; exists {
			if f, ok := toFloatFlexible(v); ok && f > 0 {
				return f
			}
		}
	}
	for _, sub := range []string{"stratum", "network", "stats", "metrics", "summary", "connection"} {
		if nested, ok := m[sub].(map[string]any); ok {
			for _, k := range []string{"average_latency", "average_latency_ms", "avg_latency", "latency_ms", "latency", "ping_ms", "ping", "rtt_ms"} {
				if v, exists := nested[k]; exists {
					if f, ok := toFloatFlexible(v); ok && f > 0 {
						return f
					}
				}
			}
		}
	}
	return 0
}

func extractHashrateField(v any) float64 {
	if f, ok := toFloatFlexible(v); ok && f > 0 {
		return f
	}
	if arr, ok := v.([]any); ok {
		var sum float64
		for _, item := range arr {
			if f, ok := toFloatFlexible(item); ok && f > 0 {
				sum += f
			}
		}
		return sum
	}
	return 0
}

func hasAnyKey(m map[string]any, keys ...string) bool {
	for _, k := range keys {
		if _, ok := m[k]; ok {
			return true
		}
	}
	return false
}

func firstSlice(m map[string]any, keys ...string) []any {
	for _, k := range keys {
		if arr, ok := m[k].([]any); ok && len(arr) > 0 {
			return arr
		}
	}
	return nil
}

func firstAny(m map[string]any, keys ...string) any {
	for _, k := range keys {
		if v, exists := m[k]; exists && v != nil {
			return v
		}
	}
	return nil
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
	v, _ := firstInt64OK(m, keys...)
	return v
}

func firstInt64OK(m map[string]any, keys ...string) (int64, bool) {
	for _, k := range keys {
		if v, ok := toInt64(m[k]); ok {
			return v, true
		}
	}
	return 0, false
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

// toFloatFlexible parses numeric JSON values as well as unit-suffixed strings like "72.4w" or "348ms".
func toFloatFlexible(v any) (float64, bool) {
	if f, ok := toFloat(v); ok {
		return f, true
	}
	s, ok := v.(string)
	if !ok {
		return 0, false
	}
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.TrimSuffix(s, "ms")
	s = strings.TrimSuffix(s, "w")
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	return f, true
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
