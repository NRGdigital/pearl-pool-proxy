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

// Poller periodically queries the BzMiner local HTTP API (/api/snapshot with /status merge & fallback),
// optional --rig worker miner HTTP endpoints, and optionally an upstream pool HTTP API for 3-way reconciliation.
type Poller struct {
	baseURL      string
	rigEndpoints map[string]string
	poolAPIURLs  []string
	interval     time.Duration
	client       *http.Client
	state        *audit.State
	logger       *log.Logger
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
		baseURL:      strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		rigEndpoints: make(map[string]string),
		poolAPIURLs:  urls,
		interval:     interval,
		client:       &http.Client{Timeout: 4 * time.Second},
		state:        state,
		logger:       logger,
	}
}

// SetRigEndpoints configures repeatable `--rig <worker_prefix>=<url>` miner API endpoints for farm gateway polling.
func (p *Poller) SetRigEndpoints(endpoints map[string]string) {
	cp := make(map[string]string, len(endpoints))
	for k, v := range endpoints {
		pk := strings.ToLower(strings.TrimSpace(k))
		pu := strings.TrimRight(strings.TrimSpace(v), "/")
		if pk != "" && pu != "" {
			cp[pk] = pu
		}
	}
	p.rigEndpoints = cp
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
	for prefix, endpoint := range p.rigEndpoints {
		if sample, err := FetchFromURL(ctx, p.client, endpoint); err == nil {
			p.state.RecordRigSample(prefix, sample)
		} else {
			p.logger.Printf("[bzminer] rig %q poll %s failed: %v", prefix, endpoint, err)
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
	return FetchFromURL(ctx, p.client, p.baseURL)
}

// FetchFromURL fetches and merges /api/snapshot + /status from an arbitrary miner HTTP API base URL.
func FetchFromURL(ctx context.Context, client *http.Client, baseURL string) (audit.BzMinerSample, error) {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		return audit.BzMinerSample{}, errors.New("bzminer URL not configured")
	}
	if client == nil {
		client = &http.Client{Timeout: 4 * time.Second}
	}

	snapEP := base + "/api/snapshot"
	statusEP := base + "/status"

	var snapSample audit.BzMinerSample
	var snapErr error
	if body, err := httpGetURL(ctx, client, snapEP); err != nil {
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
		len(snapSample.Devices) == 0 ||
		snapSample.HashrateHS <= 0
	if !needStatus {
		for _, d := range snapSample.Devices {
			if audit.IsRawGPUTarget(d.RawDeviceName) && d.VRAMBytes == 0 {
				needStatus = true
				break
			}
		}
	}

	if !needStatus {
		return snapSample, nil
	}

	statusBody, statusErr := httpGetURL(ctx, client, statusEP)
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

	// Fallback for SRBMiner-MULTI (`/api` endpoint) when BzMiner `/api/snapshot` & `/status` both 404.
	apiEP := base + "/api"
	if strings.HasSuffix(strings.ToLower(base), "/api") {
		apiEP = base
	}
	if apiBody, apiErr := httpGetURL(ctx, client, apiEP); apiErr == nil {
		if apiSample, parseErr := ParsePayload(apiEP, apiBody, time.Now().UTC()); parseErr == nil {
			return apiSample, nil
		}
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
	if len(out.Devices) == 0 && len(fallback.Devices) > 0 {
		out.Devices = append([]audit.GPUDeviceSample(nil), fallback.Devices...)
	} else if len(out.Devices) > 0 && len(fallback.Devices) > 0 {
		fbByIdx := make(map[int]audit.GPUDeviceSample, len(fallback.Devices))
		for _, fd := range fallback.Devices {
			fbByIdx[fd.Index] = fd
		}
		for i := range out.Devices {
			if fd, ok := fbByIdx[out.Devices[i].Index]; ok {
				if out.Devices[i].PowerW <= 0 && fd.PowerW > 0 {
					out.Devices[i].PowerW = fd.PowerW
				}
				if out.Devices[i].ReportedHS <= 0 && fd.ReportedHS > 0 {
					out.Devices[i].ReportedHS = fd.ReportedHS
				}
				if out.Devices[i].RawDeviceName == "" && fd.RawDeviceName != "" {
					out.Devices[i].RawDeviceName = fd.RawDeviceName
				}
				if out.Devices[i].RawName == "" && fd.RawName != "" {
					out.Devices[i].RawName = fd.RawName
				}
				if out.Devices[i].VRAMBytes <= 0 && fd.VRAMBytes > 0 {
					out.Devices[i].VRAMBytes = fd.VRAMBytes
				}
				if out.Devices[i].PCIBusID == "" && fd.PCIBusID != "" {
					out.Devices[i].PCIBusID = fd.PCIBusID
				}
				if out.Devices[i].PCIDeviceID == "" && fd.PCIDeviceID != "" {
					out.Devices[i].PCIDeviceID = fd.PCIDeviceID
				}
				if (out.Devices[i].GPUName == "" || out.Devices[i].GPUName == "Unknown GPU") && fd.GPUName != "" {
					out.Devices[i].GPUName = fd.GPUName
					out.Devices[i].Vendor = fd.Vendor
				} else if out.Devices[i].VRAMBytes > 0 || out.Devices[i].PCIDeviceID != "" {
					normSrc := out.Devices[i].RawDeviceName
					if normSrc == "" {
						normSrc = out.Devices[i].GPUName
					}
					if normSrc != "" {
						name, vendor, _ := audit.NormalizeGPUModel(normSrc, out.Devices[i].VRAMBytes, out.Devices[i].PCIDeviceID)
						out.Devices[i].GPUName = name
						out.Devices[i].Vendor = vendor
					}
				}
			}
		}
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
// (e.g. GPUpool /api/v1/prl/miners/<addr>), summing all observed connected workers in server mode.
func (p *Poller) FetchPoolOnce(ctx context.Context) (audit.PoolAPISample, error) {
	if len(p.poolAPIURLs) == 0 {
		return audit.PoolAPISample{}, errors.New("no pool API URL configured")
	}
	var lastErr error
	var workers []string
	if p.state != nil {
		workers = p.state.WorkerNames()
		if len(workers) == 0 {
			if w := strings.TrimSpace(p.state.WorkerName()); w != "" {
				workers = []string{w}
			}
		}
	}
	for _, endpoint := range p.poolAPIURLs {
		body, err := httpGetURL(ctx, p.client, endpoint)
		if err != nil {
			lastErr = err
			continue
		}
		var raw map[string]any
		if err := json.Unmarshal(body, &raw); err != nil {
			lastErr = err
			continue
		}
		hs, winLabel := extractPoolHashrate(raw, workers)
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

func extractPoolHashrate(raw map[string]any, workers []string) (float64, string) {
	if raw == nil {
		return 0, ""
	}
	keys := []string{"hashrate5m", "hashrate1h", "hashrate", "hashrate_hs", "poolHashrate", "hashrate24h"}
	if len(workers) > 0 {
		wanted := make(map[string]struct{}, len(workers))
		for _, w := range workers {
			if clean := strings.ToLower(strings.TrimSpace(w)); clean != "" {
				wanted[clean] = struct{}{}
			}
		}
		if arr, ok := raw["workers"].([]any); ok && len(wanted) > 0 {
			var matchedSum float64
			var winLabel string
			seenMatched := make(map[string]struct{})
			for _, item := range arr {
				wm, ok := item.(map[string]any)
				if !ok {
					continue
				}
				name, _ := wm["name"].(string)
				cleanName := strings.ToLower(strings.TrimSpace(name))
				if _, match := wanted[cleanName]; !match {
					continue
				}
				if _, dup := seenMatched[cleanName]; dup {
					continue
				}
				seenMatched[cleanName] = struct{}{}
				for _, k := range keys {
					if f, ok := toFloatFlexible(wm[k]); ok && f > 0 {
						matchedSum += f
						if winLabel == "" {
							winLabel = poolWindowLabel(k)
						}
						break
					}
				}
			}
			if matchedSum > 0 {
				return matchedSum, winLabel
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

func httpGetURL(ctx context.Context, client *http.Client, targetURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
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
			if hasAnyKey(nested, "pools", "devices", "gpus", "gpu_devices", "cards", "algorithms", "algos") {
				doc = nested
				break
			}
		}
	}

	swName := firstString(doc, "miner_software", "software_name", "software")
	if swName == "" {
		swName = firstString(root, "miner_software", "software_name", "software")
	}
	if swName == "" {
		if firstString(doc, "srbminer_version") != "" || firstString(root, "srbminer_version") != "" ||
			(hasAnyKey(doc, "gpu_devices") && !hasAnyKey(doc, "bzminer_version")) ||
			strings.HasSuffix(strings.ToLower(strings.TrimSpace(endpoint)), "/api") && !hasAnyKey(doc, "bzminer_version") && hasAnyKey(doc, "gpu_devices") {
			swName = "SRBMiner-MULTI"
		} else {
			swName = "BzMiner"
		}
	}

	sample := audit.BzMinerSample{
		Timestamp:    now,
		Endpoint:     endpoint,
		SoftwareName: swName,
	}

	// Extract version from root, unwrapped doc, or nested metadata blocks (miner/info/system/meta/bzminer).
	sample.Version = extractVersion(doc)
	if sample.Version == "" && doc != nil {
		sample.Version = extractVersion(root)
	}
	if wr, ok := firstInt64OK(doc, "watchdog_restarts", "restarts"); ok {
		sample.WatchdogRestarts = wr
	}

	// Parse pools[] / algorithms[] / algos[] (BzMiner /status & /api/snapshot + SRBMiner /api).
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
		if lat <= 0 {
			if poolObj, ok := pm["pool"].(map[string]any); ok {
				lat = extractLatencyMS(poolObj)
			}
		}
		isPearl := strings.Contains(algo, "pearl") || strings.Contains(algo, "prl")

		accShares := firstInt64(pm, "valid_solutions", "accepted", "accepted_shares", "valid_shares", "shares_accepted")
		rejShares := firstInt64(pm, "rejected_solutions", "rejected", "rejected_shares", "shares_rejected")
		staleShares := firstInt64(pm, "stale_solutions", "stale", "stale_shares", "shares_stale")
		invShares := firstInt64(pm, "invalid_solutions", "invalid", "invalid_shares")
		if sharesObj, ok := pm["shares"].(map[string]any); ok {
			if accShares == 0 {
				accShares = firstInt64(sharesObj, "accepted", "valid")
			}
			if rejShares == 0 {
				rejShares = firstInt64(sharesObj, "rejected")
			}
			if staleShares == 0 {
				staleShares = firstInt64(sharesObj, "stale")
			}
			if invShares == 0 {
				invShares = firstInt64(sharesObj, "invalid")
			}
		}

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
			sample.ValidSolutions += accShares
			sample.RejectedSols += rejShares
			sample.StaleSolutions += staleShares
			sample.InvalidSolutions += invShares
			if lat > 0 {
				sample.AverageLatencyMS = lat
			}
		} else if !foundPearlPool {
			poolsHashrate += hr
			sample.ValidSolutions += accShares
			sample.RejectedSols += rejShares
			sample.StaleSolutions += staleShares
			sample.InvalidSolutions += invShares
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

	// Parse devices[] / gpus[] / gpu_devices[] / cards[] for GPU models, VRAM/PCI metadata, per-device hashrate/power, and fallback latency.
	var devHashrate float64
	seenModels := make(map[string]struct{})
	devList := firstSlice(doc, "devices", "gpus", "gpu_devices", "cards", "workers")
	for i, item := range devList {
		dm, ok := item.(map[string]any)
		if !ok {
			continue
		}
		rawName := firstString(dm, "name", "model", "gpu_name", "device_name", "device", "target")
		marketingHint := firstString(dm, "marketing_name", "product_name", "board_name", "display_name")
		vramBytes := extractVRAMBytes(dm)
		pciBusID, pciDevID := extractPCIInfo(dm)
		normInput := rawName
		if marketingHint != "" {
			normInput = marketingHint
		}
		canonicalName, vendor, _ := audit.NormalizeGPUModel(normInput, vramBytes, pciDevID)
		if rawName != "" {
			if _, dup := seenModels[rawName]; !dup {
				seenModels[rawName] = struct{}{}
				sample.GPUModels = append(sample.GPUModels, rawName)
			}
		}
		pw := extractPowerWatts(dm)
		if pw > 0 {
			sample.PowerWatts += pw
		}
		if sample.AverageLatencyMS <= 0 {
			if lat := extractLatencyMS(dm); lat > 0 {
				sample.AverageLatencyMS = lat
			}
		}
		dHR := extractHashrateField(firstAny(dm, "hashrate", "hashrate_hs", "hr", "speed"))
		devHashrate += dHR
		devIdx := i
		if parsedIdx, ok := firstInt64OK(dm, "id", "index", "gpu_id", "device_id"); ok && parsedIdx >= 0 && parsedIdx < 256 {
			devIdx = int(parsedIdx)
		}
		if rawName != "" || dHR > 0 || pw > 0 {
			sample.Devices = append(sample.Devices, audit.GPUDeviceSample{
				Index:         devIdx,
				RawName:       rawName,
				RawDeviceName: rawName,
				GPUName:       canonicalName,
				Vendor:        vendor,
				VRAMBytes:     vramBytes,
				PCIBusID:      pciBusID,
				PCIDeviceID:   pciDevID,
				ReportedHS:    dHR,
				PowerW:        pw,
			})
		}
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
	if len(sample.Devices) == 1 {
		if sample.Devices[0].ReportedHS <= 0 && sample.HashrateHS > 0 {
			sample.Devices[0].ReportedHS = sample.HashrateHS
		}
		if sample.Devices[0].PowerW <= 0 && sample.PowerWatts > 0 {
			sample.Devices[0].PowerW = sample.PowerWatts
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
	for _, vk := range []string{"bzminer_version", "srbminer_version", "version", "miner_version", "app_version", "ver"} {
		if v, ok := m[vk].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimPrefix(strings.TrimSpace(v), "v")
		}
	}
	for _, sub := range []string{"miner", "bzminer", "info", "system", "meta", "summary"} {
		if nested, ok := m[sub].(map[string]any); ok {
			for _, vk := range []string{"bzminer_version", "srbminer_version", "version", "miner_version", "app_version", "ver"} {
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
	for _, k := range []string{"power", "power_watts", "power_w", "gpu_power", "power_draw", "board_power", "pwr", "watts", "total_power", "total_power_w", "rig_power"} {
		if v, exists := m[k]; exists {
			if f, ok := toFloatFlexible(v); ok && f > 0 {
				return f
			}
		}
	}
	for _, sub := range []string{"sensors", "metrics", "stats", "telemetry", "summary"} {
		if nested, ok := m[sub].(map[string]any); ok {
			for _, k := range []string{"power", "power_watts", "power_w", "gpu_power", "power_draw", "board_power", "pwr", "watts", "total_power"} {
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
	if mp, ok := v.(map[string]any); ok {
		for _, k := range []string{"1min", "5min", "total", "hashrate"} {
			if sub, exists := mp[k]; exists {
				if f := extractHashrateField(sub); f > 0 {
					return f
				}
			}
		}
		if gpuMap, ok := mp["gpu"].(map[string]any); ok {
			if f, ok := toFloatFlexible(gpuMap["total"]); ok && f > 0 {
				return f
			}
			var sum float64
			for _, val := range gpuMap {
				if f, ok := toFloatFlexible(val); ok && f > 0 {
					sum += f
				}
			}
			return sum
		}
	}
	return 0
}

func parseMemoryStringBytes(raw string) (int64, bool) {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" {
		return 0, false
	}
	mult := int64(1)
	switch {
	case strings.HasSuffix(s, "gib") || strings.HasSuffix(s, "gb"):
		mult = 1024 * 1024 * 1024
		s = strings.TrimSuffix(strings.TrimSuffix(s, "gib"), "gb")
	case strings.HasSuffix(s, "mib") || strings.HasSuffix(s, "mb"):
		mult = 1024 * 1024
		s = strings.TrimSuffix(strings.TrimSuffix(s, "mib"), "mb")
	case strings.HasSuffix(s, "b"):
		s = strings.TrimSuffix(s, "b")
	}
	s = strings.TrimSpace(s)
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || f <= 0 || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	if mult > 1 {
		return int64(math.Round(f * float64(mult))), true
	}
	if f >= 134217728 {
		return int64(math.Round(f)), true
	}
	if f >= 512 && f <= 1048576 {
		return int64(math.Round(f * 1024 * 1024)), true
	}
	return 0, false
}

func extractVRAMBytesFromMap(m map[string]any) int64 {
	if m == nil {
		return 0
	}
	for _, k := range []string{"vram_gb", "memory_gb", "total_memory_gb"} {
		if v, exists := m[k]; exists {
			if f, ok := toFloatFlexible(v); ok && f > 0 && f < 4096 {
				return int64(math.Round(f * 1024 * 1024 * 1024))
			}
		}
	}
	for _, k := range []string{"vram_mb", "memory_mb", "mem_mb", "memory_size_mb", "total_memory_mb"} {
		if v, exists := m[k]; exists {
			if f, ok := toFloatFlexible(v); ok && f > 0 {
				return int64(math.Round(f * 1024 * 1024))
			}
		}
	}
	for _, k := range []string{"vram_bytes", "total_memory", "memory_total", "memory_total_bytes", "total_vram", "vram_total", "vram", "memory", "memory_size", "mem_total"} {
		v, exists := m[k]
		if !exists || v == nil {
			continue
		}
		if s, ok := v.(string); ok {
			if b, ok := parseMemoryStringBytes(s); ok {
				return b
			}
			continue
		}
		if f, ok := toFloat(v); ok && f > 0 {
			if k == "vram_bytes" || k == "memory_total_bytes" || f >= 134217728 {
				return int64(math.Round(f))
			}
			if f >= 512 && f <= 1048576 {
				return int64(math.Round(f * 1024 * 1024))
			}
		}
		if sub, ok := v.(map[string]any); ok {
			if b := extractVRAMBytesFromMap(sub); b > 0 {
				return b
			}
		}
	}
	return 0
}

func extractVRAMBytes(dm map[string]any) int64 {
	if b := extractVRAMBytesFromMap(dm); b > 0 {
		return b
	}
	for _, subKey := range []string{"memory", "vram", "specs", "hardware", "info"} {
		if sub, ok := dm[subKey].(map[string]any); ok {
			if b := extractVRAMBytesFromMap(sub); b > 0 {
				return b
			}
		}
	}
	return 0
}

func formatPCIDeviceHex(raw any, vendorID string) string {
	normalizeHex4 := func(s string) string {
		s = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")))
		if len(s) == 4 && isHex4(s) {
			return s
		}
		return ""
	}
	vHex := normalizeHex4(vendorID)
	switch val := raw.(type) {
	case string:
		s := strings.TrimSpace(strings.ToLower(val))
		if s == "" {
			return ""
		}
		if parts := strings.SplitN(s, ":", 2); len(parts) == 2 {
			left := normalizeHex4(parts[0])
			right := normalizeHex4(parts[1])
			if left != "" && right != "" {
				return left + ":" + right
			}
		}
		if strings.HasPrefix(s, "0x") {
			if dev := normalizeHex4(s); dev != "" {
				if vHex != "" {
					return vHex + ":" + dev
				}
				return "0x" + dev
			}
		}
	case float64:
		n := int64(math.Round(val))
		if n >= 0x1000 && n <= 0xffff {
			dev := fmt.Sprintf("%04x", n)
			if vHex != "" {
				return vHex + ":" + dev
			}
			return "0x" + dev
		}
	case int64:
		if val >= 0x1000 && val <= 0xffff {
			dev := fmt.Sprintf("%04x", val)
			if vHex != "" {
				return vHex + ":" + dev
			}
			return "0x" + dev
		}
	case int:
		if val >= 0x1000 && val <= 0xffff {
			dev := fmt.Sprintf("%04x", val)
			if vHex != "" {
				return vHex + ":" + dev
			}
			return "0x" + dev
		}
	}
	return ""
}

func isHex4(s string) bool {
	if len(s) != 4 {
		return false
	}
	for i := 0; i < 4; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func extractPCIInfo(dm map[string]any) (busID string, deviceID string) {
	if dm == nil {
		return "", ""
	}
	for _, k := range []string{"pci_bus_id", "pci_bus", "bus_id_str", "pci_address", "bdf"} {
		if s, ok := dm[k].(string); ok && strings.TrimSpace(s) != "" {
			busID = strings.TrimSpace(s)
			break
		}
	}
	if busID == "" {
		for _, k := range []string{"pci_bus_id", "bus_id", "pci_bus"} {
			if busNum, ok := toInt64(dm[k]); ok && busNum >= 0 && busNum <= 255 {
				domain := int64(0)
				if d, ok := firstInt64OK(dm, "pci_domain_id", "domain_id"); ok && d >= 0 && d <= 0xffff {
					domain = d
				}
				slot := int64(0)
				for _, sk := range []string{"pci_slot_id", "slot_id", "pci_device_id"} {
					if sv, ok := toInt64(dm[sk]); ok && sv >= 0 && sv < 32 {
						slot = sv
						break
					}
				}
				busID = fmt.Sprintf("%04x:%02x:%02x.0", domain, busNum, slot)
				break
			}
		}
	}

	vendorHint := firstString(dm, "pci_vendor_id", "vendor_id")
	if vendorHint == "" {
		if vn, ok := firstInt64OK(dm, "pci_vendor_id", "vendor_id"); ok && vn > 0 && vn <= 0xffff {
			vendorHint = fmt.Sprintf("%04x", vn)
		}
	}
	for _, k := range []string{"pci_id", "vendor_device_id", "pci_device_id", "device_id"} {
		if v, exists := dm[k]; exists && v != nil {
			if dev := formatPCIDeviceHex(v, vendorHint); dev != "" {
				deviceID = dev
				break
			}
		}
	}
	return busID, deviceID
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
