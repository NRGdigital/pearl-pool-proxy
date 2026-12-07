package audit

import (
	"fmt"
	"math"
	"math/big"
	"net/url"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/NRGdigital/pearl-pool-proxy/internal/config"
)

const (
	SchemaVersion        = "pearl.audit.v1"
	maxRTTSamples        = 4096
	maxAlertEvents       = 256
	maxTimeseriesBuckets = 120
	maxPearlsWon         = 64
)

// WalletSwitchAlert records an observed mining.authorize or submit using a wallet other than ExpectedWallet.
type WalletSwitchAlert struct {
	Timestamp      int64  `json:"timestamp"`
	SessionID      uint64 `json:"session_id"`
	Method         string `json:"method"`
	ExpectedWallet string `json:"expected_wallet"`
	ObservedWallet string `json:"observed_wallet"`
	WorkerName     string `json:"worker_name"`
	Blocked        bool   `json:"blocked"`
}

// BypassDestination tracks one remote ip:port observed bypassing the proxy from the miner process.
type BypassDestination struct {
	RemoteAddr  string  `json:"remote_addr"`
	FirstSeen   int64   `json:"first_seen"`
	LastSeen    int64   `json:"last_seen"`
	ObservedSec float64 `json:"observed_sec"`
	Hits        int64   `json:"hits"`
}

// BzMinerSample is one normalized poll from the miner local HTTP API.
type BzMinerSample struct {
	Timestamp        time.Time
	Endpoint         string
	SoftwareName     string
	Version          string
	HashrateHS       float64
	ValidSolutions   int64
	RejectedSols     int64
	StaleSolutions   int64
	InvalidSolutions int64
	AverageLatencyMS float64
	WatchdogRestarts int64
	GPUModels        []string
	PowerWatts       float64
}

// PoolAPISample is an optional reading from an upstream pool's HTTP stats API.
type PoolAPISample struct {
	Timestamp   time.Time
	HashrateHS  float64
	WindowLabel string
}

// TimeseriesPoint is one 1-minute rolling telemetry sample for charts and sparklines.
type TimeseriesPoint struct {
	TS              int64    `json:"ts"`
	MinerReportedHS *float64 `json:"miner_reported_hs"`
	ProxyVerifiedHS float64  `json:"proxy_verified_hs"`
	AvgRTTMS        *float64 `json:"avg_rtt_ms"`
	BypassActive    bool     `json:"bypass_active"`
}

// PearlWon records a Pearl block won by this audited session (either meeting network difficulty or chain-indexed).
type PearlWon struct {
	Height    int64   `json:"height"`
	Hash      string  `json:"hash,omitempty"`
	JobID     string  `json:"job_id,omitempty"`
	FoundAt   int64   `json:"found_at"`
	Source    string  `json:"source"`
	ShareDiff float64 `json:"share_diff,omitempty"`
	PearlURL  string  `json:"pearl_url"`
}

// ObserverLinks provides verified canonical deep links into https://pearl.observer.
type ObserverLinks struct {
	ExplorerURL   string `json:"explorer_url"`
	PoolURL       string `json:"pool_url"`
	PoolMiningURL string `json:"pool_mining_url"`
	BenchmarksURL string `json:"benchmarks_url"`
	WalletURL     string `json:"wallet_url"`
}

// LiveSnapshot is returned by /audit/live and the MCP get_live_audit tool.
type LiveSnapshot struct {
	Status                 string                 `json:"status"`
	ProxyVersion           string                 `json:"proxy_version"`
	StartedAt              int64                  `json:"started_at"`
	CapturedAt             int64                  `json:"captured_at"`
	UptimeSec              int64                  `json:"uptime_sec"`
	ActiveMiningSec        int64                  `json:"active_mining_sec"`
	ActiveSessions         int                    `json:"active_sessions"`
	Pool                   PoolInfo               `json:"pool"`
	Miner                  MinerInfo              `json:"miner"`
	Stratum                StratumStats           `json:"stratum"`
	HashrateReconciliation HashrateReconciliation `json:"hashrate_reconciliation"`
	DevFeeWatchdog         WatchdogStats          `json:"devfee_watchdog"`
	DevFeeDestinations     []DevFeeDestination    `json:"devfee_destinations"`
	ProxyValueSaved        ProxyValueSaved        `json:"proxy_value_saved"`
	Verdict                AuditVerdict           `json:"verdict"`
	AutoReport             AutoReportStatus       `json:"auto_report"`
	MinerLatestAPI         *MinerLatestAPI        `json:"miner_latest_api,omitempty"`
	Timeseries             []TimeseriesPoint      `json:"timeseries"`
	PearlsWon              []PearlWon             `json:"pearls_won"`
	Links                  ObserverLinks          `json:"links"`
}

// MinerLatestAPI holds diagnostic telemetry from the latest BzMiner API poll.
type MinerLatestAPI struct {
	Endpoint         string   `json:"endpoint"`
	LastPolledAt     int64    `json:"last_polled_at"`
	LastError        string   `json:"last_error,omitempty"`
	LatestHashrateHS float64  `json:"latest_hashrate_hs"`
	ValidSolutions   int64    `json:"valid_solutions"`
	RejectedSols     int64    `json:"rejected_solutions"`
	StaleSolutions   int64    `json:"stale_solutions"`
	InvalidSolutions int64    `json:"invalid_solutions"`
	AverageLatencyMS float64  `json:"average_latency_ms"`
	WatchdogRestarts int64    `json:"watchdog_restarts"`
	PowerWatts       float64  `json:"power_watts"`
	GPUModels        []string `json:"gpu_models"`
}

// PoolInfo describes the audited upstream Stratum pool.
type PoolInfo struct {
	URL              string  `json:"url"`
	Host             string  `json:"host"`
	Port             int     `json:"port"`
	TLS              bool    `json:"tls"`
	AdvertisedFeePct float64 `json:"advertised_fee_pct"`
}

// MinerInfo describes the audited miner identity and binary attestation.
type MinerInfo struct {
	ExpectedWallet      string   `json:"expected_wallet"`
	WorkerName          string   `json:"worker_name"`
	UserAgent           string   `json:"user_agent"`
	SoftwareName        string   `json:"software_name"`
	SoftwareVersion     string   `json:"software_version"`
	ProcessName         string   `json:"process_name"`
	BinarySHA256        *string  `json:"binary_sha256"`
	GPUModels           []string `json:"gpu_models"`
	AdvertisedDevFeePct float64  `json:"advertised_devfee_pct"`
}

// RTTStats summarizes pool share acknowledgement round-trip latency in milliseconds.
type RTTStats struct {
	Samples int64   `json:"samples"`
	Min     float64 `json:"min"`
	Avg     float64 `json:"avg"`
	Max     float64 `json:"max"`
	P95     float64 `json:"p95"`
}

// StratumStats summarizes all audited Stratum V1 wire telemetry.
type StratumStats struct {
	SessionsTotal             int64               `json:"sessions_total"`
	UpstreamReconnects        int64               `json:"upstream_reconnects"`
	NotifyJobsTotal           int64               `json:"notify_jobs_total"`
	CleanJobsTotal            int64               `json:"clean_jobs_total"`
	SharesSubmittedToProxy    int64               `json:"shares_submitted_to_proxy"`
	SharesForwardedUpstream   int64               `json:"shares_forwarded_upstream"`
	SharesAccepted            int64               `json:"shares_accepted"`
	SharesRejectedByPool      int64               `json:"shares_rejected_by_pool"`
	SharesDroppedStaleLocal   int64               `json:"shares_dropped_stale_local"`
	SharesDroppedDuplicateLoc int64               `json:"shares_dropped_duplicate_local"`
	AcceptedDiffSum           float64             `json:"accepted_diff_sum"`
	AcceptedWorkSum           string              `json:"accepted_work_sum"`
	DiffPerSec                float64             `json:"diff_per_sec"`
	AckRTTMS                  RTTStats            `json:"ack_rtt_ms"`
	WalletSwitchAlerts        []WalletSwitchAlert `json:"wallet_switch_alerts"`
}

// HashrateReconciliation captures 3-way hashrate comparison (proxy vs miner API vs optional pool API).
type HashrateReconciliation struct {
	ProxyVerifiedHS   float64  `json:"proxy_verified_hs"`
	MinerReportedHS   *float64 `json:"miner_reported_hs"`
	PoolReportedHS    *float64 `json:"pool_reported_hs"`
	MinerAPISamples   int64    `json:"miner_api_samples"`
	MinerVsProxyRatio *float64 `json:"miner_vs_proxy_ratio"`
	MinerInflationPct *float64 `json:"miner_inflation_pct"`
	ProxyWindowLabel  string   `json:"proxy_window_label,omitempty"`
	MinerWindowLabel  string   `json:"miner_window_label,omitempty"`
	PoolWindowLabel   string   `json:"pool_window_label,omitempty"`
	ProxyOverheadNote string   `json:"proxy_overhead_note,omitempty"`
}

// WatchdogStats captures OS socket watchdog telemetry for hidden devfee / skimming bypass detection.
type WatchdogStats struct {
	OS                string              `json:"os"`
	PollsTotal        int64               `json:"polls_total"`
	PollIntervalSec   float64             `json:"poll_interval_sec"`
	BypassEventsCount int64               `json:"bypass_events_count"`
	BypassDurationSec float64             `json:"bypass_duration_sec"`
	BypassPct         float64             `json:"bypass_pct"`
	MeasurementBasis  string              `json:"measurement_basis,omitempty"`
	DevFeeStatus      string              `json:"devfee_status,omitempty"`
	DevFeeNote        string              `json:"devfee_note,omitempty"`
	Destinations      []BypassDestination `json:"destinations"`
	LastError         string              `json:"last_error,omitempty"`
}

// State is the central thread-safe collector for live auditing and receipt snapshots.
type State struct {
	mu  sync.RWMutex
	cfg *config.Config

	startedAt         time.Time
	activeWindowStart time.Time
	activeMiningDur   time.Duration

	activeSessions     int
	sessionsTotal      int64
	upstreamReconnects int64
	notifyJobsTotal    int64
	cleanJobsTotal     int64

	workerName           string
	userAgent            string
	softwareName         string
	softwareVersion      string
	detectedBinarySHA256 string

	sharesSubmittedProxy   int64
	sharesForwarded        int64
	sharesAccepted         int64
	sharesRejectedPool     int64
	sharesDroppedStale     int64
	sharesDroppedDuplicate int64

	acceptedDiffSum float64
	acceptedWorkSum *big.Int

	rttSamples int64
	rttMinMS   float64
	rttMaxMS   float64
	rttSumMS   float64
	rttRing    []float64
	rttRingIdx int

	walletAlerts []WalletSwitchAlert

	// BzMiner API aggregation
	minerAPISamples int64
	minerHashSumHS  float64
	minerLatest     *MinerLatestAPI
	minerLastError  string
	gpuModels       []string

	// Optional pool API aggregation
	poolAPISamples  int64
	poolHashSumHS   float64
	poolLatestHS    float64
	poolWindowLabel string

	// Periodic auto-report tracking
	autoReportCount   int64
	autoReportLastAt  int64
	autoReportLastID  string
	autoReportLastErr string

	// OS socket watchdog aggregation
	watchdogOS       string
	watchdogPolls    int64
	watchdogInterval time.Duration
	bypassEvents     int64
	bypassSec        float64
	bypassActive     bool
	bypassDests      map[string]*BypassDestination
	watchdogLastErr  string

	// 1-minute rolling timeseries & won-pearl tracking
	tsBuckets         []*minuteBucket
	networkDifficulty float64
	pearlsWon         []PearlWon
}

type minuteBucket struct {
	ts           int64
	work         *big.Int
	rttSumMS     float64
	rttCount     int64
	minerHSSum   float64
	minerHSCount int64
	bypassActive bool
}

// NewState creates an initialized audit State.
func NewState(cfg *config.Config) *State {
	return &State{
		cfg:              cfg,
		startedAt:        time.Now().UTC(),
		acceptedWorkSum:  new(big.Int),
		rttRing:          make([]float64, 0, 256),
		walletAlerts:     make([]WalletSwitchAlert, 0),
		gpuModels:        make([]string, 0),
		watchdogOS:       runtime.GOOS,
		watchdogInterval: cfg.WatchdogInterval,
		bypassDests:      make(map[string]*BypassDestination),
		tsBuckets:        make([]*minuteBucket, 0, 64),
		pearlsWon:        make([]PearlWon, 0),
	}
}

// StartedAt returns the audit start timestamp.
func (s *State) StartedAt() time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.startedAt
}

// OnSessionStart records a new miner TCP connection.
func (s *State) OnSessionStart() uint64 {
	return s.OnSessionStartAt(time.Now().UTC())
}

// OnSessionStartAt records a new miner TCP connection at an explicit timestamp.
func (s *State) OnSessionStartAt(now time.Time) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sessionsTotal > 0 && s.activeSessions == 0 {
		s.upstreamReconnects++
	}
	if s.activeSessions == 0 {
		s.activeWindowStart = now.UTC()
	}
	s.activeSessions++
	s.sessionsTotal++
	return uint64(s.sessionsTotal)
}

// OnSessionEnd records a closed miner TCP connection.
func (s *State) OnSessionEnd() {
	s.OnSessionEndAt(time.Now().UTC())
}

// OnSessionEndAt records a closed miner TCP connection at an explicit timestamp.
func (s *State) OnSessionEndAt(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.activeSessions > 0 {
		s.activeSessions--
		if s.activeSessions == 0 && !s.activeWindowStart.IsZero() {
			if delta := now.UTC().Sub(s.activeWindowStart); delta > 0 {
				s.activeMiningDur += delta
			}
			s.activeWindowStart = time.Time{}
		}
	}
}

// SetDetectedBinaryAttestation records an auto-resolved miner executable SHA-256 (when --miner-bin was omitted)
// and optionally fills software name/version hints if not yet observed from Stratum or the miner API.
func (s *State) SetDetectedBinaryAttestation(sha256Hex, hintName, hintVersion string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cfg.MinerBinarySHA256 == "" && s.detectedBinarySHA256 == "" && strings.TrimSpace(sha256Hex) != "" {
		s.detectedBinarySHA256 = strings.ToLower(strings.TrimSpace(sha256Hex))
	}
	if s.softwareName == "" && strings.TrimSpace(hintName) != "" {
		s.softwareName = strings.TrimSpace(hintName)
	}
	if (s.softwareVersion == "" || s.softwareVersion == "unknown") && strings.TrimSpace(hintVersion) != "" {
		s.softwareVersion = strings.TrimPrefix(strings.TrimSpace(hintVersion), "v")
	}
	if s.userAgent == "" && s.softwareName != "" {
		if s.softwareVersion != "" && s.softwareVersion != "unknown" {
			s.userAgent = s.softwareName + "/" + s.softwareVersion
		} else {
			s.userAgent = s.softwareName
		}
	}
}

// HasBinarySHA256 reports whether a miner binary SHA-256 has already been attested (explicitly or auto-detected).
func (s *State) HasBinarySHA256() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg.MinerBinarySHA256 != "" || s.detectedBinarySHA256 != ""
}

// RecordUpstreamReconnect records an upstream pool reconnect event.
func (s *State) RecordUpstreamReconnect() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.upstreamReconnects++
}

// RecordUserAgent records the miner User-Agent observed in mining.subscribe.
func (s *State) RecordUserAgent(ua string) {
	ua = strings.TrimSpace(ua)
	if ua == "" {
		return
	}
	name, ver := ParseUserAgent(ua)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.userAgent = ua
	if name != "" {
		s.softwareName = name
	}
	if ver != "" {
		s.softwareVersion = ver
	}
}

// RecordWorker records the authorized worker name.
func (s *State) RecordWorker(worker string) {
	worker = strings.TrimSpace(worker)
	if worker == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.workerName = worker
}

// WorkerName returns the currently observed authorized worker name.
func (s *State) WorkerName() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.workerName
}

// RecordNotify records a mining.notify broadcast from the upstream pool.
func (s *State) RecordNotify(cleanJobs bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.notifyJobsTotal++
	if cleanJobs {
		s.cleanJobsTotal++
	}
}

// RecordShareSubmitted records a mining.submit received from the miner.
func (s *State) RecordShareSubmitted() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sharesSubmittedProxy++
}

// RecordShareForwarded records a share forwarded to the upstream pool.
func (s *State) RecordShareForwarded() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sharesForwarded++
}

// RecordShareDroppedStale records a stale share dropped locally by the proxy.
func (s *State) RecordShareDroppedStale() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sharesDroppedStale++
}

// RecordShareDroppedDuplicate records a duplicate share dropped locally by the proxy.
func (s *State) RecordShareDroppedDuplicate() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sharesDroppedDuplicate++
}

// RecordShareAck records the upstream response and RTT for a forwarded share.
func (s *State) RecordShareAck(accepted bool, rtt time.Duration, shareDiff float64, shareWork *big.Int) {
	rttMS := float64(rtt.Microseconds()) / 1000.0
	if rttMS < 0 {
		rttMS = 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.rttSamples == 0 || rttMS < s.rttMinMS {
		s.rttMinMS = rttMS
	}
	if rttMS > s.rttMaxMS {
		s.rttMaxMS = rttMS
	}
	s.rttSamples++
	s.rttSumMS += rttMS
	if len(s.rttRing) < maxRTTSamples {
		s.rttRing = append(s.rttRing, rttMS)
	} else {
		s.rttRing[s.rttRingIdx] = rttMS
		s.rttRingIdx = (s.rttRingIdx + 1) % maxRTTSamples
	}

	if accepted {
		s.sharesAccepted++
		if shareDiff > 0 && !math.IsNaN(shareDiff) && !math.IsInf(shareDiff, 0) {
			s.acceptedDiffSum += shareDiff
		}
		if shareWork != nil && shareWork.Sign() > 0 {
			s.acceptedWorkSum.Add(s.acceptedWorkSum, shareWork)
		}
	} else {
		s.sharesRejectedPool++
	}

	b := s.ensureMinuteBucketLocked(time.Now().UTC())
	b.rttSumMS += rttMS
	b.rttCount++
	if accepted && shareWork != nil && shareWork.Sign() > 0 {
		b.work.Add(b.work, shareWork)
	}
}

// SetNetworkDifficulty updates the latest Pearl mainnet block difficulty used for won-pearl detection.
func (s *State) SetNetworkDifficulty(diff float64) {
	if diff <= 0 || math.IsNaN(diff) || math.IsInf(diff, 0) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.networkDifficulty = diff
}

// NetworkDifficulty returns the latest observed Pearl network difficulty (0 if unknown).
func (s *State) NetworkDifficulty() float64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.networkDifficulty
}

// RecordPearlWon records or enriches a Pearl block won by this audited session.
func (s *State) RecordPearlWon(height int64, hash, jobID, source string, shareDiff float64, foundAt time.Time) {
	if height <= 0 && strings.TrimSpace(hash) == "" {
		return
	}
	hash = strings.ToLower(strings.TrimSpace(hash))
	base := strings.TrimRight(s.cfg.ObserverURL, "/")
	if base == "" {
		base = config.DefaultObserverURL
	}
	pearlURL := base + "/pearl/"
	if height > 0 {
		pearlURL += fmt.Sprintf("%d", height)
	} else {
		pearlURL += url.PathEscape(hash)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.pearlsWon {
		if (height > 0 && s.pearlsWon[i].Height == height) || (hash != "" && s.pearlsWon[i].Hash == hash) {
			if s.pearlsWon[i].Hash == "" && hash != "" {
				s.pearlsWon[i].Hash = hash
			}
			if s.pearlsWon[i].Height == 0 && height > 0 {
				s.pearlsWon[i].Height = height
				s.pearlsWon[i].PearlURL = base + fmt.Sprintf("/pearl/%d", height)
			}
			if source == "chain_indexed" {
				s.pearlsWon[i].Source = source
			}
			return
		}
	}
	if len(s.pearlsWon) >= maxPearlsWon {
		return
	}
	s.pearlsWon = append(s.pearlsWon, PearlWon{
		Height:    height,
		Hash:      hash,
		JobID:     jobID,
		FoundAt:   foundAt.UTC().Unix(),
		Source:    source,
		ShareDiff: round4(shareDiff),
		PearlURL:  pearlURL,
	})
}

// RecordWalletSwitch records an unauthorized wallet detected in mining.authorize or submit.
func (s *State) RecordWalletSwitch(sessionID uint64, method, observedWallet, worker string, blocked bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	alert := WalletSwitchAlert{
		Timestamp:      time.Now().UTC().Unix(),
		SessionID:      sessionID,
		Method:         method,
		ExpectedWallet: s.cfg.ExpectedWallet,
		ObservedWallet: observedWallet,
		WorkerName:     worker,
		Blocked:        blocked,
	}
	if len(s.walletAlerts) < maxAlertEvents {
		s.walletAlerts = append(s.walletAlerts, alert)
	}
}

// RecordBzMinerSample incorporates a successful poll from the BzMiner HTTP API.
func (s *State) RecordBzMinerSample(sample BzMinerSample) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sample.HashrateHS > 0 && !math.IsNaN(sample.HashrateHS) && !math.IsInf(sample.HashrateHS, 0) {
		s.minerAPISamples++
		s.minerHashSumHS += sample.HashrateHS
		ts := sample.Timestamp
		if ts.IsZero() {
			ts = time.Now().UTC()
		}
		b := s.ensureMinuteBucketLocked(ts)
		b.minerHSSum += sample.HashrateHS
		b.minerHSCount++
	}
	if len(sample.GPUModels) > 0 {
		s.gpuModels = append([]string(nil), sample.GPUModels...)
	}
	swName := strings.TrimSpace(sample.SoftwareName)
	if swName == "" {
		swName = "BzMiner"
	}
	ver := strings.TrimPrefix(strings.TrimSpace(sample.Version), "v")
	if s.softwareName == "" || s.softwareName == "unknown" {
		s.softwareName = swName
	}
	if ver != "" && (s.softwareVersion == "" || s.softwareVersion == "unknown") {
		s.softwareVersion = ver
	}
	if s.userAgent == "" || s.userAgent == "unknown" || (s.userAgent == s.softwareName && s.softwareVersion != "" && s.softwareVersion != "unknown") {
		if s.softwareVersion != "" && s.softwareVersion != "unknown" {
			s.userAgent = s.softwareName + "/" + s.softwareVersion
		} else if s.softwareName != "" {
			s.userAgent = s.softwareName
		}
	}
	s.minerLastError = ""
	s.minerLatest = &MinerLatestAPI{
		Endpoint:         sample.Endpoint,
		LastPolledAt:     sample.Timestamp.UTC().Unix(),
		LatestHashrateHS: round4(sample.HashrateHS),
		ValidSolutions:   sample.ValidSolutions,
		RejectedSols:     sample.RejectedSols,
		StaleSolutions:   sample.StaleSolutions,
		InvalidSolutions: sample.InvalidSolutions,
		AverageLatencyMS: round4(sample.AverageLatencyMS),
		WatchdogRestarts: sample.WatchdogRestarts,
		PowerWatts:       round4(sample.PowerWatts),
		GPUModels:        append([]string(nil), s.gpuModels...),
	}
}

// RecordBzMinerError records a failed BzMiner poll without discarding prior samples.
func (s *State) RecordBzMinerError(err error) {
	if err == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.minerLastError = err.Error()
	if s.minerLatest != nil {
		s.minerLatest.LastError = s.minerLastError
	}
}

// RecordPoolAPISample incorporates an optional pool-reported hashrate reading.
func (s *State) RecordPoolAPISample(sample PoolAPISample) {
	if sample.HashrateHS <= 0 || math.IsNaN(sample.HashrateHS) || math.IsInf(sample.HashrateHS, 0) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.poolAPISamples++
	s.poolHashSumHS += sample.HashrateHS
	s.poolLatestHS = sample.HashrateHS
	if strings.TrimSpace(sample.WindowLabel) != "" {
		s.poolWindowLabel = strings.TrimSpace(sample.WindowLabel)
	}
}

// RecordAutoReport records the outcome of a periodic pearl.audit.v1 checkpoint upload attempt.
func (s *State) RecordAutoReport(ts time.Time, res *SubmitResult, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		s.autoReportLastErr = err.Error()
		return
	}
	if res == nil {
		return
	}
	if res.Submitted {
		s.autoReportCount++
		s.autoReportLastAt = ts.UTC().Unix()
		s.autoReportLastID = res.ReceiptID
		s.autoReportLastErr = ""
		return
	}
	if res.SubmitError != "" {
		s.autoReportLastErr = res.SubmitError
	}
}

// RecordWatchdogPoll records the outcome of one OS socket scan.
// remoteAddrs contains all unique external ip:port targets observed bypassing the proxy during this poll.
func (s *State) RecordWatchdogPoll(now time.Time, interval time.Duration, remoteAddrs []string, scanErr error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.watchdogPolls++
	if interval > 0 {
		s.watchdogInterval = interval
	}
	if scanErr != nil {
		s.watchdogLastErr = scanErr.Error()
		return
	}
	s.watchdogLastErr = ""
	ts := now.UTC().Unix()
	bucket := s.ensureMinuteBucketLocked(now.UTC())
	if len(remoteAddrs) == 0 {
		s.bypassActive = false
		return
	}
	bucket.bypassActive = true
	if !s.bypassActive {
		s.bypassEvents++
		s.bypassActive = true
	}
	dt := interval.Seconds()
	if dt <= 0 {
		dt = s.cfg.WatchdogInterval.Seconds()
	}
	s.bypassSec += dt

	seen := make(map[string]struct{}, len(remoteAddrs))
	for _, addr := range remoteAddrs {
		addr = strings.TrimSpace(addr)
		if addr == "" {
			continue
		}
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		dest, ok := s.bypassDests[addr]
		if !ok {
			dest = &BypassDestination{
				RemoteAddr: addr,
				FirstSeen:  ts,
				LastSeen:   ts,
			}
			s.bypassDests[addr] = dest
		}
		dest.LastSeen = ts
		dest.ObservedSec += dt
		dest.Hits++
	}
}

// ActiveSessions returns current active miner connection count.
func (s *State) ActiveSessions() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.activeSessions
}

// WatchdogSnapshot returns the current watchdog bypass stats.
func (s *State) WatchdogSnapshot(now time.Time) WatchdogStats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	nowUTC := now.UTC()
	activeSec := s.activeMiningSecondsLocked(nowUTC)
	denom := s.effectiveMiningSecondsLocked(nowUTC)
	return s.buildWatchdogLocked(activeSec, denom)
}

// LiveSnapshot returns a consistent point-in-time view of all audit telemetry.
func (s *State) LiveSnapshot(now time.Time) LiveSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()

	nowUTC := now.UTC()
	activeSec := s.activeMiningSecondsLocked(nowUTC)
	denom := s.effectiveMiningSecondsLocked(nowUTC)

	pool, miner, stratumStats, recon, wd, devfeeDests := s.buildCoreWithDevFeeLocked(activeSec, denom)
	valueSaved := s.buildProxyValueSavedLocked(stratumStats)
	verdict := ComputeVerdict(s.cfg, activeSec, stratumStats.SharesAccepted, recon.ProxyVerifiedHS, recon.MinerReportedHS, recon.PoolReportedHS)
	autoReport := AutoReportStatus{
		Enabled:              !s.cfg.DisableAutoReport && strings.TrimSpace(s.cfg.ReportURL) != "",
		ReportURL:            s.cfg.ReportURL,
		ReportIntervalSec:    int64(s.cfg.ReportInterval.Seconds()),
		CheckpointsSubmitted: s.autoReportCount,
		LastSubmittedAt:      s.autoReportLastAt,
		LastReceiptID:        s.autoReportLastID,
		LastError:            s.autoReportLastErr,
	}

	var latestAPI *MinerLatestAPI
	if s.minerLatest != nil {
		cp := *s.minerLatest
		cp.GPUModels = append([]string(nil), s.minerLatest.GPUModels...)
		latestAPI = &cp
	} else if s.minerLastError != "" {
		latestAPI = &MinerLatestAPI{
			Endpoint:  s.cfg.BzMinerURL,
			LastError: s.minerLastError,
			GPUModels: []string{},
		}
	}

	uptimeSec := int64(nowUTC.Sub(s.startedAt).Seconds())
	if uptimeSec < 0 {
		uptimeSec = 0
	}

	return LiveSnapshot{
		Status:                 "running",
		ProxyVersion:           config.Version,
		StartedAt:              s.startedAt.Unix(),
		CapturedAt:             nowUTC.Unix(),
		UptimeSec:              uptimeSec,
		ActiveMiningSec:        int64(math.Round(activeSec)),
		ActiveSessions:         s.activeSessions,
		Pool:                   pool,
		Miner:                  miner,
		Stratum:                stratumStats,
		HashrateReconciliation: recon,
		DevFeeWatchdog:         wd,
		DevFeeDestinations:     devfeeDests,
		ProxyValueSaved:        valueSaved,
		Verdict:                verdict,
		AutoReport:             autoReport,
		MinerLatestAPI:         latestAPI,
		Timeseries:             s.buildTimeseriesLocked(nowUTC),
		PearlsWon:              s.buildPearlsWonLocked(),
		Links:                  s.buildObserverLinksLocked(),
	}
}

func (s *State) ensureMinuteBucketLocked(t time.Time) *minuteBucket {
	minuteTS := (t.UTC().Unix() / 60) * 60
	if n := len(s.tsBuckets); n > 0 && s.tsBuckets[n-1].ts == minuteTS {
		return s.tsBuckets[n-1]
	}
	for _, b := range s.tsBuckets {
		if b.ts == minuteTS {
			return b
		}
	}
	b := &minuteBucket{ts: minuteTS, work: new(big.Int)}
	s.tsBuckets = append(s.tsBuckets, b)
	sort.Slice(s.tsBuckets, func(i, j int) bool { return s.tsBuckets[i].ts < s.tsBuckets[j].ts })
	if len(s.tsBuckets) > maxTimeseriesBuckets {
		s.tsBuckets = s.tsBuckets[len(s.tsBuckets)-maxTimeseriesBuckets:]
	}
	return b
}

func (s *State) buildTimeseriesLocked(nowUTC time.Time) []TimeseriesPoint {
	out := make([]TimeseriesPoint, 0, len(s.tsBuckets))
	nowUnix := nowUTC.Unix()
	currentMinute := (nowUnix / 60) * 60
	for _, b := range s.tsBuckets {
		var minerPtr *float64
		if b.minerHSCount > 0 {
			v := round4(b.minerHSSum / float64(b.minerHSCount))
			minerPtr = &v
		}
		var rttPtr *float64
		if b.rttCount > 0 {
			v := round4(b.rttSumMS / float64(b.rttCount))
			rttPtr = &v
		}
		windowSec := 60.0
		if b.ts == currentMinute {
			startRef := b.ts
			if !s.activeWindowStart.IsZero() && s.activeWindowStart.Unix() > startRef {
				startRef = s.activeWindowStart.Unix()
			}
			elapsed := float64(nowUnix - startRef)
			if elapsed < 1 {
				elapsed = 1
			}
			if elapsed < windowSec {
				windowSec = elapsed
			}
		}
		proxyHS := 0.0
		if b.work.Sign() > 0 {
			wf, _ := new(big.Float).SetInt(b.work).Float64()
			if !math.IsNaN(wf) && !math.IsInf(wf, 0) {
				proxyHS = round4(wf / windowSec)
			}
		}
		out = append(out, TimeseriesPoint{
			TS:              b.ts,
			MinerReportedHS: minerPtr,
			ProxyVerifiedHS: proxyHS,
			AvgRTTMS:        rttPtr,
			BypassActive:    b.bypassActive,
		})
	}
	return out
}

func (s *State) buildPearlsWonLocked() []PearlWon {
	out := make([]PearlWon, len(s.pearlsWon))
	copy(out, s.pearlsWon)
	return out
}

func (s *State) buildObserverLinksLocked() ObserverLinks {
	base := strings.TrimRight(s.cfg.ObserverURL, "/")
	if base == "" {
		base = config.DefaultObserverURL
	}
	slug := config.PoolSlug(s.cfg.UpstreamHost)
	poolURL := base + "/mining"
	poolMiningURL := base + "/mining"
	if slug != "" {
		poolURL = base + "/pool/" + url.PathEscape(slug)
		poolMiningURL += "?pool=" + url.QueryEscape(slug)
	}
	return ObserverLinks{
		ExplorerURL:   base + "/",
		PoolURL:       poolURL,
		PoolMiningURL: poolMiningURL,
		BenchmarksURL: base + "/benchmarks",
		WalletURL:     base + "/address/" + url.PathEscape(s.cfg.ExpectedWallet),
	}
}

func (s *State) activeMiningSecondsLocked(nowUTC time.Time) float64 {
	dur := s.activeMiningDur
	if s.activeSessions > 0 && !s.activeWindowStart.IsZero() {
		if delta := nowUTC.Sub(s.activeWindowStart); delta > 0 {
			dur += delta
		}
	}
	if dur < 0 {
		return 0
	}
	return dur.Seconds()
}

// effectiveMiningSecondsLocked returns active_mining_sec when at least one Stratum session has run,
// falling back to proxy wall-clock uptime only when no session has connected yet.
func (s *State) effectiveMiningSecondsLocked(nowUTC time.Time) float64 {
	if active := s.activeMiningSecondsLocked(nowUTC); active > 0 {
		if active < 1 {
			return 1
		}
		return active
	}
	elapsed := nowUTC.Sub(s.startedAt).Seconds()
	if elapsed < 1 {
		return 1
	}
	return elapsed
}

func (s *State) buildCoreWithDevFeeLocked(activeSec, elapsedSec float64) (PoolInfo, MinerInfo, StratumStats, HashrateReconciliation, WatchdogStats, []DevFeeDestination) {
	pool, miner, stratumStats, recon, wd := s.buildCoreLocked(activeSec, elapsedSec)
	devfeeDests := s.buildDevFeeDestinationsLocked(elapsedSec, miner.SoftwareName)
	return pool, miner, stratumStats, recon, wd, devfeeDests
}

func (s *State) buildProxyValueSavedLocked(st StratumStats) ProxyValueSaved {
	prevented := st.SharesDroppedStaleLocal + st.SharesDroppedDuplicateLoc
	pct := 0.0
	if st.SharesSubmittedToProxy > 0 && prevented > 0 {
		pct = round4((float64(prevented) / float64(st.SharesSubmittedToProxy)) * 100.0)
	}
	return ProxyValueSaved{
		StalesDroppedLocal:     st.SharesDroppedStaleLocal,
		DuplicatesDroppedLocal: st.SharesDroppedDuplicateLoc,
		TotalRejectsPrevented:  prevented,
		PreventedPctOfSubmits:  pct,
	}
}

func (s *State) buildDevFeeDestinationsLocked(elapsedSec float64, swName string) []DevFeeDestination {
	out := make([]DevFeeDestination, 0, len(s.bypassDests))
	for _, d := range s.bypassDests {
		pct := 0.0
		if elapsedSec > 0 && d.ObservedSec > 0 {
			pct = (d.ObservedSec / elapsedSec) * 100.0
			if pct > 100 {
				pct = 100
			}
		}
		out = append(out, DevFeeDestination{
			RemoteAddr:     d.RemoteAddr,
			ObservedSec:    round4(d.ObservedSec),
			PctOfActive:    round4(pct),
			Classification: ClassifyDevFeeDestination(swName, d.RemoteAddr),
			FirstSeen:      d.FirstSeen,
			LastSeen:       d.LastSeen,
			Hits:           d.Hits,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ObservedSec != out[j].ObservedSec {
			return out[i].ObservedSec > out[j].ObservedSec
		}
		return out[i].RemoteAddr < out[j].RemoteAddr
	})
	return out
}

func (s *State) buildCoreLocked(activeSec, elapsedSec float64) (PoolInfo, MinerInfo, StratumStats, HashrateReconciliation, WatchdogStats) {
	pool := PoolInfo{
		URL:              s.cfg.UpstreamURL,
		Host:             s.cfg.UpstreamHost,
		Port:             s.cfg.UpstreamPort,
		TLS:              s.cfg.UpstreamTLS,
		AdvertisedFeePct: round4(s.cfg.PoolAdvertisedFeePct),
	}

	var binSHA *string
	if s.cfg.MinerBinarySHA256 != "" {
		v := s.cfg.MinerBinarySHA256
		binSHA = &v
	} else if s.detectedBinarySHA256 != "" {
		v := s.detectedBinarySHA256
		binSHA = &v
	}

	swName := s.softwareName
	if swName == "" {
		swName = "unknown"
	}
	swVer := s.softwareVersion
	if swVer == "" {
		swVer = "unknown"
	}
	ua := s.userAgent
	if ua == "" {
		ua = "unknown"
	}
	gpus := make([]string, len(s.gpuModels))
	copy(gpus, s.gpuModels)

	miner := MinerInfo{
		ExpectedWallet:      s.cfg.ExpectedWallet,
		WorkerName:          s.workerName,
		UserAgent:           ua,
		SoftwareName:        swName,
		SoftwareVersion:     swVer,
		ProcessName:         s.cfg.MinerProc,
		BinarySHA256:        binSHA,
		GPUModels:           gpus,
		AdvertisedDevFeePct: round4(s.cfg.MinerAdvertisedDevFee),
	}

	var rtt RTTStats
	if s.rttSamples > 0 {
		rtt = RTTStats{
			Samples: s.rttSamples,
			Min:     round4(s.rttMinMS),
			Avg:     round4(s.rttSumMS / float64(s.rttSamples)),
			Max:     round4(s.rttMaxMS),
			P95:     round4(percentile(s.rttRing, 95)),
		}
	}

	alerts := make([]WalletSwitchAlert, len(s.walletAlerts))
	copy(alerts, s.walletAlerts)

	diffPerSec := 0.0
	if elapsedSec > 0 {
		diffPerSec = s.acceptedDiffSum / elapsedSec
	}

	proxyVerifiedHS := 0.0
	if elapsedSec > 0 && s.acceptedWorkSum.Sign() > 0 {
		workFloat, _ := new(big.Float).SetInt(s.acceptedWorkSum).Float64()
		if !math.IsInf(workFloat, 0) && !math.IsNaN(workFloat) {
			proxyVerifiedHS = workFloat / elapsedSec
		}
	}

	stratumStats := StratumStats{
		SessionsTotal:             s.sessionsTotal,
		UpstreamReconnects:        s.upstreamReconnects,
		NotifyJobsTotal:           s.notifyJobsTotal,
		CleanJobsTotal:            s.cleanJobsTotal,
		SharesSubmittedToProxy:    s.sharesSubmittedProxy,
		SharesForwardedUpstream:   s.sharesForwarded,
		SharesAccepted:            s.sharesAccepted,
		SharesRejectedByPool:      s.sharesRejectedPool,
		SharesDroppedStaleLocal:   s.sharesDroppedStale,
		SharesDroppedDuplicateLoc: s.sharesDroppedDuplicate,
		AcceptedDiffSum:           round4(s.acceptedDiffSum),
		AcceptedWorkSum:           s.acceptedWorkSum.String(),
		DiffPerSec:                round4(diffPerSec),
		AckRTTMS:                  rtt,
		WalletSwitchAlerts:        alerts,
	}

	proxyLabel := fmt.Sprintf("session cumulative (%s)", FormatDurationShort(int64(math.Round(activeSec))))
	minerLabel := "miner API not polled"
	if s.minerAPISamples > 0 {
		minerLabel = "session API avg (live GPU)"
	}
	poolLabel := "unavailable"
	if s.poolLatestHS > 0 || s.poolAPISamples > 0 {
		if s.poolWindowLabel != "" {
			poolLabel = s.poolWindowLabel
		} else {
			poolLabel = "pool API reported"
		}
	}

	recon := HashrateReconciliation{
		ProxyVerifiedHS:   round4(proxyVerifiedHS),
		MinerAPISamples:   s.minerAPISamples,
		ProxyWindowLabel:  proxyLabel,
		MinerWindowLabel:  minerLabel,
		PoolWindowLabel:   poolLabel,
		ProxyOverheadNote: "Local Stratum forwarding adds <1 ms overhead and passes 100% of valid shares upstream (only provably stale or duplicate shares are dropped locally).",
	}
	if s.minerAPISamples > 0 {
		avgMiner := round4(s.minerHashSumHS / float64(s.minerAPISamples))
		recon.MinerReportedHS = &avgMiner
		if proxyVerifiedHS > 0 {
			ratio := round4(avgMiner / proxyVerifiedHS)
			infl := round4(((avgMiner - proxyVerifiedHS) / proxyVerifiedHS) * 100.0)
			recon.MinerVsProxyRatio = &ratio
			recon.MinerInflationPct = &infl
		}
	}
	if s.poolLatestHS > 0 {
		latestPool := round4(s.poolLatestHS)
		recon.PoolReportedHS = &latestPool
	} else if s.poolAPISamples > 0 {
		avgPool := round4(s.poolHashSumHS / float64(s.poolAPISamples))
		recon.PoolReportedHS = &avgPool
	}

	wd := s.buildWatchdogLocked(activeSec, elapsedSec)
	return pool, miner, stratumStats, recon, wd
}

func (s *State) buildWatchdogLocked(activeSec, elapsedSec float64) WatchdogStats {
	dests := make([]BypassDestination, 0, len(s.bypassDests))
	for _, d := range s.bypassDests {
		dests = append(dests, BypassDestination{
			RemoteAddr:  d.RemoteAddr,
			FirstSeen:   d.FirstSeen,
			LastSeen:    d.LastSeen,
			ObservedSec: round4(d.ObservedSec),
			Hits:        d.Hits,
		})
	}
	sort.Slice(dests, func(i, j int) bool {
		return dests[i].RemoteAddr < dests[j].RemoteAddr
	})

	pct := 0.0
	if elapsedSec > 0 && s.bypassSec > 0 {
		pct = (s.bypassSec / elapsedSec) * 100.0
		if pct > 100 {
			pct = 100
		}
	}
	pctRounded := round4(pct)

	advFee := math.Max(0, s.cfg.MinerAdvertisedDevFee)
	devfeeStatus := "preliminary_hourly_slice"
	var devfeeNote string
	activeLabel := FormatDurationShort(int64(math.Round(activeSec)))
	if activeSec < 3600 {
		if s.bypassSec > 0 {
			devfeeNote = fmt.Sprintf(
				"Measured in socket time (not hashrate). Session is under 60m (%s active): miners like BzMiner pay %.1f%% devfee as an upfront ~36s hourly time debt, so a single %.0fs slice reads %.2f%% until amortized over 60+ minutes.",
				activeLabel, advFee, s.bypassSec, pctRounded,
			)
		} else {
			devfeeNote = fmt.Sprintf(
				"Measured in socket time (not hashrate). Session is under 60m (%s active): no devfee slice observed yet; miners like BzMiner pay %.1f%% as an upfront ~36s hourly time debt (~3%% if caught inside a 20m test before amortizing over 60+ minutes).",
				activeLabel, advFee,
			)
		}
	} else if s.bypassSec == 0 {
		devfeeStatus = "clean"
		devfeeNote = fmt.Sprintf(
			"Measured in socket time (not hashrate). Zero external bypass sockets observed over %s active mining.",
			activeLabel,
		)
	} else if pctRounded <= advFee+0.5 {
		devfeeStatus = "normal_amortized"
		devfeeNote = fmt.Sprintf(
			"Measured in socket time (not hashrate). Amortized bypass socket time (%.2f%% over %s) matches the advertised %.1f%% devfee schedule.",
			pctRounded, activeLabel, advFee,
		)
	} else {
		devfeeStatus = "elevated_investigate"
		devfeeNote = fmt.Sprintf(
			"Measured in socket time (not hashrate). Amortized bypass socket time (%.2f%% over %s) exceeds the advertised %.1f%% devfee; inspect devfee_destinations.",
			pctRounded, activeLabel, advFee,
		)
	}

	return WatchdogStats{
		OS:                s.watchdogOS,
		PollsTotal:        s.watchdogPolls,
		PollIntervalSec:   round4(s.watchdogInterval.Seconds()),
		BypassEventsCount: s.bypassEvents,
		BypassDurationSec: round4(s.bypassSec),
		BypassPct:         pctRounded,
		MeasurementBasis:  "socket_time_not_hashrate",
		DevFeeStatus:      devfeeStatus,
		DevFeeNote:        devfeeNote,
		Destinations:      dests,
		LastError:         s.watchdogLastErr,
	}
}

// ParseUserAgent splits typical Stratum User-Agent strings like "BzMiner/100.82" or "SRBMiner-MULTI/3.8.9".
func ParseUserAgent(ua string) (name, version string) {
	ua = strings.TrimSpace(ua)
	if ua == "" {
		return "", ""
	}
	for _, sep := range []string{"/", " "} {
		if idx := strings.Index(ua, sep); idx > 0 {
			name = strings.TrimSpace(ua[:idx])
			version = strings.TrimPrefix(strings.TrimSpace(ua[idx+1:]), "v")
			if sp := strings.IndexAny(version, " ()"); sp > 0 {
				version = version[:sp]
			}
			return name, version
		}
	}
	return ua, "unknown"
}

func percentile(samples []float64, p float64) float64 {
	if len(samples) == 0 {
		return 0
	}
	cp := make([]float64, len(samples))
	copy(cp, samples)
	sort.Float64s(cp)
	rank := int(math.Ceil((p/100.0)*float64(len(cp)))) - 1
	if rank < 0 {
		rank = 0
	}
	if rank >= len(cp) {
		rank = len(cp) - 1
	}
	return cp[rank]
}

func round4(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	r := math.Round(v*1e4) / 1e4
	if r == 0 {
		return 0 // avoid -0.0
	}
	return r
}
