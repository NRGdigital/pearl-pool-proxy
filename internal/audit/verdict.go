package audit

import (
	"fmt"
	"math"
	"strings"

	"github.com/NRGdigital/pearl-pool-proxy/internal/config"
)

const jobSwitchOverheadPct = 2.0

// knownBzMinerDevFeeEndpoints lists verified official BzMiner Pearl devfee Stratum endpoints.
var knownBzMinerDevFeeEndpoints = map[string]struct{}{
	"172.255.125.146:1200": {},
	"5.9.111.187:1200":     {},
}

// DevFeeDestination represents one external TCP endpoint observed by the watchdog,
// enriched with active-session percentage and verified-vs-unverified classification.
type DevFeeDestination struct {
	RemoteAddr     string  `json:"remote_addr"`
	ObservedSec    float64 `json:"observed_sec"`
	PctOfActive    float64 `json:"pct_of_active"`
	Classification string  `json:"classification"`
	FirstSeen      int64   `json:"first_seen,omitempty"`
	LastSeen       int64   `json:"last_seen,omitempty"`
	Hits           int64   `json:"hits,omitempty"`
}

// ProxyValueSaved quantifies local stale and duplicate shares dropped before hitting the pool.
type ProxyValueSaved struct {
	StalesDroppedLocal     int64   `json:"stales_dropped_local"`
	DuplicatesDroppedLocal int64   `json:"duplicates_dropped_local"`
	TotalRejectsPrevented  int64   `json:"total_rejects_prevented"`
	PreventedPctOfSubmits  float64 `json:"prevented_pct_of_submits"`
}

// AuditVerdict summarizes baseline progress and a statistical 95% Poisson confidence verdict.
type AuditVerdict struct {
	Stage                 string   `json:"stage"`
	BaselineReady         bool     `json:"baseline_ready"`
	ProgressPct           float64  `json:"progress_pct"`
	EstimatedRemainingSec int64    `json:"estimated_remaining_sec"`
	MinBaselineSec        int      `json:"min_baseline_sec"`
	MinBaselineShares     int      `json:"min_baseline_shares"`
	VerifiedShares        int      `json:"verified_shares"`
	AccuracyStatus        string   `json:"accuracy_status"`
	ProxyCILowHS          float64  `json:"proxy_ci_low_hs"`
	ProxyCIHighHS         float64  `json:"proxy_ci_high_hs"`
	ExpectedProxyLowHS    *float64 `json:"expected_proxy_low_hs,omitempty"`
	ExpectedProxyHighHS   *float64 `json:"expected_proxy_high_hs,omitempty"`
	Explanation           string   `json:"explanation"`
}

// AutoReportStatus surfaces the status of always-on periodic pearl.audit.v1 checkpoint uploads.
type AutoReportStatus struct {
	Enabled              bool   `json:"enabled"`
	ReportURL            string `json:"report_url,omitempty"`
	ReportIntervalSec    int64  `json:"report_interval_sec"`
	CheckpointsSubmitted int64  `json:"checkpoints_submitted"`
	LastSubmittedAt      int64  `json:"last_submitted_at,omitempty"`
	LastReceiptID        string `json:"last_receipt_id,omitempty"`
	LastError            string `json:"last_error,omitempty"`
}

// ClassifyDevFeeDestination classifies an external bypass socket endpoint as either a
// verified official miner devfee endpoint ("known_devfee") or "unverified_external".
func ClassifyDevFeeDestination(softwareName, remoteAddr string) string {
	addr := strings.ToLower(strings.TrimSpace(remoteAddr))
	if addr == "" {
		return "unverified_external"
	}
	sw := strings.ToLower(strings.TrimSpace(softwareName))
	if sw == "" || sw == "unknown" || strings.Contains(sw, "bzminer") {
		if _, ok := knownBzMinerDevFeeEndpoints[addr]; ok {
			return "known_devfee"
		}
	}
	return "unverified_external"
}

// Poisson95CI computes exact two-sided 95% Garwood Poisson confidence bounds (alpha = 0.05)
// for an observed accepted share count k >= 0.
func Poisson95CI(k int64) (low, high float64) {
	if k <= 0 {
		// Exact upper 97.5% one-sided Poisson bound when k=0 is -ln(0.025) ≈ 3.688879454.
		return 0, -math.Log(0.025)
	}

	// Lower bound: P(X >= k | lambda_low) = 0.025 <=> P(X <= k-1 | lambda_low) = 0.975.
	lo := 0.0
	hi := float64(k)
	for i := 0; i < 64; i++ {
		mid := 0.5 * (lo + hi)
		if poissonCDF(k-1, mid) > 0.975 {
			lo = mid
		} else {
			hi = mid
		}
	}
	low = 0.5 * (lo + hi)

	// Upper bound: P(X <= k | lambda_high) = 0.025.
	lo = float64(k)
	hi = math.Max(float64(k)+12.0, float64(k)+6.0*math.Sqrt(float64(k+1))+12.0)
	for poissonCDF(k, hi) > 0.025 {
		hi *= 2.0
		if math.IsInf(hi, 0) {
			break
		}
	}
	for i := 0; i < 64; i++ {
		mid := 0.5 * (lo + hi)
		if poissonCDF(k, mid) > 0.025 {
			lo = mid
		} else {
			hi = mid
		}
	}
	high = 0.5 * (lo + hi)
	return low, high
}

// poissonCDF evaluates P(X <= m | lambda) stably in log-space without overflow for arbitrary m.
func poissonCDF(m int64, lambda float64) float64 {
	if m < 0 {
		return 0
	}
	if lambda <= 0 {
		return 1
	}

	mode := int64(math.Floor(lambda))
	if mode > m {
		mode = m
	}

	lg, _ := math.Lgamma(float64(mode + 1))
	logMode := -lambda + float64(mode)*math.Log(lambda) - lg
	if logMode < -745 {
		// Even the mode is below IEEE-754 subnormal range: sum is effectively 0 if mode < floor(lambda).
		if float64(m) < lambda {
			return 0
		}
		return 1
	}
	modeTerm := math.Exp(logMode)
	sum := modeTerm

	term := modeTerm
	for i := mode; i > 0; i-- {
		term *= float64(i) / lambda
		sum += term
		if term < 1e-15*sum {
			break
		}
	}

	term = modeTerm
	for i := mode + 1; i <= m; i++ {
		term *= lambda / float64(i)
		sum += term
		if term < 1e-15*sum {
			break
		}
	}

	if sum > 1 {
		return 1
	}
	if sum < 0 {
		return 0
	}
	return sum
}

// ComputeVerdict evaluates baseline readiness and whether any proxy-vs-miner gap falls inside
// the exact 95% Poisson share-luck confidence interval (accounting for devfee + 2% job-switch overhead).
func ComputeVerdict(cfg *config.Config, activeSec float64, sharesAccepted int64, proxyHS float64, minerHS, poolHS *float64) AuditVerdict {
	minSec := cfg.MinBaselineSec
	minShares := cfg.MinBaselineShares
	verifiedShares := cfg.VerifiedShares
	if verifiedShares > 0 && verifiedShares < minShares {
		verifiedShares = minShares
	}

	timeReady := activeSec >= float64(minSec)
	sharesReady := sharesAccepted >= int64(minShares)
	baselineReady := timeReady && sharesReady

	timePct := 100.0
	if minSec > 0 {
		timePct = math.Min(100.0, (activeSec/float64(minSec))*100.0)
	}
	sharePct := 100.0
	if minShares > 0 {
		sharePct = math.Min(100.0, (float64(sharesAccepted)/float64(minShares))*100.0)
	}
	progressPct := math.Round(math.Min(timePct, sharePct)*10.0) / 10.0
	if progressPct < 0 {
		progressPct = 0
	}

	var remSec int64
	if !baselineReady {
		remTime := 0.0
		if minSec > 0 && activeSec < float64(minSec) {
			remTime = float64(minSec) - activeSec
		}
		remSharesSec := 0.0
		if minShares > 0 && sharesAccepted < int64(minShares) && sharesAccepted > 0 && activeSec > 0 {
			rate := float64(sharesAccepted) / activeSec
			if rate > 0 {
				remSharesSec = float64(int64(minShares)-sharesAccepted) / rate
				if remSharesSec > 86400 {
					remSharesSec = 86400
				}
			}
		}
		remSec = int64(math.Ceil(math.Max(remTime, remSharesSec)))
	}

	var ciLowHS, ciHighHS float64
	if sharesAccepted > 0 && proxyHS > 0 {
		lowK, highK := Poisson95CI(sharesAccepted)
		ciLowHS = round4(proxyHS * (lowK / float64(sharesAccepted)))
		ciHighHS = round4(proxyHS * (highK / float64(sharesAccepted)))
	}

	var expLowPtr, expHighPtr *float64
	overheadPct := math.Max(0, cfg.MinerAdvertisedDevFee) + jobSwitchOverheadPct
	if minerHS != nil && *minerHS > 0 {
		expLow := round4(*minerHS * math.Max(0, 1.0-overheadPct/100.0))
		expHigh := round4(*minerHS)
		expLowPtr = &expLow
		expHighPtr = &expHigh
	}

	stage := "collecting_baseline"
	if baselineReady {
		if verifiedShares > 0 && sharesAccepted >= int64(verifiedShares) {
			stage = "high_confidence"
		} else {
			stage = "baseline_ready"
		}
	}

	v := AuditVerdict{
		Stage:                 stage,
		BaselineReady:         baselineReady,
		ProgressPct:           progressPct,
		EstimatedRemainingSec: remSec,
		MinBaselineSec:        minSec,
		MinBaselineShares:     minShares,
		VerifiedShares:        verifiedShares,
		ProxyCILowHS:          ciLowHS,
		ProxyCIHighHS:         ciHighHS,
		ExpectedProxyLowHS:    expLowPtr,
		ExpectedProxyHighHS:   expHighPtr,
	}

	if !baselineReady {
		v.AccuracyStatus = "pending_baseline"
		v.Explanation = fmt.Sprintf(
			"Collecting baseline (%s / %s active, %d / %d shares): short-window pool vs miner hashrate gaps are normal Poisson share-luck variance.",
			FormatDurationShort(int64(math.Round(activeSec))),
			FormatDurationShort(int64(minSec)),
			sharesAccepted,
			minShares,
		)
		return v
	}

	if minerHS != nil && *minerHS > 0 && expLowPtr != nil && expHighPtr != nil {
		if ciHighHS >= *expLowPtr && ciLowHS <= *expHighPtr {
			v.AccuracyStatus = "normal_within_luck"
			v.Explanation = fmt.Sprintf(
				"Proxy verified hashrate (%s; 95%% CI %s-%s over %d shares) aligns within expected luck of miner reported %s after %.1f%% devfee + 2.0%% job-switch overhead.",
				FormatHashrate(proxyHS),
				FormatHashrate(ciLowHS),
				FormatHashrate(ciHighHS),
				sharesAccepted,
				FormatHashrate(*minerHS),
				math.Max(0, cfg.MinerAdvertisedDevFee),
			)
		} else {
			v.AccuracyStatus = "investigate_gap"
			v.Explanation = fmt.Sprintf(
				"Proxy verified 95%% CI (%s-%s over %d shares) falls outside expected miner range (%s-%s after %.1f%% devfee + 2.0%% overhead); inspect pool difficulty, bypass sockets, or share rejects.",
				FormatHashrate(ciLowHS),
				FormatHashrate(ciHighHS),
				sharesAccepted,
				FormatHashrate(*expLowPtr),
				FormatHashrate(*expHighPtr),
				math.Max(0, cfg.MinerAdvertisedDevFee),
			)
		}
		return v
	}

	if poolHS != nil && *poolHS > 0 {
		if *poolHS >= ciLowHS*0.98 && *poolHS <= ciHighHS*1.02 {
			v.AccuracyStatus = "normal_within_luck"
			v.Explanation = fmt.Sprintf(
				"Proxy verified hashrate (%s; 95%% CI %s-%s over %d shares) agrees with pool-reported %s within expected variance.",
				FormatHashrate(proxyHS),
				FormatHashrate(ciLowHS),
				FormatHashrate(ciHighHS),
				sharesAccepted,
				FormatHashrate(*poolHS),
			)
		} else {
			v.AccuracyStatus = "investigate_gap"
			v.Explanation = fmt.Sprintf(
				"Pool reported %s falls outside proxy 95%% CI (%s-%s over %d shares); inspect worker attribution or rejected shares.",
				FormatHashrate(*poolHS),
				FormatHashrate(ciLowHS),
				FormatHashrate(ciHighHS),
				sharesAccepted,
			)
		}
		return v
	}

	v.AccuracyStatus = "normal_within_luck"
	v.Explanation = fmt.Sprintf(
		"Baseline complete (%d accepted shares over %s; proxy verified %s with 95%% CI %s-%s); enable miner HTTP API polling for full 3-way reconciliation.",
		sharesAccepted,
		FormatDurationShort(int64(math.Round(activeSec))),
		FormatHashrate(proxyHS),
		FormatHashrate(ciLowHS),
		FormatHashrate(ciHighHS),
	)
	return v
}

// FormatHashrate formats an H/s value cleanly for human-readable verdicts.
func FormatHashrate(hs float64) string {
	if hs <= 0 || math.IsNaN(hs) || math.IsInf(hs, 0) {
		return "0 H/s"
	}
	units := []string{"H/s", "kH/s", "MH/s", "GH/s", "TH/s", "PH/s", "EH/s"}
	idx := int(math.Floor(math.Log10(hs) / 3.0))
	if idx < 0 {
		idx = 0
	}
	if idx >= len(units) {
		idx = len(units) - 1
	}
	val := hs / math.Pow(1000, float64(idx))
	return fmt.Sprintf("%.2f %s", val, units[idx])
}

// FormatDurationShort renders seconds into compact human duration (e.g. "20m" or "12m 30s").
func FormatDurationShort(sec int64) string {
	if sec <= 0 {
		return "0s"
	}
	if sec < 60 {
		return fmt.Sprintf("%ds", sec)
	}
	if sec < 3600 {
		m := sec / 60
		s := sec % 60
		if s == 0 {
			return fmt.Sprintf("%dm", m)
		}
		return fmt.Sprintf("%dm %ds", m, s)
	}
	h := sec / 3600
	m := (sec % 3600) / 60
	if m == 0 {
		return fmt.Sprintf("%dh", h)
	}
	return fmt.Sprintf("%dh %dm", h, m)
}
