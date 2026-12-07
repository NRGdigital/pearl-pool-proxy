package audit

import (
	"regexp"
	"strings"
)

// GPUDeviceSample captures one raw device telemetry entry parsed from a miner HTTP API or agent heartbeat.
type GPUDeviceSample struct {
	Index      int     `json:"index"`
	RawName    string  `json:"raw_name,omitempty"`
	GPUName    string  `json:"gpu_name"`
	Vendor     string  `json:"vendor,omitempty"`
	ReportedHS float64 `json:"reported_hs"`
	PowerW     float64 `json:"power_w"`
}

// GPUTelemetry represents share-calibrated, deduplicated per-GPU audit telemetry.
type GPUTelemetry struct {
	RigID         string   `json:"rig_id"`
	Index         int      `json:"index"`
	GPUName       string   `json:"gpu_name"`
	Vendor        string   `json:"vendor"`
	ReportedHS    float64  `json:"reported_hs"`
	CalibratedHS  float64  `json:"calibrated_hs"`
	PowerW        *float64 `json:"power_w,omitempty"`
	EfficiencyTHW *float64 `json:"efficiency_th_per_w,omitempty"`
	Samples       int64    `json:"samples"`
	MinerSoftware string   `json:"miner_software,omitempty"`
	MinerVersion  string   `json:"miner_version,omitempty"`
	BinarySHA256  *string  `json:"binary_sha256,omitempty"`
}

// AgentHeartbeat is posted periodically by `pearl-pool-proxy --agent` nodes to `POST /agent/heartbeat`.
type AgentHeartbeat struct {
	WorkerPrefix        string            `json:"worker_prefix"`
	Timestamp           int64             `json:"timestamp"`
	Hostname            string            `json:"hostname,omitempty"`
	SoftwareName        string            `json:"software_name,omitempty"`
	SoftwareVersion     string            `json:"software_version,omitempty"`
	BinarySHA256        string            `json:"binary_sha256,omitempty"`
	HashrateHS          float64           `json:"hashrate_hs"`
	PowerWatts          float64           `json:"power_watts,omitempty"`
	Devices             []GPUDeviceSample `json:"devices"`
	OS                  string            `json:"os,omitempty"`
	WatchdogPollsDelta  int64             `json:"watchdog_polls_delta,omitempty"`
	BypassDurationDelta float64           `json:"bypass_duration_delta,omitempty"`
	BypassDestinations  []string          `json:"bypass_destinations,omitempty"`
}

var (
	spaceCollapseRe = regexp.MustCompile(`\s+`)
	trademarkRe     = regexp.MustCompile(`(?i)\((?:R|TM|C)\)|[®™©]`)
	boardVendorRe   = regexp.MustCompile(`^(?i)(?:ASUS|ROG|TUF|MSI|EVGA|GIGABYTE|AORUS|ZOTAC|PNY|PALIT|GAINWARD|SAPPHIRE|XFX|POWERCOLOR|ASROCK|INNO3D|GALAX|KFA2|COLORFUL)\s+`)
	amdBracketRe    = regexp.MustCompile(`(?i)\[AMD/ATI\]`)
	nvidiaCorpRe    = regexp.MustCompile(`(?i)\bNVIDIA\s+Corporation\b`)
	amdCorpRe       = regexp.MustCompile(`(?i)\bAdvanced\s+Micro\s+Devices(?:\s*,?\s*Inc\.?)?`)
)

// NormalizeGPUName canonicalizes raw GPU device strings into consistent model names and vendor buckets.
func NormalizeGPUName(raw string) (canonical string, vendor string) {
	s := trademarkRe.ReplaceAllString(strings.TrimSpace(raw), "")
	s = amdBracketRe.ReplaceAllString(s, "")
	s = nvidiaCorpRe.ReplaceAllString(s, "NVIDIA")
	s = amdCorpRe.ReplaceAllString(s, "AMD")
	s = strings.TrimSpace(spaceCollapseRe.ReplaceAllString(s, " "))
	for strings.HasPrefix(strings.ToLower(s), "amd amd ") {
		s = strings.TrimSpace(s[4:])
	}
	for strings.HasPrefix(strings.ToLower(s), "nvidia nvidia ") {
		s = strings.TrimSpace(s[7:])
	}
	for i := 0; i < 3; i++ {
		next := strings.TrimSpace(boardVendorRe.ReplaceAllString(s, ""))
		if next == s {
			break
		}
		s = next
	}
	if s == "" {
		return "Unknown GPU", "Other"
	}

	lower := strings.ToLower(s)
	switch {
	case strings.Contains(lower, "nvidia") ||
		strings.Contains(lower, "geforce") ||
		strings.Contains(lower, "rtx ") ||
		strings.HasPrefix(lower, "rtx") ||
		strings.Contains(lower, "gtx ") ||
		strings.Contains(lower, "quadro") ||
		strings.Contains(lower, "tesla") ||
		strings.Contains(lower, "l40") ||
		strings.Contains(lower, "h100") ||
		strings.Contains(lower, "h200") ||
		strings.Contains(lower, "a100") ||
		strings.Contains(lower, "b200"):
		vendor = "NVIDIA"
		if strings.HasPrefix(lower, "geforce ") {
			s = "NVIDIA " + s
		} else if !strings.HasPrefix(lower, "nvidia ") {
			if strings.HasPrefix(lower, "rtx 20") || strings.HasPrefix(lower, "rtx 30") ||
				strings.HasPrefix(lower, "rtx 40") || strings.HasPrefix(lower, "rtx 50") ||
				strings.HasPrefix(lower, "gtx ") {
				s = "NVIDIA GeForce " + s
			} else {
				s = "NVIDIA " + s
			}
		}

	case strings.Contains(lower, "amd") ||
		strings.Contains(lower, "radeon") ||
		strings.Contains(lower, "instinct") ||
		strings.Contains(lower, "rx ") ||
		strings.HasPrefix(lower, "rx"):
		vendor = "AMD"
		if !strings.HasPrefix(lower, "amd ") {
			if strings.HasPrefix(lower, "rx ") {
				s = "AMD Radeon " + s
			} else {
				s = "AMD " + s
			}
		}

	case strings.Contains(lower, "intel") || strings.Contains(lower, "arc "):
		vendor = "Intel"
		if !strings.HasPrefix(lower, "intel ") {
			s = "Intel " + s
		}

	default:
		vendor = "Other"
	}

	s = strings.TrimSpace(spaceCollapseRe.ReplaceAllString(s, " "))
	return s, vendor
}

// MatchWorkerPrefix returns true if workerName equals prefix or starts with prefix followed by a delimiter (- _ . / :).
func MatchWorkerPrefix(workerName, prefix string) bool {
	w := strings.ToLower(strings.TrimSpace(workerName))
	p := strings.ToLower(strings.TrimSpace(prefix))
	if w == "" || p == "" {
		return false
	}
	if w == p {
		return true
	}
	if len(w) <= len(p) || !strings.HasPrefix(w, p) {
		return false
	}
	switch w[len(p)] {
	case '-', '_', '.', '/', ':':
		return true
	default:
		return false
	}
}

// SelectLongestRigPrefix finds the single best matching rig key for workerName so multi-worker shares never double-count.
func SelectLongestRigPrefix(workerName string, rigKeys []string) string {
	best := ""
	for _, k := range rigKeys {
		if k == "local" || !MatchWorkerPrefix(workerName, k) {
			continue
		}
		if len(k) > len(best) {
			best = k
		}
	}
	return best
}
