package audit

import (
	"regexp"
	"strings"
)

// GPUDeviceSample captures one raw device telemetry entry parsed from a miner HTTP API or agent heartbeat.
type GPUDeviceSample struct {
	Index         int     `json:"index"`
	RawName       string  `json:"raw_name,omitempty"`
	RawDeviceName string  `json:"raw_device_name,omitempty"`
	GPUName       string  `json:"gpu_name"`
	Vendor        string  `json:"vendor,omitempty"`
	VRAMBytes     int64   `json:"vram_bytes,omitempty"`
	PCIBusID      string  `json:"pci_bus_id,omitempty"`
	PCIDeviceID   string  `json:"pci_device_id,omitempty"`
	ReportedHS    float64 `json:"reported_hs"`
	PowerW        float64 `json:"power_w"`
}

// GPUTelemetry represents share-calibrated, deduplicated per-GPU audit telemetry.
type GPUTelemetry struct {
	RigID         string   `json:"rig_id"`
	Index         int      `json:"index"`
	GPUName       string   `json:"gpu_name"`
	RawDeviceName string   `json:"raw_device_name,omitempty"`
	Vendor        string   `json:"vendor"`
	VRAMBytes     int64    `json:"vram_bytes,omitempty"`
	PCIBusID      string   `json:"pci_bus_id,omitempty"`
	PCIDeviceID   string   `json:"pci_device_id,omitempty"`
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

const giB = int64(1024 * 1024 * 1024)

var (
	spaceCollapseRe = regexp.MustCompile(`\s+`)
	trademarkRe     = regexp.MustCompile(`(?i)\((?:R|TM|C)\)|[®™©]`)
	boardVendorRe   = regexp.MustCompile(`^(?i)(?:ASUS|ROG|TUF|MSI|EVGA|GIGABYTE|AORUS|ZOTAC|PNY|PALIT|GAINWARD|SAPPHIRE|XFX|POWERCOLOR|ASROCK|INNO3D|GALAX|KFA2|COLORFUL)\s+`)
	amdBracketRe    = regexp.MustCompile(`(?i)\[AMD/ATI\]`)
	nvidiaCorpRe    = regexp.MustCompile(`(?i)\bNVIDIA\s+Corporation\b`)
	amdCorpRe       = regexp.MustCompile(`(?i)\bAdvanced\s+Micro\s+Devices(?:\s*,?\s*Inc\.?)?`)
	gfxTargetRe     = regexp.MustCompile(`(?i)\b(gfx\d[0-9a-f]*)(?::[\w+-]+)*\b`)
	pciPairRe       = regexp.MustCompile(`(?i)(?:0x)?([0-9a-f]{4})[:/](?:0x)?([0-9a-f]{4})`)
	pciHexRe        = regexp.MustCompile(`(?i)\b0x([0-9a-f]{4})\b`)
	workstationHint = regexp.MustCompile(`(?i)\b(?:r9700|ai\s*pro|pro\s*w\d+|radeon\s*pro|workstation)\b`)
	rx9070Hint      = regexp.MustCompile(`(?i)\brx\s*9070\b`)
)

var amdGfxTargets = map[string]string{
	"gfx1200": "AMD Radeon RX 9060 Series (Navi 44)",
	"gfx1100": "AMD Radeon RX 7900 Series / PRO W7900 (Navi 31)",
	"gfx1101": "AMD Radeon RX 7800 / 7700 XT (Navi 32)",
	"gfx1102": "AMD Radeon RX 7600 Series (Navi 33)",
	"gfx1030": "AMD Radeon RX 6900 / 6800 Series (Navi 21)",
	"gfx1031": "AMD Radeon RX 6700 Series (Navi 22)",
	"gfx1032": "AMD Radeon RX 6600 Series (Navi 23)",
	"gfx942":  "AMD Instinct MI300X / MI300A",
	"gfx90a":  "AMD Instinct MI250X / MI210",
	"gfx908":  "AMD Instinct MI100",
	"gfx906":  "AMD Radeon VII / Instinct MI50",
	"gfx950":  "AMD Instinct MI350 Series",
}

var amdPCIDevices = map[string]string{
	"7590": "AMD Radeon RX 9060 Series (Navi 44)",
	"744c": "AMD Radeon RX 7900 Series / PRO W7900 (Navi 31)",
	"7448": "AMD Radeon RX 7900 Series / PRO W7900 (Navi 31)",
	"744a": "AMD Radeon RX 7900 Series / PRO W7900 (Navi 31)",
	"747e": "AMD Radeon RX 7800 / 7700 XT (Navi 32)",
	"7480": "AMD Radeon RX 7600 Series (Navi 33)",
	"73bf": "AMD Radeon RX 6900 / 6800 Series (Navi 21)",
	"73af": "AMD Radeon RX 6900 / 6800 Series (Navi 21)",
	"73a5": "AMD Radeon RX 6900 / 6800 Series (Navi 21)",
	"73df": "AMD Radeon RX 6700 Series (Navi 22)",
	"73ff": "AMD Radeon RX 6600 Series (Navi 23)",
	"73ef": "AMD Radeon RX 6600 Series (Navi 23)",
	"74a0": "AMD Instinct MI300X / MI300A",
	"74a1": "AMD Instinct MI300X / MI300A",
	"74a2": "AMD Instinct MI300X / MI300A",
	"7408": "AMD Instinct MI250X / MI210",
	"740c": "AMD Instinct MI250X / MI210",
	"740f": "AMD Instinct MI250X / MI210",
}

var nvidiaPCIDevices = map[string]string{
	"2b85": "NVIDIA GeForce RTX 5090",
	"2c02": "NVIDIA GeForce RTX 5080",
	"2c05": "NVIDIA GeForce RTX 5070 Ti",
	"2f04": "NVIDIA GeForce RTX 5070",
	"2684": "NVIDIA GeForce RTX 4090",
	"2702": "NVIDIA GeForce RTX 4080 SUPER",
	"2704": "NVIDIA GeForce RTX 4080",
	"2782": "NVIDIA GeForce RTX 4070 Ti",
	"2786": "NVIDIA GeForce RTX 4070",
	"2204": "NVIDIA GeForce RTX 3090",
	"2206": "NVIDIA GeForce RTX 3080",
	"2330": "NVIDIA H100",
}

func extractPCIPair(candidates ...string) (vendorID, deviceID string) {
	for _, c := range candidates {
		s := strings.TrimSpace(strings.ToLower(c))
		if s == "" {
			continue
		}
		if m := pciPairRe.FindStringSubmatch(s); len(m) == 3 {
			return m[1], m[2]
		}
		if m := pciHexRe.FindStringSubmatch(s); len(m) == 2 {
			return "", m[1]
		}
		if len(s) == 4 && isHexString(s) {
			return "", s
		}
	}
	return "", ""
}

func isHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return len(s) > 0
}

// IsRawGPUTarget returns true when raw looks like an un-mapped ROCm/LLVM target ID (e.g. gfx1201) or raw PCI hex ID.
func IsRawGPUTarget(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "gfx") {
		return gfxTargetRe.MatchString(lower)
	}
	return pciPairRe.MatchString(lower) || pciHexRe.MatchString(lower)
}

func resolveNavi48Name(rawModel string, vramBytes int64, pciDev string) string {
	lower := strings.ToLower(rawModel)
	isCombined := strings.Contains(lower, "r9700 / rx 9070")
	if vramBytes >= 30*giB || pciDev == "7551" || (!isCombined && workstationHint.MatchString(rawModel)) {
		return "AMD Radeon AI PRO R9700 32GB"
	}
	if (vramBytes >= 14*giB && vramBytes <= 18*giB) || (!isCombined && rx9070Hint.MatchString(rawModel)) {
		return "AMD Radeon RX 9070 XT / 9070 16GB"
	}
	return "AMD Radeon AI PRO R9700 / RX 9070 Series (Navi 48)"
}

// NormalizeGPUModel normalizes raw ROCm/LLVM target identifiers (e.g. gfx1201), PCI device IDs,
// and vendor-prefixed GPU strings into canonical display names and vendor buckets.
func NormalizeGPUModel(rawModel string, vramBytes int64, pciDeviceID string) (displayName string, vendor string, rawTarget string) {
	trimmedRaw := strings.TrimSpace(rawModel)
	pciVendor, pciDev := extractPCIPair(pciDeviceID, trimmedRaw)

	var gfxTarget string
	if m := gfxTargetRe.FindStringSubmatch(trimmedRaw); len(m) == 2 {
		gfxTarget = strings.ToLower(m[1])
		rawTarget = gfxTarget
	} else if IsRawGPUTarget(trimmedRaw) {
		rawTarget = strings.ToLower(trimmedRaw)
	}

	if gfxTarget == "gfx1201" || ((pciVendor == "" || pciVendor == "1002") && (pciDev == "7550" || pciDev == "7551") && (gfxTarget != "" || IsRawGPUTarget(trimmedRaw))) {
		return resolveNavi48Name(trimmedRaw, vramBytes, pciDev), "AMD", rawTarget
	}
	if gfxTarget != "" {
		if mapped, ok := amdGfxTargets[gfxTarget]; ok {
			return mapped, "AMD", gfxTarget
		}
		return "AMD ROCm GPU (" + gfxTarget + ")", "AMD", gfxTarget
	}

	if IsRawGPUTarget(trimmedRaw) || (trimmedRaw == "" && pciDev != "") {
		if pciVendor == "" || pciVendor == "1002" {
			if pciDev == "7550" || pciDev == "7551" {
				return resolveNavi48Name(trimmedRaw, vramBytes, pciDev), "AMD", rawTarget
			}
			if mapped, ok := amdPCIDevices[pciDev]; ok {
				return mapped, "AMD", rawTarget
			}
		}
		if pciVendor == "10de" || pciVendor == "" {
			if mapped, ok := nvidiaPCIDevices[pciDev]; ok {
				return mapped, "NVIDIA", rawTarget
			}
		}
		if pciVendor == "1002" {
			return "AMD GPU (" + pciVendor + ":" + pciDev + ")", "AMD", rawTarget
		}
		if pciVendor == "10de" {
			return "NVIDIA GPU (" + pciVendor + ":" + pciDev + ")", "NVIDIA", rawTarget
		}
		if pciVendor == "8086" {
			return "Intel GPU (" + pciVendor + ":" + pciDev + ")", "Intel", rawTarget
		}
	}

	s := trademarkRe.ReplaceAllString(trimmedRaw, "")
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
		return "Unknown GPU", "Other", ""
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
		strings.Contains(lower, "b200") ||
		pciVendor == "10de":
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
		strings.HasPrefix(lower, "rx") ||
		gfxTargetRe.MatchString(lower) ||
		pciVendor == "1002":
		vendor = "AMD"
		if !strings.HasPrefix(lower, "amd ") {
			if strings.HasPrefix(lower, "rx ") {
				s = "AMD Radeon " + s
			} else {
				s = "AMD " + s
			}
		}

	case strings.Contains(lower, "intel") || strings.Contains(lower, "arc ") || strings.HasPrefix(lower, "arc") || pciVendor == "8086":
		vendor = "Intel"
		if !strings.HasPrefix(lower, "intel ") {
			s = "Intel " + s
		}

	default:
		vendor = "Other"
	}

	s = strings.TrimSpace(spaceCollapseRe.ReplaceAllString(s, " "))
	return s, vendor, rawTarget
}

// NormalizeGPUName canonicalizes raw GPU device strings into consistent model names and vendor buckets.
func NormalizeGPUName(raw string) (canonical string, vendor string) {
	name, ven, _ := NormalizeGPUModel(raw, 0, "")
	return name, ven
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
