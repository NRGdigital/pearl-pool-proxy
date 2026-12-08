package watchdog

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/NRGdigital/pearl-pool-proxy/internal/audit"
	"github.com/NRGdigital/pearl-pool-proxy/internal/config"
)

// SocketRecord represents one active outbound TCP socket owned by a miner process.
type SocketRecord struct {
	PID        int    `json:"pid"`
	Process    string `json:"process"`
	LocalAddr  string `json:"local_addr"`
	RemoteAddr string `json:"remote_addr"`
	State      string `json:"state"`
}

// Scanner abstracts OS socket inspection so tests can inject deterministic fixtures.
type Scanner interface {
	Scan(ctx context.Context, procFilter string) ([]SocketRecord, error)
}

// ExePathResolver resolves a running PID to its executable file path on disk for binary SHA-256 attestation.
type ExePathResolver interface {
	ResolvePath(ctx context.Context, pid int) (string, error)
}

// Watchdog periodically scans OS TCP sockets owned by the miner process and flags outbound
// connections that bypass the local pearl-pool-proxy port.
type Watchdog struct {
	procFilter   string
	proxyPort    int
	ignoredPorts map[int]struct{}
	localIPs     map[string]struct{}
	interval     time.Duration
	scanner      Scanner
	resolver     ExePathResolver
	state        *audit.State
	logger       *log.Logger

	attestMu      sync.Mutex
	pidAttempts   map[int]int
	cachedPathSHA map[string]string
}

// NewWatchdog creates a cross-platform socket watchdog.
func NewWatchdog(procFilter string, proxyPort, apiPort, bzMinerPort int, interval time.Duration, state *audit.State, logger *log.Logger) *Watchdog {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	if interval <= 0 {
		interval = 5 * time.Second
	}
	ignored := make(map[int]struct{})
	for _, p := range []int{proxyPort, apiPort, bzMinerPort} {
		if p > 0 {
			ignored[p] = struct{}{}
		}
	}
	return &Watchdog{
		procFilter:    strings.TrimSpace(procFilter),
		proxyPort:     proxyPort,
		ignoredPorts:  ignored,
		localIPs:      discoverLocalIPs(),
		interval:      interval,
		scanner:       osScanner{},
		resolver:      osExeResolver{},
		state:         state,
		logger:        logger,
		pidAttempts:   make(map[int]int),
		cachedPathSHA: make(map[string]string),
	}
}

// SetScanner overrides the OS scanner (intended for tests).
func (w *Watchdog) SetScanner(sc Scanner) {
	if sc != nil {
		w.scanner = sc
	}
}

// SetExePathResolver overrides PID->executable resolution (intended for tests).
func (w *Watchdog) SetExePathResolver(res ExePathResolver) {
	if res != nil {
		w.resolver = res
	}
}

// Run polls OS sockets until ctx is canceled.
func (w *Watchdog) Run(ctx context.Context) {
	_, _ = w.ScanOnce(ctx)
	ticker := time.NewTicker(w.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_, _ = w.ScanOnce(ctx)
		}
	}
}

// ScanOnce runs an immediate OS socket scan, auto-attests the miner binary SHA-256 when omitted,
// updates audit State, and returns active bypass records.
func (w *Watchdog) ScanOnce(ctx context.Context) ([]SocketRecord, error) {
	now := time.Now().UTC()
	if w.procFilter == "" {
		w.state.RecordWatchdogPoll(now, w.interval, nil, nil)
		return nil, nil
	}
	recs, err := w.scanner.Scan(ctx, w.procFilter)
	if err != nil {
		w.state.RecordWatchdogPoll(now, w.interval, nil, err)
		return nil, err
	}

	w.maybeAttestRunningBinary(ctx, recs)

	bypasses := w.FilterBypassSockets(recs)
	addrs := make([]string, 0, len(bypasses))
	for _, b := range bypasses {
		addrs = append(addrs, b.RemoteAddr)
	}
	sort.Strings(addrs)

	if len(bypasses) > 0 {
		w.logger.Printf("[watchdog] detected %d outbound bypass socket(s) from %q: %v", len(bypasses), w.procFilter, addrs)
	}
	w.state.RecordWatchdogPoll(now, w.interval, addrs, nil)
	return bypasses, nil
}

func (w *Watchdog) maybeAttestRunningBinary(ctx context.Context, recs []SocketRecord) {
	if w.state.HasBinarySHA256() || w.resolver == nil {
		return
	}
	candidates := make([]SocketRecord, 0, len(recs)+2)
	candidates = append(candidates, recs...)
	// If no active socket matched yet on Windows, fall back to direct tasklist PID lookup so binary_sha256 is attested immediately.
	if len(candidates) == 0 && runtime.GOOS == "windows" {
		scanCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		tlOut, err := exec.CommandContext(scanCtx, "tasklist", "/FO", "CSV", "/NH").Output()
		cancel()
		if err == nil {
			for pid, proc := range ParseWindowsTasklistCSV(string(tlOut), w.procFilter) {
				candidates = append(candidates, SocketRecord{PID: pid, Process: proc})
			}
		}
	}

	seenPID := make(map[int]struct{}, len(candidates))
	for _, r := range candidates {
		if r.PID <= 0 {
			continue
		}
		if _, dup := seenPID[r.PID]; dup {
			continue
		}
		seenPID[r.PID] = struct{}{}

		w.attestMu.Lock()
		attempts := w.pidAttempts[r.PID]
		if attempts >= 3 {
			w.attestMu.Unlock()
			continue
		}
		w.pidAttempts[r.PID] = attempts + 1
		w.attestMu.Unlock()

		exePath, err := w.resolver.ResolvePath(ctx, r.PID)
		if err != nil || strings.TrimSpace(exePath) == "" {
			continue
		}
		exePath = strings.TrimSpace(exePath)

		w.attestMu.Lock()
		sha, cached := w.cachedPathSHA[exePath]
		w.attestMu.Unlock()
		if !cached {
			sum, err := config.FileSHA256(exePath)
			if err != nil {
				continue
			}
			sha = sum
			w.attestMu.Lock()
			w.cachedPathSHA[exePath] = sha
			w.attestMu.Unlock()
		}

		hintName, hintVer := InferMinerFromPath(exePath, r.Process)
		w.state.SetDetectedBinaryAttestation(sha, hintName, hintVer)
		w.logger.Printf("[watchdog] auto-attested miner binary pid=%d path=%s sha256=%s", r.PID, exePath, sha)
		return
	}
}

var pathVersionRe = regexp.MustCompile(`(?i)(?:bzminer|srbminer(?:-multi)?|dynohash|tw-pearl-miner|pearl-gpu-miner|six-pearl-miner|onezerominer|peakminer|forgeminer|forge|lpminer|rigel|lolminer|t-rex)[-_ ]*v?(\d+[.-]\d+(?:[.-]\d+)?)`)

// InferMinerFromPath derives a fallback software name and version hint from the executable path/name
// (e.g. "...\bzminer_v100.82_windows\bzminer.exe" -> "BzMiner", "100.82").
func InferMinerFromPath(exePath, procName string) (name, version string) {
	lower := strings.ToLower(exePath + " " + procName)
	base := strings.ToLower(strings.TrimSuffix(filepath.Base(exePath), filepath.Ext(exePath)))
	switch {
	case strings.Contains(lower, "bzminer"):
		name = "BzMiner"
	case strings.Contains(lower, "srbminer"):
		name = "SRBMiner-MULTI"
	case strings.Contains(lower, "dynohash"):
		name = "DynoHash"
	case strings.Contains(lower, "tw-pearl-miner"), strings.Contains(lower, "pearl-gpu-miner"):
		name = "tw-pearl-miner"
	case strings.Contains(lower, "six-pearl-miner"):
		name = "six-pearl-miner"
	case strings.Contains(lower, "onezerominer"):
		name = "OneZeroMiner"
	case strings.Contains(lower, "peakminer"):
		name = "PeakMiner"
	case strings.Contains(lower, "forgeminer"), base == "forge":
		name = "ForgeMiner"
	case strings.Contains(lower, "lpminer"):
		name = "lpminer"
	case strings.Contains(lower, "rigel"):
		name = "Rigel"
	default:
		rawBase := strings.TrimSuffix(filepath.Base(exePath), filepath.Ext(exePath))
		if rawBase != "" && rawBase != "." {
			name = rawBase
		}
	}
	if m := pathVersionRe.FindStringSubmatch(exePath); len(m) == 2 {
		version = strings.ReplaceAll(m[1], "-", ".")
	}
	return name, version
}

// FilterBypassSockets removes loopback traffic and local proxy/API sockets, returning only
// outbound connections bypassing the proxy (e.g., hidden devfee or unauthorized skimming pools).
func (w *Watchdog) FilterBypassSockets(recs []SocketRecord) []SocketRecord {
	var bypasses []SocketRecord
	for _, r := range recs {
		host, port, ok := splitHostPortFlexible(r.RemoteAddr)
		if !ok || port == 0 {
			continue
		}
		if isLoopbackOrUnspecified(host) {
			continue
		}
		if w.isLocalHostIP(host) {
			if _, localAllowed := w.ignoredPorts[port]; localAllowed {
				continue
			}
		}
		bypasses = append(bypasses, r)
	}
	return bypasses
}

func (w *Watchdog) isLocalHostIP(host string) bool {
	ip := parseIPClean(host)
	if ip == nil {
		return false
	}
	_, ok := w.localIPs[ip.String()]
	return ok
}

type osScanner struct{}

func (osScanner) Scan(ctx context.Context, procFilter string) ([]SocketRecord, error) {
	scanCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	switch runtime.GOOS {
	case "windows":
		tlOut, err := exec.CommandContext(scanCtx, "tasklist", "/FO", "CSV", "/NH").Output()
		if err != nil {
			return nil, fmt.Errorf("tasklist failed: %w", err)
		}
		pids := ParseWindowsTasklistCSV(string(tlOut), procFilter)
		if len(pids) == 0 {
			return nil, nil
		}
		nsOut, err := exec.CommandContext(scanCtx, "netstat", "-ano", "-p", "TCP").Output()
		if err != nil {
			return nil, fmt.Errorf("netstat failed: %w", err)
		}
		return ParseWindowsNetstat(string(nsOut), pids), nil

	case "linux":
		ssOut, err := exec.CommandContext(scanCtx, "ss", "-tnp").Output()
		if err != nil {
			return nil, fmt.Errorf("ss -tnp failed: %w", err)
		}
		return ParseLinuxSS(string(ssOut), procFilter), nil

	default:
		return nil, errors.New("socket watchdog unsupported on " + runtime.GOOS)
	}
}

type osExeResolver struct{}

func (osExeResolver) ResolvePath(ctx context.Context, pid int) (string, error) {
	return resolveOSProcessPath(ctx, pid)
}

func discoverLocalIPs() map[string]struct{} {
	ips := map[string]struct{}{
		"127.0.0.1": {},
		"::1":       {},
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ips
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip != nil {
			ips[ip.String()] = struct{}{}
		}
	}
	return ips
}

func splitHostPortFlexible(addr string) (string, int, bool) {
	addr = strings.TrimSpace(addr)
	if addr == "" || addr == "*:*" {
		return "", 0, false
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		// Handle unbracketed IPv6 or Linux ss format like ::ffff:1.2.3.4:4444
		idx := strings.LastIndex(addr, ":")
		if idx <= 0 {
			return "", 0, false
		}
		host = strings.Trim(addr[:idx], "[]")
		portStr = addr[idx+1:]
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return "", 0, false
	}
	return host, port, true
}

func parseIPClean(host string) net.IP {
	// Strip IPv6 zone identifier (e.g. fe80::1%eth0)
	if idx := strings.IndexByte(host, '%'); idx > 0 {
		host = host[:idx]
	}
	host = strings.TrimPrefix(host, "::ffff:")
	return net.ParseIP(host)
}

func isLoopbackOrUnspecified(host string) bool {
	if strings.EqualFold(host, "localhost") || host == "*" {
		return true
	}
	ip := parseIPClean(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsUnspecified()
}
