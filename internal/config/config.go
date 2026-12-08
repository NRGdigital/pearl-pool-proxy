package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	Version                  = "1.3.1"
	ModeRig                  = "rig"
	ModeServer               = "server"
	DefaultListen            = "0.0.0.0:3333"
	DefaultRigListen         = "127.0.0.1:3333"
	DefaultRigAPIListen      = "127.0.0.1:3334"
	DefaultServerListen      = "0.0.0.0:3333"
	DefaultServerAPIListen   = "0.0.0.0:3334"
	DefaultUpstream          = "stratum+tcp://prl.gpupool.org:3336"
	DefaultWallet            = "prl1ppdrg3kh7226w5ttlrnj3jhxhwxl4arewhvgsjxu5d63vahudkneq4phzun"
	DefaultAPIListen         = "127.0.0.1:3334"
	DefaultReportURL         = "https://api.pearl.observer/v1/audits"
	DefaultObserverURL       = "https://pearl.observer"
	DefaultObserverAPI       = "https://api.pearl.observer"
	DefaultBzMiner           = "http://127.0.0.1:4014"
	DefaultMinerProc         = "bzminer"
	DefaultMinBaselineSec    = 1200
	DefaultMinBaselineShares = 15
	DefaultVerifiedShares    = 100
	DefaultReportInterval    = time.Hour
)

// rigEndpointsFlag implements flag.Value for repeatable --rig <worker_prefix>=<http-url> flags.
type rigEndpointsFlag map[string]string

func (r *rigEndpointsFlag) String() string {
	if r == nil || len(*r) == 0 {
		return ""
	}
	parts := make([]string, 0, len(*r))
	for k, v := range *r {
		parts = append(parts, k+"="+v)
	}
	return strings.Join(parts, ",")
}

func (r *rigEndpointsFlag) Set(val string) error {
	idx := strings.IndexByte(val, '=')
	if idx <= 0 {
		return fmt.Errorf("expected <worker_prefix>=<url>, got %q", val)
	}
	prefix := strings.ToLower(strings.TrimSpace(val[:idx]))
	rawURL := strings.TrimSpace(val[idx+1:])
	if prefix == "" {
		return fmt.Errorf("empty worker prefix in --rig %q", val)
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid miner API URL in --rig %q", val)
	}
	if *r == nil {
		*r = make(map[string]string)
	}
	(*r)[prefix] = strings.TrimRight(rawURL, "/")
	return nil
}

// Config holds runtime settings for pearl-pool-proxy.
type Config struct {
	Mode                    string
	ModeExplicit            bool
	AgentMode               bool
	ProxyURL                string
	WorkerPrefix            string
	RigEndpoints            map[string]string
	ListenAddr              string
	ListenPort              int
	UpstreamURL             string
	UpstreamHost            string
	UpstreamPort            int
	UpstreamAddress         string
	UpstreamTLS             bool
	UpstreamTLSInsecure     bool
	ExpectedWallet          string
	AuthUser                string
	APIListenAddr           string
	APIPort                 int
	ReportURL               string
	ObserverURL             string
	ObserverAPIBase         string
	BzMinerURL              string
	BzMinerPort             int
	PoolAPIURL              string
	MinerProc               string
	MinerBinPath            string
	MinerBinarySHA256       string
	AuditDuration           time.Duration
	ReceiptDir              string
	PoolAdvertisedFeePct    float64
	MinerAdvertisedDevFee   float64
	BlockUnauthorizedWallet bool
	WatchdogInterval        time.Duration
	BzMinerInterval         time.Duration
	DisableWatchdog         bool
	DisableBzMiner          bool
	DisableObserverPoll     bool
	DisablePoolAPI          bool
	DisableAutoReport       bool
	MinBaselineSec          int
	MinBaselineShares       int
	VerifiedShares          int
	ReportInterval          time.Duration
	ShowVersion             bool
}

// Parse parses CLI flags into a validated Config.
func Parse(args []string) (*Config, error) {
	fs := flag.NewFlagSet("pearl-pool-proxy", flag.ContinueOnError)
	cfg := &Config{
		RigEndpoints: make(map[string]string),
	}
	rigFlag := rigEndpointsFlag(cfg.RigEndpoints)

	fs.StringVar(&cfg.Mode, "mode", "", "Setup mode: rig (local miner API, binary SHA-256, OS socket watchdog) or server (LAN multi-worker farm gateway). Auto-detected when omitted.")
	fs.Var(&rigFlag, "rig", "Repeatable farm rig miner API attachment: <worker_prefix>=http://<rig-ip>:4014")
	fs.BoolVar(&cfg.AgentMode, "agent", false, "Run in lightweight rig agent mode pushing local miner/GPU heartbeats to a server proxy (/agent/heartbeat)")
	fs.StringVar(&cfg.ProxyURL, "proxy-url", "", "Server proxy HTTP base URL for --agent heartbeats (e.g. http://192.168.1.10:3334)")
	fs.StringVar(&cfg.WorkerPrefix, "worker-prefix", "", "Worker name prefix reported by --agent (defaults to local hostname)")
	fs.StringVar(&cfg.ListenAddr, "listen", DefaultListen, "Local Stratum V1 listen address (host:port)")
	fs.StringVar(&cfg.UpstreamURL, "upstream", DefaultUpstream, "Upstream Stratum V1 URL (stratum+tcp://, stratum+ssl://, or host:port)")
	fs.BoolVar(&cfg.UpstreamTLSInsecure, "upstream-tls-insecure", false, "Skip TLS certificate verification for upstream stratum+ssl:// connections")
	fs.StringVar(&cfg.ExpectedWallet, "wallet", DefaultWallet, "Expected PRL wallet address audited on every mining.authorize")
	fs.StringVar(&cfg.AuthUser, "auth-user", "", "Optional Stratum account/login username audited in mining.authorize (e.g. F2Pool account name) while preserving --wallet in receipts")
	fs.StringVar(&cfg.APIListenAddr, "api-listen", DefaultAPIListen, "Local MCP & HTTP audit API listen address (host:port)")
	fs.StringVar(&cfg.ReportURL, "report-url", DefaultReportURL, "Pearl Observer audit receipt ingestion endpoint")
	fs.StringVar(&cfg.ObserverURL, "observer-url", DefaultObserverURL, "Canonical Pearl Observer web base URL for deep links")
	fs.StringVar(&cfg.ObserverAPIBase, "observer-api-base", DefaultObserverAPI, "Pearl Observer REST API base URL for network difficulty & won-pearl verification")
	fs.StringVar(&cfg.BzMinerURL, "bzminer-url", DefaultBzMiner, "BzMiner local HTTP API base URL (/api/snapshot with /status fallback)")
	fs.StringVar(&cfg.PoolAPIURL, "pool-api-url", "", "Optional pool HTTP telemetry endpoint for 3-way pool hashrate reconciliation")
	fs.StringVar(&cfg.MinerProc, "miner-proc", DefaultMinerProc, "Miner process name substring watched by the OS socket watchdog")
	fs.StringVar(&cfg.MinerBinPath, "miner-bin", "", "Optional path to the miner executable for SHA-256 binary attestation")
	fs.DurationVar(&cfg.AuditDuration, "audit-duration", 0, "Optional scheduled audit duration (e.g. 1h) after which a receipt is persisted and submitted automatically")
	fs.StringVar(&cfg.ReceiptDir, "receipt-dir", ".", "Directory where audit_receipt_<id>.json files are saved")
	fs.Float64Var(&cfg.PoolAdvertisedFeePct, "pool-fee-pct", 1.0, "Advertised upstream pool fee percentage recorded in audit receipts")
	fs.Float64Var(&cfg.MinerAdvertisedDevFee, "miner-devfee-pct", 1.0, "Advertised miner software devfee percentage recorded in audit receipts (BzMiner Pearl default: 1%)")
	fs.BoolVar(&cfg.BlockUnauthorizedWallet, "block-unauthorized-wallet", false, "Reject mining.authorize attempts whose wallet does not match --wallet (default: observe and flag)")
	fs.DurationVar(&cfg.WatchdogInterval, "watchdog-interval", 5*time.Second, "Polling interval for the OS socket bypass watchdog")
	fs.DurationVar(&cfg.BzMinerInterval, "bzminer-interval", 10*time.Second, "Polling interval for the BzMiner local API")
	fs.BoolVar(&cfg.DisableWatchdog, "no-watchdog", false, "Disable OS socket watchdog")
	fs.BoolVar(&cfg.DisableBzMiner, "no-bzminer", false, "Disable BzMiner local HTTP API poller")
	fs.BoolVar(&cfg.DisableObserverPoll, "no-observer-poll", false, "Disable background Pearl Observer network difficulty and won-pearl poller")
	fs.BoolVar(&cfg.DisablePoolAPI, "no-pool-api", false, "Disable automatic pool worker API polling (e.g. GPUpool 3-way reconciliation)")
	var autoReport bool
	var noReport bool
	fs.BoolVar(&autoReport, "auto-report", false, "Opt in to automatic periodic pearl.audit.v1 checkpoint uploads to Pearl Observer (for 24/7 headless rigs; default is local-only)")
	fs.BoolVar(&noReport, "no-report", false, "Keep local-only mode without automatic checkpoint uploads (default)")
	fs.IntVar(&cfg.MinBaselineSec, "min-baseline-sec", DefaultMinBaselineSec, "Minimum active mining seconds required before statistical verdict & full dashboard report")
	fs.IntVar(&cfg.MinBaselineShares, "min-baseline-shares", DefaultMinBaselineShares, "Minimum accepted shares required before statistical verdict & full dashboard report")
	fs.IntVar(&cfg.VerifiedShares, "verified-shares", DefaultVerifiedShares, "Accepted shares threshold for high-confidence benchmark status")
	fs.DurationVar(&cfg.ReportInterval, "report-interval", DefaultReportInterval, "Periodic checkpoint upload interval after baseline completion")
	fs.BoolVar(&cfg.ShowVersion, "version", false, "Print version and exit")

	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	setFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		setFlags[f.Name] = true
	})
	cfg.RigEndpoints = map[string]string(rigFlag)
	cfg.DisableAutoReport = !autoReport || noReport
	if cfg.ShowVersion {
		return cfg, nil
	}

	if err := cfg.resolveModeAndDefaults(setFlags); err != nil {
		return nil, err
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// ExpectedAuthIdentity returns AuthUser when explicitly configured (e.g., F2Pool account names),
// otherwise falling back to ExpectedWallet.
func (c *Config) ExpectedAuthIdentity() string {
	if c == nil {
		return ""
	}
	if u := strings.TrimSpace(c.AuthUser); u != "" {
		return u
	}
	return strings.TrimSpace(c.ExpectedWallet)
}

func (c *Config) resolveModeAndDefaults(setFlags map[string]bool) error {
	if c.AgentMode {
		c.Mode = ModeRig
		c.ProxyURL = strings.TrimRight(strings.TrimSpace(c.ProxyURL), "/")
		if c.ProxyURL == "" {
			return errors.New("--proxy-url is required in --agent mode")
		}
		pu, err := url.Parse(c.ProxyURL)
		if err != nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Host == "" {
			return fmt.Errorf("invalid --proxy-url %q", c.ProxyURL)
		}
		prefix := strings.TrimSpace(c.WorkerPrefix)
		if prefix == "" {
			if hn, err := os.Hostname(); err == nil {
				prefix = strings.TrimSpace(hn)
			}
		}
		if prefix == "" {
			prefix = "rig"
		}
		c.WorkerPrefix = strings.ToLower(prefix)
		if !setFlags["api-listen"] {
			c.APIListenAddr = DefaultRigAPIListen
		}
		if !setFlags["listen"] {
			c.ListenAddr = DefaultRigListen
		}
		return nil
	}

	rawMode := strings.ToLower(strings.TrimSpace(c.Mode))
	if setFlags["mode"] && rawMode != "" {
		if rawMode != ModeRig && rawMode != ModeServer {
			return fmt.Errorf("invalid --mode %q: expected %q or %q", c.Mode, ModeRig, ModeServer)
		}
		c.Mode = rawMode
		c.ModeExplicit = true
	} else {
		switch {
		case len(c.RigEndpoints) > 0:
			c.Mode = ModeServer
		case setFlags["listen"] && IsNonLoopbackAddr(c.ListenAddr):
			c.Mode = ModeServer
		case setFlags["bzminer-url"] || setFlags["miner-bin"]:
			c.Mode = ModeRig
		default:
			c.Mode = ModeServer
		}
	}

	if c.Mode == ModeRig {
		if !setFlags["listen"] {
			c.ListenAddr = DefaultRigListen
		}
		if !setFlags["api-listen"] {
			c.APIListenAddr = DefaultRigAPIListen
		}
	} else {
		if !setFlags["listen"] {
			c.ListenAddr = DefaultServerListen
		}
		if !setFlags["api-listen"] {
			c.APIListenAddr = DefaultServerAPIListen
		}
		if !setFlags["bzminer-url"] {
			c.DisableBzMiner = true
			c.BzMinerURL = ""
		}
		if !setFlags["no-watchdog"] {
			c.DisableWatchdog = true
		}
	}
	return nil
}

// IsLoopbackHost reports whether host refers to a local loopback interface.
func IsLoopbackHost(host string) bool {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// IsNonLoopbackAddr reports whether a host:port listen or remote address binds/comes from a non-loopback host.
func IsNonLoopbackAddr(addr string) bool {
	h, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		h = strings.TrimSpace(addr)
	}
	h = strings.Trim(h, "[]")
	if h == "" || h == "0.0.0.0" || h == "::" || h == "*" {
		return true
	}
	return !IsLoopbackHost(h)
}

func (c *Config) validate() error {
	if !c.AgentMode {
		_, lp, err := net.SplitHostPort(c.ListenAddr)
		if err != nil {
			return fmt.Errorf("invalid --listen %q: %w", c.ListenAddr, err)
		}
		listenPort, err := strconv.Atoi(lp)
		if err != nil || listenPort < 0 || listenPort > 65535 {
			return fmt.Errorf("invalid --listen port %q", lp)
		}
		c.ListenPort = listenPort

		_, ap, err := net.SplitHostPort(c.APIListenAddr)
		if err != nil {
			return fmt.Errorf("invalid --api-listen %q: %w", c.APIListenAddr, err)
		}
		apiPort, err := strconv.Atoi(ap)
		if err != nil || apiPort < 0 || apiPort > 65535 {
			return fmt.Errorf("invalid --api-listen port %q", ap)
		}
		c.APIPort = apiPort

		host, port, useTLS, normalizedURL, err := ParseUpstreamURL(c.UpstreamURL)
		if err != nil {
			return fmt.Errorf("invalid --upstream %q: %w", c.UpstreamURL, err)
		}
		c.UpstreamHost = host
		c.UpstreamPort = port
		c.UpstreamAddress = net.JoinHostPort(host, strconv.Itoa(port))
		c.UpstreamTLS = useTLS
		c.UpstreamURL = normalizedURL

		c.ExpectedWallet = strings.TrimSpace(c.ExpectedWallet)
		if c.ExpectedWallet == "" {
			return errors.New("--wallet cannot be empty")
		}
		c.AuthUser = strings.TrimSpace(c.AuthUser)
	}

	if c.BzMinerURL != "" {
		if u, err := url.Parse(c.BzMinerURL); err == nil && u.Port() != "" {
			if p, err := strconv.Atoi(u.Port()); err == nil {
				c.BzMinerPort = p
			}
		}
	}

	if c.WatchdogInterval <= 0 {
		c.WatchdogInterval = 5 * time.Second
	}
	if c.BzMinerInterval <= 0 {
		c.BzMinerInterval = 10 * time.Second
	}
	if c.ReceiptDir == "" {
		c.ReceiptDir = "."
	}
	c.ObserverURL = strings.TrimRight(strings.TrimSpace(c.ObserverURL), "/")
	if c.ObserverURL == "" {
		c.ObserverURL = DefaultObserverURL
	}
	c.ObserverAPIBase = strings.TrimRight(strings.TrimSpace(c.ObserverAPIBase), "/")
	if c.ObserverAPIBase == "" {
		c.ObserverAPIBase = DefaultObserverAPI
	}

	if c.ReportInterval <= 0 {
		c.ReportInterval = DefaultReportInterval
	}
	if c.MinBaselineSec < 0 {
		return errors.New("--min-baseline-sec cannot be negative")
	}
	if c.MinBaselineShares < 0 {
		return errors.New("--min-baseline-shares cannot be negative")
	}
	if c.VerifiedShares < 0 {
		return errors.New("--verified-shares cannot be negative")
	}
	if c.VerifiedShares > 0 && c.VerifiedShares < c.MinBaselineShares {
		c.VerifiedShares = c.MinBaselineShares
	}

	if c.MinerBinPath != "" {
		sum, err := FileSHA256(c.MinerBinPath)
		if err != nil {
			return fmt.Errorf("attest --miner-bin %q: %w", c.MinerBinPath, err)
		}
		c.MinerBinarySHA256 = sum
	}
	return nil
}

// ParseUpstreamURL parses stratum+tcp://, stratum+ssl://, stratum+tls://, tcp://, tls://, or bare host:port.
func ParseUpstreamURL(raw string) (host string, port int, useTLS bool, normalized string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0, false, "", errors.New("empty upstream URL")
	}
	scheme := "stratum+tcp"
	rest := raw
	if idx := strings.Index(raw, "://"); idx >= 0 {
		scheme = strings.ToLower(raw[:idx])
		rest = raw[idx+3:]
	}
	switch scheme {
	case "stratum+tcp", "tcp", "stratum":
		useTLS = false
		scheme = "stratum+tcp"
	case "stratum+ssl", "stratum+tls", "ssl", "tls":
		useTLS = true
		scheme = "stratum+ssl"
	default:
		return "", 0, false, "", fmt.Errorf("unsupported scheme %q", scheme)
	}

	rest = strings.TrimSuffix(rest, "/")
	h, pStr, err := net.SplitHostPort(rest)
	if err != nil {
		return "", 0, false, "", err
	}
	if h == "" {
		return "", 0, false, "", errors.New("missing upstream host")
	}
	p, err := strconv.Atoi(pStr)
	if err != nil || p < 1 || p > 65535 {
		return "", 0, false, "", fmt.Errorf("invalid port %q", pStr)
	}
	normalized = fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(h, strconv.Itoa(p)))
	return h, p, useTLS, normalized, nil
}

// FileSHA256 computes the lowercase hex SHA-256 digest of a file on disk.
func FileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// PoolSlug normalizes a Stratum hostname or pool display name into PEARL.observer's
// canonical /pool/<id> & /mining?pool=<slug> convention.
func PoolSlug(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if idx := strings.Index(s, "://"); idx >= 0 {
		s = s[idx+3:]
	}
	if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
		s = s[:idx]
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	} else if idx := strings.LastIndex(s, ":"); idx > 0 && strings.IndexFunc(s[idx+1:], func(r rune) bool { return r < '0' || r > '9' }) == -1 {
		s = s[:idx]
	}

	switch {
	case strings.Contains(s, "gpupool") && strings.Contains(s, "solo"):
		return "gpupool-solo"
	case strings.Contains(s, "gpupool"):
		return "gpupool"
	case strings.Contains(s, "peryn"):
		return "peryn"
	case strings.Contains(s, "kryptex"):
		return "kryptex"
	case strings.Contains(s, "herominers"):
		return "herominers"
	case strings.Contains(s, "luckypool"):
		return "luckypool"
	case strings.Contains(s, "pearlhash"):
		return "pearlhash"
	case strings.Contains(s, "pearlfortune"), strings.Contains(s, "pearl-fortune"), strings.Contains(s, "pearl fortune"):
		return "pearl-fortune"
	case strings.Contains(s, "f2pool"):
		return "f2pool"
	case strings.Contains(s, "jetskipool"):
		return "jetskipool"
	case strings.Contains(s, "skypool"):
		return "skypool"
	case strings.Contains(s, "alphapool"):
		return "alphapool"
	case strings.Contains(s, "rabidmining"), strings.Contains(s, "rabidpool"), strings.Contains(s, "rabid-mining"), strings.Contains(s, "rabid mining"):
		return "rabid-mining"
	case strings.Contains(s, "grandpool"), strings.Contains(s, "grand-pool"), strings.Contains(s, "grand pool"):
		return "grand-pool"
	case strings.Contains(s, "2miners"):
		return "2miners"
	}

	prefixes := []string{
		"us.", "eu.", "asia.", "na.", "sa.", "au.", "de.", "sg.", "hk.", "jp.",
		"ca.", "uk.", "fr.", "fi.", "ru.", "stratum.", "pool.", "prl.", "prlpool.",
		"pearl.", "mine.", "mining.",
	}
	for i := 0; i < 3; i++ {
		trimmed := false
		for _, pfx := range prefixes {
			if strings.HasPrefix(s, pfx) {
				s = strings.TrimPrefix(s, pfx)
				trimmed = true
				break
			}
		}
		if !trimmed {
			break
		}
	}
	for _, suffix := range []string{".org", ".com", ".net", ".io", ".ai", ".xyz", ".tech", ".network"} {
		s = strings.TrimSuffix(s, suffix)
	}
	var b strings.Builder
	prevDash := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

// PoolAPICandidates returns explicit --pool-api-url if set, or auto-discovers GPUpool Pearl worker API endpoints
// for ExpectedWallet when the upstream host belongs to gpupool.org.
func (c *Config) PoolAPICandidates() []string {
	if c == nil || c.DisablePoolAPI {
		return nil
	}
	if explicit := strings.TrimSpace(c.PoolAPIURL); explicit != "" {
		return []string{explicit}
	}
	host := strings.ToLower(strings.TrimSpace(c.UpstreamHost))
	if (host == "gpupool.org" || strings.HasSuffix(host, ".gpupool.org")) && strings.TrimSpace(c.ExpectedWallet) != "" {
		w := url.PathEscape(strings.TrimSpace(c.ExpectedWallet))
		if c.UpstreamPort == 3336 || strings.HasPrefix(host, "prlpool.") {
			return []string{
				"https://prl.gpupool.org/prlpool/api/v1/prl/miners/" + w,
				"https://prlpool.gpupool.org/api/v1/prl/miners/" + w,
				"https://prl.gpupool.org/api/v1/prl/miners/" + w,
			}
		}
		return []string{
			"https://prl.gpupool.org/api/v1/prl/miners/" + w,
			"https://prl.gpupool.org/prlpool/api/v1/prl/miners/" + w,
		}
	}
	return nil
}
