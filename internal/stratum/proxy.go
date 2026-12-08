package stratum

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/NRGdigital/pearl-pool-proxy/internal/audit"
	"github.com/NRGdigital/pearl-pool-proxy/internal/config"
)

const (
	// Matches GPUpool Pearl retention limits (max 4 live jobs, 120s TTL) while preserving same-tip shares.
	maxRetainedJobs     = 4
	jobRetentionTTL     = 120 * time.Second
	maxSeenSharesPerJob = 4096
	tcpKeepAlivePeriod  = 30 * time.Second
	dialTimeout         = 15 * time.Second
)

// Proxy is a Stratum V1 auditing TCP/TLS proxy.
type Proxy struct {
	cfg      *config.Config
	state    *audit.State
	logger   *log.Logger
	listener net.Listener

	mu     sync.Mutex
	closed bool
}

// NewProxy constructs a Stratum V1 auditing proxy.
func NewProxy(cfg *config.Config, state *audit.State, logger *log.Logger) *Proxy {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	return &Proxy{
		cfg:    cfg,
		state:  state,
		logger: logger,
	}
}

// Start binds the TCP listener and begins accepting miner connections until ctx is canceled.
func (p *Proxy) Start(ctx context.Context) (net.Addr, error) {
	ln, err := net.Listen("tcp", p.cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", p.cfg.ListenAddr, err)
	}
	p.mu.Lock()
	p.listener = ln
	p.mu.Unlock()

	go func() {
		<-ctx.Done()
		_ = p.Close()
	}()

	go p.acceptLoop(ctx, ln)
	return ln.Addr(), nil
}

// Close shuts down the Stratum listener.
func (p *Proxy) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	p.closed = true
	if p.listener != nil {
		return p.listener.Close()
	}
	return nil
}

func (p *Proxy) acceptLoop(ctx context.Context, ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			p.logger.Printf("[stratum] accept error: %v", err)
			continue
		}
		tuneTCPConn(conn)
		go p.handleSession(ctx, conn)
	}
}

type jobEntry struct {
	id         string
	height     int64
	difficulty float64
	work       *big.Int
	createdAt  time.Time
	seen       map[[32]byte]struct{}
}

type pendingSubmit struct {
	sentAt     time.Time
	worker     string
	jobID      string
	height     int64
	difficulty float64
	work       *big.Int
}

type session struct {
	id       uint64
	proxy    *Proxy
	miner    net.Conn
	upstream net.Conn

	minerWriteMu    sync.Mutex
	upstreamWriteMu sync.Mutex

	stateMu      sync.Mutex
	workerName   string
	currentDiff  float64
	currentWork  *big.Int
	lastHeight   int64
	lastPrevHash string
	jobOrder     []string
	jobs         map[string]*jobEntry
	pending      map[string]pendingSubmit
}

func (s *session) currentWorker() string {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	return s.workerName
}

func (s *session) setWorker(worker string) {
	worker = strings.TrimSpace(worker)
	if worker == "" {
		return
	}
	s.stateMu.Lock()
	s.workerName = worker
	s.stateMu.Unlock()
	s.proxy.state.BindSessionWorker(s.id, worker)
}

func remoteHostIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	raw := strings.TrimSpace(addr.String())
	if host, _, err := net.SplitHostPort(raw); err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(raw, "[]")
}

func (p *Proxy) handleSession(ctx context.Context, minerConn net.Conn) {
	remoteIP := remoteHostIP(minerConn.RemoteAddr())
	sessionID, externalLANWarn := p.state.OnSessionStartRemote(remoteIP)
	defer func() {
		_ = minerConn.Close()
		p.state.OnSessionEndSession(sessionID)
	}()

	p.logger.Printf("[stratum] session #%d connected from %s -> dialing %s", sessionID, minerConn.RemoteAddr(), p.cfg.UpstreamURL)
	if externalLANWarn {
		p.logger.Printf("[WARN] session #%d external LAN worker (%s) connected while running in --mode rig; use --mode server for multi-rig gateway auditing",
			sessionID, remoteIP)
	}

	upstreamConn, err := p.dialUpstream(ctx)
	if err != nil {
		p.state.RecordUpstreamReconnect()
		p.logger.Printf("[stratum] session #%d upstream dial failed: %v", sessionID, err)
		return
	}
	defer upstreamConn.Close()

	sess := &session{
		id:          sessionID,
		proxy:       p,
		miner:       minerConn,
		upstream:    upstreamConn,
		currentDiff: 1.0,
		currentWork: DifficultyToWork(1.0),
		jobs:        make(map[string]*jobEntry),
		pending:     make(map[string]pendingSubmit),
	}

	sessCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Close both sockets if context cancels so blocking reads unblock immediately.
	go func() {
		<-sessCtx.Done()
		_ = minerConn.Close()
		_ = upstreamConn.Close()
	}()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer cancel()
		sess.minerToUpstream()
	}()
	go func() {
		defer wg.Done()
		defer cancel()
		sess.upstreamToMiner()
	}()
	wg.Wait()
	p.logger.Printf("[stratum] session #%d closed", sessionID)
}

func (p *Proxy) dialUpstream(ctx context.Context) (net.Conn, error) {
	dialer := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: tcpKeepAlivePeriod,
	}
	rawConn, err := dialer.DialContext(ctx, "tcp", p.cfg.UpstreamAddress)
	if err != nil {
		return nil, err
	}
	tuneTCPConn(rawConn)
	if !p.cfg.UpstreamTLS {
		return rawConn, nil
	}
	tlsCfg := &tls.Config{
		ServerName:         p.cfg.UpstreamHost,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: p.cfg.UpstreamTLSInsecure,
	}
	tlsConn := tls.Client(rawConn, tlsCfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("tls handshake: %w", err)
	}
	return tlsConn, nil
}

func tuneTCPConn(c net.Conn) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return
	}
	_ = tc.SetNoDelay(true)
	_ = tc.SetKeepAlive(true)
	_ = tc.SetKeepAlivePeriod(tcpKeepAlivePeriod)
}

func (s *session) writeMiner(data []byte) error {
	s.minerWriteMu.Lock()
	defer s.minerWriteMu.Unlock()
	_, err := s.miner.Write(data)
	return err
}

func (s *session) writeUpstream(data []byte) error {
	s.upstreamWriteMu.Lock()
	defer s.upstreamWriteMu.Unlock()
	_, err := s.upstream.Write(data)
	return err
}

func (s *session) minerToUpstream() {
	reader := bufio.NewReaderSize(s.miner, 64*1024)
	for {
		line, err := ReadLineBounded(reader, MaxFrameBytes)
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				s.proxy.logger.Printf("[stratum] session #%d miner read error: %v", s.id, err)
			}
			return
		}
		if len(line) == 0 {
			continue
		}

		msg, parseErr := ParseMessage(line)
		if parseErr != nil {
			// Forward unparseable frames transparently rather than breaking non-standard extensions.
			if err := s.writeUpstream(append(line, '\n')); err != nil {
				return
			}
			continue
		}

		switch msg.Method {
		case "mining.subscribe", "mining.configure":
			if ua := ExtractSubscribeUserAgent(msg.Params); ua != "" {
				s.proxy.state.RecordUserAgent(ua)
				s.proxy.logger.Printf("[stratum] session #%d %s UA=%q", s.id, msg.Method, ua)
			}

		case "mining.authorize":
			if ua := ExtractSubscribeUserAgent(msg.Params); ua != "" && !looksLikeWalletLogin(ua) {
				s.proxy.state.RecordUserAgent(ua)
			}
			if wallet, worker, ok := ExtractAuthorize(msg.Params); ok {
				if worker != "" {
					s.setWorker(worker)
				}
				expectedAuth := s.proxy.cfg.ExpectedAuthIdentity()
				if !strings.EqualFold(PrimaryWallet(wallet), expectedAuth) {
					blocked := s.proxy.cfg.BlockUnauthorizedWallet
					s.proxy.state.RecordWalletSwitch(s.id, "mining.authorize", wallet, worker, blocked)
					s.proxy.logger.Printf("[ALERT] session #%d unauthorized wallet in mining.authorize: observed=%s expected=%s blocked=%v",
						s.id, wallet, expectedAuth, blocked)
					if blocked {
						errFrame := BuildLocalError(msg.ID, 24, "Unauthorized wallet blocked by pearl-pool-proxy")
						if err := s.writeMiner(errFrame); err != nil {
							return
						}
						continue
					}
				}
			}

		case "mining.submit":
			submitWorker := s.currentWorker()
			if sub, ok := ExtractSubmit(msg.Params); ok {
				if sub.Worker != "" {
					s.setWorker(sub.Worker)
					submitWorker = sub.Worker
				}
				s.proxy.state.RecordShareSubmittedForWorker(submitWorker)
				expectedAuth := s.proxy.cfg.ExpectedAuthIdentity()
				if sub.Wallet != "" && !strings.EqualFold(PrimaryWallet(sub.Wallet), expectedAuth) {
					blocked := s.proxy.cfg.BlockUnauthorizedWallet
					s.proxy.state.RecordWalletSwitch(s.id, "mining.submit", sub.Wallet, sub.Worker, blocked)
					s.proxy.logger.Printf("[ALERT] session #%d unauthorized wallet in mining.submit: observed=%s expected=%s blocked=%v",
						s.id, sub.Wallet, expectedAuth, blocked)
					if blocked {
						errFrame := BuildLocalError(msg.ID, 24, "Unauthorized wallet submit blocked by pearl-pool-proxy")
						if err := s.writeMiner(errFrame); err != nil {
							return
						}
						continue
					}
				}

				action, diff, work := s.checkAndTrackSubmit(msg.ID, sub, submitWorker)
				switch action {
				case submitDropStale:
					s.proxy.state.RecordShareDroppedStaleForWorker(submitWorker)
					errFrame := BuildLocalError(msg.ID, 21, "Job not found (stale share dropped locally by pearl-pool-proxy)")
					if err := s.writeMiner(errFrame); err != nil {
						return
					}
					continue
				case submitDropDuplicate:
					s.proxy.state.RecordShareDroppedDuplicateForWorker(submitWorker)
					errFrame := BuildLocalError(msg.ID, 22, "Duplicate share (dropped locally by pearl-pool-proxy)")
					if err := s.writeMiner(errFrame); err != nil {
						return
					}
					continue
				case submitForward:
					s.proxy.state.RecordShareForwardedForWorker(submitWorker)
					_ = diff
					_ = work
				}
			} else {
				s.proxy.state.RecordShareSubmittedForWorker(submitWorker)
				s.proxy.state.RecordShareForwardedForWorker(submitWorker)
			}
		}

		if err := s.writeUpstream(append(line, '\n')); err != nil {
			return
		}
	}
}

func (s *session) upstreamToMiner() {
	reader := bufio.NewReaderSize(s.upstream, 64*1024)
	for {
		line, err := ReadLineBounded(reader, MaxFrameBytes)
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				s.proxy.logger.Printf("[stratum] session #%d upstream read error: %v", s.id, err)
			}
			return
		}
		if len(line) == 0 {
			continue
		}

		msg, parseErr := ParseMessage(line)
		if parseErr == nil {
			if msg.Method != "" {
				s.handleUpstreamNotification(msg)
			} else if key, ok := IDKey(msg.ID); ok {
				s.handleUpstreamResponse(key, msg)
			}
		}

		if err := s.writeMiner(append(line, '\n')); err != nil {
			return
		}
	}
}

func (s *session) handleUpstreamNotification(msg *Message) {
	switch msg.Method {
	case "mining.set_difficulty":
		if diff, ok := ExtractDifficulty(msg.Params); ok {
			s.stateMu.Lock()
			s.currentDiff = diff
			s.currentWork = DifficultyToWork(diff)
			s.stateMu.Unlock()
		}

	case "mining.set_target":
		if tgt, ok := ExtractTarget(msg.Params); ok {
			if diff, work, err := TargetToDifficultyAndWork(tgt); err == nil {
				s.stateMu.Lock()
				s.currentDiff = diff
				s.currentWork = work
				s.stateMu.Unlock()
			}
		}

	case "mining.notify":
		if info, ok := ExtractNotify(msg.Params); ok {
			isClean := s.registerJob(info)
			s.proxy.state.RecordNotify(isClean)
		}
	}
}

func (s *session) registerJob(info NotifyInfo) bool {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()

	now := time.Now()
	diff := s.currentDiff
	work := new(big.Int).Set(s.currentWork)

	if info.TargetHex != "" {
		if tDiff, tWork, err := TargetToDifficultyAndWork(info.TargetHex); err == nil {
			diff = tDiff
			work = tWork
			s.currentDiff = tDiff
			s.currentWork = new(big.Int).Set(tWork)
		}
	} else if info.Difficulty > 0 {
		diff = info.Difficulty
		work = DifficultyToWork(info.Difficulty)
		s.currentDiff = diff
		s.currentWork = new(big.Int).Set(work)
	}

	// Detect implicit clean-job transitions when block height or header prevBlockHash changes,
	// even if a pool omits clean_jobs=true on a new chain tip.
	tipChanged := false
	if info.Height > 0 {
		if s.lastHeight > 0 && info.Height != s.lastHeight {
			tipChanged = true
		}
		s.lastHeight = info.Height
	}
	if info.PrevBlockHash != "" {
		if s.lastPrevHash != "" && info.PrevBlockHash != s.lastPrevHash {
			tipChanged = true
		}
		s.lastPrevHash = info.PrevBlockHash
	}

	isClean := info.CleanJobs || tipChanged

	// Evict expired jobs (>120s) before inserting new job.
	if !isClean && len(s.jobOrder) > 0 {
		kept := s.jobOrder[:0]
		for _, id := range s.jobOrder {
			if j, exists := s.jobs[id]; exists && now.Sub(j.createdAt) <= jobRetentionTTL {
				kept = append(kept, id)
			} else {
				delete(s.jobs, id)
			}
		}
		s.jobOrder = kept
	}

	if isClean {
		s.jobs = make(map[string]*jobEntry)
		s.jobOrder = s.jobOrder[:0]
	}

	if existing, ok := s.jobs[info.JobID]; ok {
		if info.Height > 0 {
			existing.height = info.Height
		}
		existing.difficulty = diff
		existing.work = work
		existing.createdAt = now
		return isClean
	}

	jobHeight := info.Height
	if jobHeight == 0 {
		jobHeight = s.lastHeight
	}
	s.jobs[info.JobID] = &jobEntry{
		id:         info.JobID,
		height:     jobHeight,
		difficulty: diff,
		work:       work,
		createdAt:  now,
		seen:       make(map[[32]byte]struct{}),
	}
	s.jobOrder = append(s.jobOrder, info.JobID)
	for len(s.jobOrder) > maxRetainedJobs {
		evict := s.jobOrder[0]
		s.jobOrder = s.jobOrder[1:]
		delete(s.jobs, evict)
	}
	return isClean
}

type submitAction int

const (
	submitForward submitAction = iota
	submitDropStale
	submitDropDuplicate
)

func (s *session) checkAndTrackSubmit(reqID json.RawMessage, sub SubmitInfo, worker string) (submitAction, float64, *big.Int) {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()

	job, exists := s.jobs[sub.JobID]
	if !exists || time.Since(job.createdAt) > jobRetentionTTL {
		delete(s.jobs, sub.JobID)
		return submitDropStale, 0, nil
	}
	if _, dup := job.seen[sub.ShareHash]; dup {
		return submitDropDuplicate, 0, nil
	}
	if len(job.seen) < maxSeenSharesPerJob {
		job.seen[sub.ShareHash] = struct{}{}
	}

	diff := job.difficulty
	work := new(big.Int).Set(job.work)
	if key, ok := IDKey(reqID); ok {
		s.pending[key] = pendingSubmit{
			sentAt:     time.Now(),
			worker:     worker,
			jobID:      sub.JobID,
			height:     job.height,
			difficulty: diff,
			work:       work,
		}
	}
	return submitForward, diff, work
}

func (s *session) handleUpstreamResponse(idKey string, msg *Message) {
	s.stateMu.Lock()
	pend, ok := s.pending[idKey]
	if ok {
		delete(s.pending, idKey)
	}
	s.stateMu.Unlock()

	if !ok {
		return
	}
	rtt := time.Since(pend.sentAt)
	accepted := IsAcceptedResponse(msg)
	s.proxy.state.RecordShareAckForWorker(pend.worker, accepted, rtt, pend.difficulty, pend.work)
	if accepted {
		netDiff := s.proxy.state.NetworkDifficulty()
		blockHash := extractBlockHashFromResult(msg.Result)
		if (netDiff > 0 && pend.difficulty >= netDiff) || blockHash != "" {
			s.proxy.state.RecordPearlWon(pend.height, blockHash, pend.jobID, "share_target", pend.difficulty, time.Now().UTC())
		}
	}
}

func extractBlockHashFromResult(raw json.RawMessage) string {
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return ""
	}
	for _, k := range []string{"block_hash", "blockhash", "pearl_hash", "hash"} {
		if h, ok := obj[k].(string); ok && len(strings.TrimSpace(h)) == 64 {
			return strings.ToLower(strings.TrimSpace(h))
		}
	}
	return ""
}
