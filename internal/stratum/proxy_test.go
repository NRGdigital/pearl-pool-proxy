package stratum

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NRGdigital/pearl-pool-proxy/internal/audit"
	"github.com/NRGdigital/pearl-pool-proxy/internal/config"
)

type mockPool struct {
	ln           net.Listener
	mu           sync.Mutex
	receivedSubs []string
	receivedAuth []string
	ackDelay     time.Duration
}

func startMockPool(t *testing.T, ackDelay time.Duration, onConn func(c net.Conn, mp *mockPool)) *mockPool {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock pool: %v", err)
	}
	mp := &mockPool{ln: ln, ackDelay: ackDelay}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				onConn(conn, mp)
			}(c)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return mp
}

func (mp *mockPool) recordSubmit(jobID string) {
	mp.mu.Lock()
	defer mp.mu.Unlock()
	mp.receivedSubs = append(mp.receivedSubs, jobID)
}

func (mp *mockPool) recordAuth(raw string) {
	mp.mu.Lock()
	defer mp.mu.Unlock()
	mp.receivedAuth = append(mp.receivedAuth, raw)
}

func (mp *mockPool) submits() []string {
	mp.mu.Lock()
	defer mp.mu.Unlock()
	cp := make([]string, len(mp.receivedSubs))
	copy(cp, mp.receivedSubs)
	return cp
}

func (mp *mockPool) auths() []string {
	mp.mu.Lock()
	defer mp.mu.Unlock()
	cp := make([]string, len(mp.receivedAuth))
	copy(cp, mp.receivedAuth)
	return cp
}

func startTestProxy(t *testing.T, upstreamAddr string, extraArgs ...string) (string, *audit.State, context.CancelFunc) {
	t.Helper()
	args := append([]string{
		"--listen", "127.0.0.1:0",
		"--upstream", "stratum+tcp://" + upstreamAddr,
		"--wallet", config.DefaultWallet,
		"--no-watchdog",
		"--no-bzminer",
	}, extraArgs...)
	cfg, err := config.Parse(args)
	if err != nil {
		t.Fatalf("config.Parse: %v", err)
	}
	state := audit.NewState(cfg)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	proxy := NewProxy(cfg, state, nil)
	addr, err := proxy.Start(ctx)
	if err != nil {
		t.Fatalf("proxy.Start: %v", err)
	}
	return addr.String(), state, cancel
}

func TestStaleDropDuplicateFilterAndPearlWorkAccounting(t *testing.T) {
	// Target corresponding to difficulty ~16 (exact GPUpool format).
	targetHex := "000000000ffff000000000000000000000000000000000000000000000000000"
	expectedDiff, expectedWork, err := TargetToDifficultyAndWork(targetHex)
	if err != nil {
		t.Fatalf("TargetToDifficultyAndWork: %v", err)
	}

	mp := startMockPool(t, 12*time.Millisecond, func(c net.Conn, mp *mockPool) {
		r := bufio.NewReaderSize(c, 64*1024)
		for {
			line, err := ReadLineBounded(r, MaxFrameBytes)
			if err != nil {
				return
			}
			msg, err := ParseMessage(line)
			if err != nil {
				continue
			}
			switch msg.Method {
			case "mining.subscribe":
				_, _ = fmt.Fprintf(c, `{"id":%s,"result":[[],"deadbeef01020304",0],"error":null}`+"\n", msg.ID)
			case "mining.authorize":
				mp.recordAuth(string(msg.Params))
				_, _ = fmt.Fprintf(c, `{"id":%s,"result":true,"error":null}`+"\n", msg.ID)
				// Issue job 1 (clean_jobs=true)
				_, _ = fmt.Fprintf(c, `{"id":null,"method":"mining.notify","params":{"job_id":"prl-job1","target":"%s","difficulty":%f,"height":150000,"clean_jobs":true}}`+"\n", targetHex, expectedDiff)
			case "mining.submit":
				sub, ok := ExtractSubmit(msg.Params)
				if ok {
					mp.recordSubmit(sub.JobID)
				}
				time.Sleep(mp.ackDelay)
				_, _ = fmt.Fprintf(c, `{"id":%s,"result":true,"error":null}`+"\n", msg.ID)
				if sub.JobID == "prl-job1" {
					// Immediately push clean_jobs=true job 2 so any subsequent prl-job1 submit is stale.
					_, _ = fmt.Fprintf(c, `{"id":null,"method":"mining.notify","params":{"job_id":"prl-job2","target":"%s","difficulty":%f,"height":150001,"clean_jobs":true}}`+"\n", targetHex, expectedDiff)
				}
			}
		}
	})

	proxyAddr, state, _ := startTestProxy(t, mp.ln.Addr().String())
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	reader := bufio.NewReaderSize(conn, 64*1024)

	send := func(s string) {
		t.Helper()
		if _, err := conn.Write([]byte(s + "\n")); err != nil {
			t.Fatalf("write: %v", err)
		}
	}
	recv := func() *Message {
		t.Helper()
		line, err := ReadLineBounded(reader, MaxFrameBytes)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		m, err := ParseMessage(line)
		if err != nil {
			t.Fatalf("parse %q: %v", string(line), err)
		}
		return m
	}

	// 1. Subscribe + Authorize
	send(`{"id":1,"method":"mining.subscribe","params":["BzMiner/100.82"]}`)
	_ = recv()
	send(fmt.Sprintf(`{"id":2,"method":"mining.authorize","params":["%s.rig01","x"]}`, config.DefaultWallet))
	_ = recv()
	notify1 := recv()
	if notify1.Method != "mining.notify" {
		t.Fatalf("expected mining.notify, got %s", notify1.Method)
	}

	// 2. Submit a large (>150 KiB) Pearl plain proof on prl-job1 -> accepted by pool, triggers clean_jobs=true prl-job2
	bigProof := base64.StdEncoding.EncodeToString(make([]byte, 120*1024))
	send(fmt.Sprintf(`{"id":3,"method":"mining.submit","params":{"job_id":"prl-job1","plain_proof":"%s"}}`, bigProof))
	ack3 := recv()
	if !IsAcceptedResponse(ack3) {
		t.Fatalf("expected job1 share accepted, got result=%s error=%s", ack3.Result, ack3.Error)
	}
	notify2 := recv()
	if notify2.Method != "mining.notify" {
		t.Fatalf("expected second mining.notify, got %s", notify2.Method)
	}

	// 3. Submit stale share for prl-job1 -> MUST be dropped locally (code 21) without reaching upstream
	send(`{"id":4,"method":"mining.submit","params":{"job_id":"prl-job1","plain_proof":"AAAA"}}`)
	staleResp := recv()
	if IsAcceptedResponse(staleResp) || !strings.Contains(string(staleResp.Error), "21") {
		t.Fatalf("expected local stale error code 21, got result=%s error=%s", staleResp.Result, staleResp.Error)
	}

	// 4. Submit valid share on prl-job2 -> accepted by pool
	send(`{"id":5,"method":"mining.submit","params":{"job_id":"prl-job2","plain_proof":"BBBB"}}`)
	ack5 := recv()
	if !IsAcceptedResponse(ack5) {
		t.Fatalf("expected job2 share accepted, got result=%s error=%s", ack5.Result, ack5.Error)
	}

	// 5. Submit exact duplicate share on prl-job2 -> MUST be dropped locally (code 22) without reaching upstream
	send(`{"id":6,"method":"mining.submit","params":{"job_id":"prl-job2","plain_proof":"BBBB"}}`)
	dupResp := recv()
	if IsAcceptedResponse(dupResp) || !strings.Contains(string(dupResp.Error), "22") {
		t.Fatalf("expected local duplicate error code 22, got result=%s error=%s", dupResp.Result, dupResp.Error)
	}

	// Verify upstream only saw the 2 valid shares, NEVER the stale or duplicate shares.
	subs := mp.submits()
	if len(subs) != 2 || subs[0] != "prl-job1" || subs[1] != "prl-job2" {
		t.Fatalf("unexpected upstream submits: %v", subs)
	}

	snap := state.LiveSnapshot(time.Now().UTC())
	if snap.Miner.UserAgent != "BzMiner/100.82" || snap.Miner.SoftwareName != "BzMiner" || snap.Miner.SoftwareVersion != "100.82" {
		t.Fatalf("unexpected miner identity: %+v", snap.Miner)
	}
	if snap.Miner.WorkerName != "rig01" {
		t.Fatalf("expected worker rig01, got %q", snap.Miner.WorkerName)
	}
	if snap.Stratum.SharesSubmittedToProxy != 4 {
		t.Fatalf("expected 4 submitted shares, got %d", snap.Stratum.SharesSubmittedToProxy)
	}
	if snap.Stratum.SharesForwardedUpstream != 2 || snap.Stratum.SharesAccepted != 2 {
		t.Fatalf("expected 2 forwarded & 2 accepted, got fwd=%d acc=%d", snap.Stratum.SharesForwardedUpstream, snap.Stratum.SharesAccepted)
	}
	if snap.Stratum.SharesDroppedStaleLocal != 1 {
		t.Fatalf("expected 1 stale drop, got %d", snap.Stratum.SharesDroppedStaleLocal)
	}
	if snap.Stratum.SharesDroppedDuplicateLoc != 1 {
		t.Fatalf("expected 1 duplicate drop, got %d", snap.Stratum.SharesDroppedDuplicateLoc)
	}
	if snap.Stratum.AckRTTMS.Samples != 2 || snap.Stratum.AckRTTMS.Min < 5 {
		t.Fatalf("expected 2 RTT samples >= 5ms, got %+v", snap.Stratum.AckRTTMS)
	}
	twoSharesWork := new(big.Int).Mul(expectedWork, big.NewInt(2)).String()
	if snap.Stratum.AcceptedWorkSum != twoSharesWork {
		t.Fatalf("accepted_work_sum mismatch: got %s want %s", snap.Stratum.AcceptedWorkSum, twoSharesWork)
	}
	if snap.Stratum.DiffPerSec <= 0 || snap.HashrateReconciliation.ProxyVerifiedHS <= 0 {
		t.Fatalf("expected positive diff_per_sec and proxy_verified_hs, got diff/s=%f hs=%f",
			snap.Stratum.DiffPerSec, snap.HashrateReconciliation.ProxyVerifiedHS)
	}
	if len(snap.Stratum.WalletSwitchAlerts) != 0 {
		t.Fatalf("expected zero wallet switch alerts, got %+v", snap.Stratum.WalletSwitchAlerts)
	}
}

func TestWalletSwitchAlertObserveAndBlockModes(t *testing.T) {
	rogueWallet := "prl1p000000000000000000000000000000000000000000000000000000rogue"

	t.Run("observe_and_flag_default", func(t *testing.T) {
		mp := startMockPool(t, 0, func(c net.Conn, mp *mockPool) {
			r := bufio.NewReader(c)
			for {
				line, err := ReadLineBounded(r, MaxFrameBytes)
				if err != nil {
					return
				}
				msg, _ := ParseMessage(line)
				if msg != nil && msg.Method == "mining.authorize" {
					mp.recordAuth(string(msg.Params))
					_, _ = fmt.Fprintf(c, `{"id":%s,"result":true,"error":null}`+"\n", msg.ID)
				}
			}
		})
		proxyAddr, state, _ := startTestProxy(t, mp.ln.Addr().String())
		conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = fmt.Fprintf(conn, `{"id":1,"method":"mining.authorize","params":{"wallet":"%s","worker":"devfee"}}`+"\n", rogueWallet)
		line, err := ReadLineBounded(bufio.NewReader(conn), MaxFrameBytes)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		var resp Message
		_ = json.Unmarshal(line, &resp)
		if !IsAcceptedResponse(&resp) {
			t.Fatalf("in observe mode, upstream authorize response should pass through; got %s", string(line))
		}
		snap := state.LiveSnapshot(time.Now().UTC())
		if len(snap.Stratum.WalletSwitchAlerts) != 1 {
			t.Fatalf("expected 1 wallet switch alert, got %d", len(snap.Stratum.WalletSwitchAlerts))
		}
		alert := snap.Stratum.WalletSwitchAlerts[0]
		if alert.ObservedWallet != rogueWallet || alert.Blocked {
			t.Fatalf("unexpected alert payload: %+v", alert)
		}
	})

	t.Run("strict_block_mode", func(t *testing.T) {
		mp := startMockPool(t, 0, func(c net.Conn, mp *mockPool) {
			r := bufio.NewReader(c)
			for {
				line, err := ReadLineBounded(r, MaxFrameBytes)
				if err != nil {
					return
				}
				msg, _ := ParseMessage(line)
				if msg != nil && msg.Method == "mining.authorize" {
					mp.recordAuth(string(msg.Params))
					_, _ = fmt.Fprintf(c, `{"id":%s,"result":true,"error":null}`+"\n", msg.ID)
				}
			}
		})
		proxyAddr, state, _ := startTestProxy(t, mp.ln.Addr().String(), "--block-unauthorized-wallet")
		conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = fmt.Fprintf(conn, `{"id":9,"method":"mining.authorize","params":["%s.skim","x"]}`+"\n", rogueWallet)
		line, err := ReadLineBounded(bufio.NewReader(conn), MaxFrameBytes)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		if !strings.Contains(string(line), "24") || !strings.Contains(string(line), "Unauthorized wallet") {
			t.Fatalf("expected local error 24 in strict block mode, got %s", string(line))
		}
		if len(mp.auths()) != 0 {
			t.Fatalf("upstream should not receive blocked authorize; got %v", mp.auths())
		}
		snap := state.LiveSnapshot(time.Now().UTC())
		if len(snap.Stratum.WalletSwitchAlerts) != 1 || !snap.Stratum.WalletSwitchAlerts[0].Blocked {
			t.Fatalf("expected blocked alert recorded, got %+v", snap.Stratum.WalletSwitchAlerts)
		}
	})
}

func TestClassicArrayStratumDialect(t *testing.T) {
	mp := startMockPool(t, 0, func(c net.Conn, mp *mockPool) {
		r := bufio.NewReader(c)
		for {
			line, err := ReadLineBounded(r, MaxFrameBytes)
			if err != nil {
				return
			}
			msg, _ := ParseMessage(line)
			if msg == nil {
				continue
			}
			switch msg.Method {
			case "mining.authorize":
				_, _ = fmt.Fprintf(c, `{"id":%s,"result":true,"error":null}`+"\n", msg.ID)
				_, _ = fmt.Fprintf(c, `{"id":null,"method":"mining.set_difficulty","params":[256.0]}`+"\n")
				_, _ = fmt.Fprintf(c, `{"id":null,"method":"mining.notify","params":["jobA","prev","cb1","cb2",[],"20000000","1a0ffff0","65000000",true]}`+"\n")
			case "mining.submit":
				mp.recordSubmit("classic")
				_, _ = fmt.Fprintf(c, `{"id":%s,"result":true,"error":null}`+"\n", msg.ID)
			}
		}
	})

	proxyAddr, state, _ := startTestProxy(t, mp.ln.Addr().String())
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	r := bufio.NewReader(conn)

	_, _ = fmt.Fprintf(conn, `{"id":1,"method":"mining.authorize","params":["%s.classicRig","x"]}`+"\n", config.DefaultWallet)
	_, _ = ReadLineBounded(r, MaxFrameBytes) // auth ok
	_, _ = ReadLineBounded(r, MaxFrameBytes) // set_difficulty
	_, _ = ReadLineBounded(r, MaxFrameBytes) // notify jobA

	_, _ = fmt.Fprintf(conn, `{"id":2,"method":"mining.submit","params":["%s.classicRig","jobA","00000001","65000001","deadbeef"]}`+"\n", config.DefaultWallet)
	ackLine, err := ReadLineBounded(r, MaxFrameBytes)
	if err != nil {
		t.Fatalf("read ack: %v", err)
	}
	ack, _ := ParseMessage(ackLine)
	if !IsAcceptedResponse(ack) {
		t.Fatalf("expected classic share accepted, got %s", string(ackLine))
	}

	snap := state.LiveSnapshot(time.Now().UTC())
	if snap.Stratum.AcceptedDiffSum != 256.0 {
		t.Fatalf("expected accepted_diff_sum=256.0, got %f", snap.Stratum.AcceptedDiffSum)
	}
}

func TestPearlNotifyImplicitTipChangeAndCleanAliases(t *testing.T) {
	// 1. Array-wrapped Pearl notify with "clean": true alias
	n1, ok := ExtractNotify(json.RawMessage(`[{"job_id":"prl-a","height":153498,"header":"00000020aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa00000000","clean":true}]`))
	if !ok || !n1.CleanJobs || n1.Height != 153498 || len(n1.PrevBlockHash) != 64 {
		t.Fatalf("unexpected notify n1: %+v ok=%v", n1, ok)
	}

	// 2. Tip change (height increments + header prevBlockHash changes) MUST trigger clean invalidation even if clean_jobs=false
	cfg, _ := config.Parse([]string{"--no-watchdog", "--no-bzminer"})
	state := audit.NewState(cfg)
	sess := &session{
		proxy:       NewProxy(cfg, state, nil),
		currentDiff: 1.0,
		currentWork: DifficultyToWork(1.0),
		jobs:        make(map[string]*jobEntry),
		pending:     make(map[string]pendingSubmit),
	}
	if clean := sess.registerJob(n1); !clean {
		t.Fatalf("expected first job clean=true")
	}
	n2, _ := ExtractNotify(json.RawMessage(`{"job_id":"prl-b","height":153499,"header":"00000020bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb00000000","clean_jobs":false}`))
	if clean := sess.registerJob(n2); !clean {
		t.Fatalf("expected height/prevHash change to force clean=true")
	}
	if _, stillActive := sess.jobs["prl-a"]; stillActive {
		t.Fatalf("expected old tip job prl-a to be invalidated locally")
	}
}

func TestServerMultiWorkerTrackingAndRigLANWarning(t *testing.T) {
	mp := startMockPool(t, 5*time.Millisecond, func(c net.Conn, mp *mockPool) {
		r := bufio.NewReader(c)
		for {
			line, err := ReadLineBounded(r, MaxFrameBytes)
			if err != nil {
				return
			}
			msg, _ := ParseMessage(line)
			if msg == nil {
				continue
			}
			switch msg.Method {
			case "mining.authorize":
				_, _ = fmt.Fprintf(c, `{"id":%s,"result":true,"error":null}`+"\n", msg.ID)
				_, _ = fmt.Fprintf(c, `{"id":null,"method":"mining.notify","params":{"job_id":"job1","difficulty":128,"height":155000,"clean_jobs":true}}`+"\n")
			case "mining.submit":
				_, _ = fmt.Fprintf(c, `{"id":%s,"result":true,"error":null}`+"\n", msg.ID)
			}
		}
	})

	proxyAddr, state, _ := startTestProxy(t, mp.ln.Addr().String(), "--mode", "server")
	dialAndSubmit := func(worker string) {
		conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
		if err != nil {
			t.Fatalf("dial %s: %v", worker, err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		r := bufio.NewReader(conn)
		_, _ = fmt.Fprintf(conn, `{"id":1,"method":"mining.authorize","params":["%s.%s","x"]}`+"\n", config.DefaultWallet, worker)
		_, _ = ReadLineBounded(r, MaxFrameBytes) // auth ok
		_, _ = ReadLineBounded(r, MaxFrameBytes) // notify
		_, _ = fmt.Fprintf(conn, `{"id":2,"method":"mining.submit","params":{"worker":"%s","job_id":"job1","plain_proof":"%s"}}`+"\n", worker, worker)
		_, _ = ReadLineBounded(r, MaxFrameBytes) // submit ok
	}

	dialAndSubmit("workerA")
	dialAndSubmit("workerB")

	snap := state.LiveSnapshot(time.Now().UTC())
	if snap.SetupMode != config.ModeServer || snap.WorkerCount != 2 || len(snap.Workers) != 2 {
		t.Fatalf("expected server mode with 2 independent workers, got mode=%s count=%d workers=%+v", snap.SetupMode, snap.WorkerCount, snap.Workers)
	}
	byWorker := map[string]audit.WorkerStats{}
	for _, w := range snap.Workers {
		byWorker[w.WorkerName] = w
	}
	if byWorker["workerA"].SharesAccepted != 1 || byWorker["workerB"].SharesAccepted != 1 {
		t.Fatalf("expected 1 accepted share per worker, got %+v", byWorker)
	}

	// Verify external LAN connection warning in rig mode.
	rigCfg, _ := config.Parse([]string{"--mode", "rig", "--no-watchdog", "--no-bzminer"})
	rigState := audit.NewState(rigCfg)
	if _, warn := rigState.OnSessionStartRemote("127.0.0.1:50001"); warn {
		t.Fatalf("loopback IP must not trigger external LAN warning")
	}
	if _, warn := rigState.OnSessionStartRemote("192.168.1.44:50002"); !warn {
		t.Fatalf("expected non-loopback LAN IP to trigger external LAN warning in rig mode")
	}
	rigSnap := rigState.LiveSnapshot(time.Now().UTC())
	if len(rigSnap.Warnings) == 0 || !strings.Contains(rigSnap.Warnings[0], "192.168.1.44") {
		t.Fatalf("expected external LAN IP in rig snapshot warnings, got %+v", rigSnap.Warnings)
	}
}

func TestMergeMiningAndAuthUserWalletValidation(t *testing.T) {
	mp := startMockPool(t, 0, func(c net.Conn, mp *mockPool) {
		r := bufio.NewReader(c)
		for {
			line, err := ReadLineBounded(r, MaxFrameBytes)
			if err != nil {
				return
			}
			msg, _ := ParseMessage(line)
			if msg == nil {
				continue
			}
			switch msg.Method {
			case "mining.authorize":
				mp.recordAuth(string(msg.Params))
				_, _ = fmt.Fprintf(c, `{"id":%s,"result":true,"error":null}`+"\n", msg.ID)
				_, _ = fmt.Fprintf(c, `{"id":null,"method":"mining.notify","params":{"job_id":"job1","difficulty":64,"height":155100,"clean_jobs":true}}`+"\n")
			case "mining.submit":
				_, _ = fmt.Fprintf(c, `{"id":%s,"result":true,"error":null}`+"\n", msg.ID)
			}
		}
	})

	cases := []struct {
		name      string
		extraArgs []string
		login     string
		wantAlert bool
	}{
		{
			name:      "luckypool_plus_nock",
			login:     config.DefaultWallet + "+AkVyF1BWSbtEEKSRQfWvQbkh42K4GZiWmKNoXadrQYeeZVGNwafpfJ1.r9700_1",
			wantAlert: false,
		},
		{
			name:      "pearlhash_at_nock",
			login:     config.DefaultWallet + "@NOCK=AkVyF1BWSbtEEKSRQfWvQbkh42K4GZiWmKNoXadrQYeeZVGNwafpfJ1.nrog",
			wantAlert: false,
		},
		{
			name:      "f2pool_auth_user",
			extraArgs: []string{"--auth-user", "nrgdigital"},
			login:     "nrgdigital.nrog",
			wantAlert: false,
		},
		{
			name:      "hijack_with_merge_suffix",
			login:     "prl1p000000000000000000000000000000000000000000000000000000rogue+AkVyF1BWSbtEEKSRQfWvQbkh42K4GZiWmKNoXadrQYeeZVGNwafpfJ1.worker1",
			wantAlert: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			proxyAddr, state, _ := startTestProxy(t, mp.ln.Addr().String(), tc.extraArgs...)
			conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			r := bufio.NewReader(conn)
			_, _ = fmt.Fprintf(conn, `{"id":1,"method":"mining.authorize","params":["%s","x"]}`+"\n", tc.login)
			_, _ = ReadLineBounded(r, MaxFrameBytes)
			_, _ = ReadLineBounded(r, MaxFrameBytes)
			_, _ = fmt.Fprintf(conn, `{"id":2,"method":"mining.submit","params":["%s","job1","00000001","65000001","deadbeef"]}`+"\n", tc.login)
			_, _ = ReadLineBounded(r, MaxFrameBytes)

			snap := state.LiveSnapshot(time.Now().UTC())
			if snap.Miner.ExpectedWallet != config.DefaultWallet {
				t.Fatalf("expected receipt wallet preserved as %s, got %s", config.DefaultWallet, snap.Miner.ExpectedWallet)
			}
			gotAlert := len(snap.Stratum.WalletSwitchAlerts) > 0
			if gotAlert != tc.wantAlert {
				t.Fatalf("wantAlert=%v gotAlert=%v alerts=%+v", tc.wantAlert, gotAlert, snap.Stratum.WalletSwitchAlerts)
			}
		})
	}
}
