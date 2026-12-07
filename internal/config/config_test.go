package config

import "testing"

func TestPoolSlugCanonicalHostNormalization(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"us.pool.peryn.ai", "peryn"},
		{"stratum+ssl://us.pool.peryn.ai:3443", "peryn"},
		{"prl.gpupool.org", "gpupool"},
		{"prl.gpupool.org:3336", "gpupool"},
		{"gpupool.org Solo", "gpupool-solo"},
		{"eu.kryptex.network", "kryptex"},
		{"pool.kryptex.com:7777", "kryptex"},
		{"de.pearl.herominers.com", "herominers"},
		{"prl.luckypool.io", "luckypool"},
		{"stratum.pearlhash.xyz", "pearlhash"},
		{"Pearl Fortune", "pearl-fortune"},
		{"prl.f2pool.com", "f2pool"},
		{"eu.jetskipool.ai", "jetskipool"},
		{"skypool.org", "skypool"},
		{"alphapool.tech", "alphapool"},
		{"rabidmining.com", "rabid-mining"},
		{"grandpool.org", "grand-pool"},
		{"stratum.us.examplepool.xyz:3333", "examplepool"},
	}

	for _, tc := range cases {
		if got := PoolSlug(tc.in); got != tc.want {
			t.Errorf("PoolSlug(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestModeAutoDetectionAndRigAgentFlags(t *testing.T) {
	// 1. Omitted miner API/bin defaults to server mode on 0.0.0.0:3333 / 0.0.0.0:3334 with local watchdog/bzminer disabled.
	srvCfg, err := Parse(nil)
	if err != nil {
		t.Fatalf("Parse(): %v", err)
	}
	if srvCfg.Mode != ModeServer || srvCfg.ListenAddr != DefaultServerListen || srvCfg.APIListenAddr != DefaultServerAPIListen {
		t.Fatalf("unexpected default server cfg: mode=%s listen=%s api=%s", srvCfg.Mode, srvCfg.ListenAddr, srvCfg.APIListenAddr)
	}
	if !srvCfg.DisableWatchdog || !srvCfg.DisableBzMiner {
		t.Fatalf("expected watchdog & bzminer disabled by default in server mode")
	}

	// 2. Providing --bzminer-url auto-selects rig mode on 127.0.0.1:3333 / 127.0.0.1:3334 with local watchdog enabled.
	rigCfg, err := Parse([]string{"--bzminer-url", "http://127.0.0.1:4014"})
	if err != nil {
		t.Fatalf("Parse(--bzminer-url): %v", err)
	}
	if rigCfg.Mode != ModeRig || rigCfg.ListenAddr != DefaultRigListen || rigCfg.APIListenAddr != DefaultRigAPIListen {
		t.Fatalf("unexpected auto-detected rig cfg: mode=%s listen=%s api=%s", rigCfg.Mode, rigCfg.ListenAddr, rigCfg.APIListenAddr)
	}
	if rigCfg.DisableWatchdog || rigCfg.DisableBzMiner {
		t.Fatalf("expected watchdog & bzminer active in rig mode")
	}

	// 3. Explicit --listen 0.0.0.0:3333 with --bzminer-url auto-selects server mode (non-loopback listen).
	nonLoopCfg, err := Parse([]string{"--listen", "0.0.0.0:3333", "--bzminer-url", "http://127.0.0.1:4014"})
	if err != nil {
		t.Fatalf("Parse non-loopback: %v", err)
	}
	if nonLoopCfg.Mode != ModeServer {
		t.Fatalf("expected server mode when binding 0.0.0.0:3333, got %s", nonLoopCfg.Mode)
	}

	// 4. Repeatable --rig flags select server mode cleanly.
	farmCfg, err := Parse([]string{"--rig", "Rig01=http://192.168.1.50:4014", "--rig", "rig02=http://192.168.1.51:4014/"})
	if err != nil {
		t.Fatalf("Parse --rig: %v", err)
	}
	if farmCfg.Mode != ModeServer || len(farmCfg.RigEndpoints) != 2 || farmCfg.RigEndpoints["rig01"] != "http://192.168.1.50:4014" || farmCfg.RigEndpoints["rig02"] != "http://192.168.1.51:4014" {
		t.Fatalf("unexpected --rig cfg: mode=%s rigs=%+v", farmCfg.Mode, farmCfg.RigEndpoints)
	}

	// 5. Explicit --mode rig with --listen 0.0.0.0:3333 honors explicit mode override.
	expRig, err := Parse([]string{"--mode", "rig", "--listen", "0.0.0.0:3333"})
	if err != nil {
		t.Fatalf("Parse explicit --mode rig: %v", err)
	}
	if expRig.Mode != ModeRig || !expRig.ModeExplicit {
		t.Fatalf("expected explicit rig mode, got mode=%s explicit=%v", expRig.Mode, expRig.ModeExplicit)
	}

	// 6. --agent requires --proxy-url and sets worker prefix.
	if _, err := Parse([]string{"--agent"}); err == nil {
		t.Fatalf("expected error when --agent omits --proxy-url")
	}
	agentCfg, err := Parse([]string{"--agent", "--proxy-url", "http://192.168.1.10:3334/", "--worker-prefix", "RigAlpha"})
	if err != nil {
		t.Fatalf("Parse --agent: %v", err)
	}
	if !agentCfg.AgentMode || agentCfg.ProxyURL != "http://192.168.1.10:3334" || agentCfg.WorkerPrefix != "rigalpha" {
		t.Fatalf("unexpected --agent cfg: %+v", agentCfg)
	}
}
