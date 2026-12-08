package mcp

const (
	LiveAuditResourceURI = "ui://pearl-observer/live-audit.html"
	MCPAppMIMEType       = "text/html;profile=mcp-app"
)

// LiveAuditAppHTML is a zero-CDN monochrome + rose interactive MCP App (SEP-1865)
// rendering 3-way hashrate bars with statistical 95% Poisson verdict badges, Proxy Value Saved,
// an inline SVG RTT sparkline, an observed devfee stratum endpoints table, won pearls, and pearl.observer links.
const LiveAuditAppHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Pearl Pool Proxy · Audit Report</title>
<style>
  :root {
    color-scheme: dark;
    --bg: #000000;
    --panel: #09090b;
    --panel-alt: #111114;
    --line: #222226;
    --rose: #e5b8b8;
    --rose-mid: #c48484;
    --rose-deep: #6e4444;
    --ivory: #f5efef;
    --muted: #a0a0aa;
    --mono: ui-monospace, "Cascadia Mono", "IBM Plex Mono", Consolas, monospace;
    --sans: system-ui, -apple-system, "Segoe UI", Arial, sans-serif;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 14px;
    background: var(--bg);
    color: #fff;
    font: 13px/1.5 var(--sans);
  }
  .shell { display: grid; gap: 12px; max-width: 980px; margin: 0 auto; }
  .head {
    display: flex; align-items: center; justify-content: space-between;
    gap: 12px; flex-wrap: wrap; padding-bottom: 10px; border-bottom: 1px solid var(--line);
  }
  .brand { display: flex; align-items: center; gap: 10px; }
  .brand h1 { margin: 0; font-size: 16px; font-weight: 600; letter-spacing: -0.02em; color: var(--ivory); }
  .brand small { display: block; font: 11px var(--mono); color: var(--rose); letter-spacing: 0.08em; text-transform: uppercase; }
  .actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .pill {
    display: inline-flex; align-items: center; gap: 6px;
    padding: 4px 10px; border-radius: 20px; border: 1px solid #343439;
    background: var(--panel-alt); color: var(--ivory); text-decoration: none;
    font: 11px var(--mono); cursor: pointer;
  }
  .pill:hover { border-color: var(--rose); color: var(--rose); }
  .pill.rose { border-color: #603f42; background: #26171a; color: var(--rose); }
  .kpis { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 10px; }
  .card {
    background: var(--panel); border: 1px solid var(--line); border-radius: 5px;
    padding: 12px 14px; min-width: 0;
  }
  .klabel { font: 10px var(--mono); color: var(--muted); text-transform: uppercase; letter-spacing: 0.1em; }
  .kval { font: 20px var(--mono); color: var(--ivory); margin: 6px 0 4px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .ksub { font: 11px var(--mono); color: var(--muted); }
  .grid2 { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 12px; }
  .card h2 {
    margin: 0 0 10px; font: 11px var(--mono); text-transform: uppercase;
    letter-spacing: 0.09em; color: var(--rose);
    display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap;
  }
  .vbadge {
    display: inline-flex; align-items: center; gap: 5px;
    padding: 2px 9px; border-radius: 14px; border: 1px solid #343439;
    background: #141418; color: var(--ivory); font: 10px var(--mono);
    letter-spacing: 0.07em; text-transform: uppercase; white-space: nowrap; flex-shrink: 0;
  }
  .vbadge.ok { border-color: #603f42; background: #26171a; color: var(--rose); }
  .vbadge.pending { border-color: #343439; background: #141418; color: var(--muted); }
  .vbadge.warn { border-color: #8c4b4b; background: #311618; color: #f5efef; }
  .value-banner {
    display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap;
    background: linear-gradient(90deg, #130c0e, #09090b); border: 1px solid #3a2628;
    border-radius: 5px; padding: 10px 14px;
  }
  .value-banner strong { font: 14px var(--mono); color: var(--ivory); }
  .value-banner .ksub { margin-top: 2px; }
  .bar-row { display: grid; gap: 4px; margin-bottom: 10px; }
  .bar-meta { display: flex; justify-content: space-between; gap: 8px; font: 11px var(--mono); }
  .bar-track { height: 7px; background: #1c1c21; border-radius: 2px; overflow: hidden; }
  .bar-fill { height: 100%; background: linear-gradient(90deg, var(--rose-deep), var(--rose)); }
  .bar-fill.muted { background: #71717a; }
  .verdict-note {
    margin-top: 8px; padding: 8px 10px; border-radius: 4px;
    background: #0d0d11; border: 1px solid #1f1f25;
    font: 11.5px/1.45 var(--mono); color: var(--ivory);
  }
  .prog-wrap { margin-top: 6px; }
  .prog-track { height: 4px; background: #1c1c21; border-radius: 2px; overflow: hidden; margin-top: 4px; }
  .prog-fill { height: 100%; background: var(--rose); }
  .spark-wrap { width: 100%; height: 96px; background: #050507; border: 1px solid #1b1b20; border-radius: 4px; padding: 6px; }
  .spark-wrap svg { width: 100%; height: 100%; display: block; overflow: visible; }
  .timeline { display: flex; gap: 3px; align-items: stretch; height: 20px; margin: 8px 0 10px; }
  .slot { flex: 1; border-radius: 2px; background: #1d1d22; min-width: 4px; }
  .slot.bypass { background: var(--rose-mid); }
  .slot.clean { background: #2e2e36; }
  .scroll { overflow-x: auto; margin-top: 8px; }
  table { width: 100%; border-collapse: collapse; font: 11.5px var(--mono); text-align: left; white-space: nowrap; }
  th, td { padding: 7px 9px; border-top: 1px solid var(--line); }
  th { font-size: 10px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.08em; background: var(--panel-alt); border-top: 0; }
  .pearl-list { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 10px; }
  .muted-txt { color: var(--muted); font: 11px var(--mono); }
  @media (max-width: 680px) {
    .kpis { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .grid2 { grid-template-columns: 1fr; }
  }
</style>
</head>
<body>
<div class="shell" id="app">
  <div class="head">
    <div class="brand">
      <svg width="20" height="24" viewBox="0 0 17 24" aria-hidden="true">
        <path fill="#e5b8b8" d="M15 1 A11 11 0 0 0 15 23 Q10 12 15 1"/>
      </svg>
      <div>
        <h1>Pearl Pool Proxy · Audit Report</h1>
        <small id="subtitle">Waiting for audit telemetry…</small>
      </div>
    </div>
    <div class="actions">
      <span class="vbadge ok" id="modeBadge">RIG AUDIT</span>
      <button class="pill rose" id="refreshBtn" type="button">Refresh</button>
      <a class="pill" id="poolLink" target="_blank" rel="noopener noreferrer" href="https://pearl.observer/mining">Pool ↗</a>
      <a class="pill" id="walletLink" target="_blank" rel="noopener noreferrer" href="https://pearl.observer/">Wallet ↗</a>
      <a class="pill" id="benchLink" target="_blank" rel="noopener noreferrer" href="https://pearl.observer/benchmarks">Benchmarks ↗</a>
    </div>
  </div>

  <div class="kpis">
    <div class="card">
      <div class="klabel">Proxy Verified</div>
      <div class="kval" id="kProxy">—</div>
      <div class="ksub" id="kShares">0 accepted</div>
    </div>
    <div class="card">
      <div class="klabel">Miner Reported</div>
      <div class="kval" id="kMiner">—</div>
      <div class="ksub" id="kRatio">ratio —</div>
    </div>
    <div class="card">
      <div class="klabel">Pool Ack RTT</div>
      <div class="kval" id="kRtt">—</div>
      <div class="ksub" id="kRttRange">min — / max —</div>
    </div>
    <div class="card">
      <div class="klabel">DevFee Socket Time</div>
      <div class="kval" id="kBypass">—</div>
      <div class="ksub" id="kActive">active 0s · socket time</div>
    </div>
  </div>

  <div class="value-banner">
    <div>
      <div class="klabel">Proxy Value Saved</div>
      <strong id="kValueSaved">0 pool rejects prevented</strong>
      <div class="ksub" id="kValueDetail">0 stale · 0 duplicate shares dropped locally before hitting pool</div>
    </div>
    <span class="vbadge ok" id="autoReportBadge">AUTO-REPORT IDLE</span>
  </div>

  <div class="grid2">
    <div class="card">
      <h2>
        <span>3-Way Hashrate Reconciliation</span>
        <span class="vbadge pending" id="reconcileBadge">COLLECTING BASELINE</span>
      </h2>
      <div id="hashBars"></div>
      <div class="verdict-note" id="verdictBox">Collecting baseline sample window…</div>
      <div class="muted-txt" id="overheadNote" style="margin-top:6px">Local Stratum forwarding adds &lt;1 ms overhead and passes 100% of valid shares upstream.</div>
      <div class="prog-wrap" id="baselineWrap" style="display:none">
        <div class="bar-meta"><span id="baselineLabel">Baseline progress</span><span id="baselineEta">—</span></div>
        <div class="prog-track"><div class="prog-fill" id="baselineFill" style="width:0%"></div></div>
      </div>
      <div class="muted-txt" id="minerMeta" style="margin-top:8px">Binary SHA-256: pending</div>
    </div>

    <div class="card">
      <h2>
        <span>Ack RTT Sparkline (1m buckets)</span>
        <span class="vbadge pending" id="rttSamples">0 acks</span>
      </h2>
      <div class="spark-wrap" id="rttSpark"></div>
      <div class="muted-txt" id="staleSummary" style="margin-top:8px">Local drops: 0 stale · 0 dup</div>
    </div>
  </div>

  <div class="card">
    <h2>
      <span>DevFee Socket Time Watchdog (not hashrate)</span>
      <span class="vbadge ok" id="bypassVerdict">PRELIMINARY HOURLY SLICE</span>
    </h2>
    <div class="verdict-note" id="devfeeNote" style="margin-top:0;margin-bottom:8px">Measured in socket time (not hashrate).</div>
    <div class="timeline" id="bypassTimeline"></div>
    <div class="scroll">
      <table>
        <thead>
          <tr><th>Remote Endpoint</th><th>Observed Duration</th><th>% Active</th><th>Classification</th><th>Hits</th></tr>
        </thead>
        <tbody id="destTableBody">
          <tr><td colspan="5" class="muted-txt">No external devfee bypass sockets observed.</td></tr>
        </tbody>
      </table>
    </div>
    <div class="pearl-list" id="pearlsList"></div>
  </div>

  <div class="card" id="gpuCard" style="display:none">
    <h2>
      <span>Share-Calibrated Per-GPU Telemetry</span>
      <span class="vbadge ok" id="gpuCountBadge">0 GPUs</span>
    </h2>
    <div class="scroll">
      <table>
        <thead>
          <tr><th>GPU Model</th><th>Rig</th><th>Miner Reported</th><th>Share-Calibrated</th><th>Power</th><th>Efficiency</th></tr>
        </thead>
        <tbody id="gpuTableBody"></tbody>
      </table>
    </div>
  </div>
</div>

<script>
(function () {
  let reqId = 1;
  let hostOpenLinks = false;
  function post(msg) {
    if (window.parent && window.parent !== window) {
      window.parent.postMessage(msg, "*");
    }
  }
  function notifySize() {
    const h = Math.min(880, Math.ceil(document.documentElement.scrollHeight + 4));
    post({ jsonrpc: "2.0", method: "ui/notifications/size-changed", params: { width: document.documentElement.clientWidth, height: h } });
  }
  function openHref(url) {
    if (!url) return;
    if (hostOpenLinks) {
      post({ jsonrpc: "2.0", id: ++reqId, method: "ui/open-link", params: { url } });
    } else {
      window.open(url, "_blank", "noopener,noreferrer");
    }
  }
  document.addEventListener("click", (e) => {
    const a = e.target && e.target.closest ? e.target.closest("a[href]") : null;
    if (a && hostOpenLinks) {
      e.preventDefault();
      openHref(a.getAttribute("href"));
    }
  });
  function fmtHS(v) {
    if (v == null || !isFinite(v) || v <= 0) return "—";
    const u = ["H/s", "kH/s", "MH/s", "GH/s", "TH/s", "PH/s", "EH/s"];
    const i = Math.min(u.length - 1, Math.max(0, Math.floor(Math.log10(v) / 3)));
    return (v / Math.pow(1000, i)).toFixed(2) + " " + u[i];
  }
  function fmtDur(s) {
    s = Math.max(0, Math.floor(s || 0));
    if (s < 60) return s + "s";
    if (s < 3600) return Math.floor(s / 60) + "m " + (s % 60) + "s";
    return Math.floor(s / 3600) + "h " + Math.floor((s % 3600) / 60) + "m";
  }
  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
  }
  function render(d) {
    if (!d || typeof d !== "object") return;
    const pool = d.pool || {}, miner = d.miner || {}, st = d.stratum || {}, hr = d.hashrate_reconciliation || {}, wd = d.devfee_watchdog || {}, links = d.links || {};
    const verdict = d.verdict || {}, saved = d.proxy_value_saved || {}, ar = d.auto_report || {};

    const mode = d.setup_mode === "server" ? "server" : "rig";
    const wCount = Number(d.worker_count || (Array.isArray(d.workers) ? d.workers.length : 0));
    const modeBadge = document.getElementById("modeBadge");
    if (modeBadge) {
      modeBadge.textContent = mode === "server" ? ("SERVER AUDIT · " + wCount + " worker(s)") : "RIG AUDIT";
    }
    document.getElementById("subtitle").textContent = (pool.host || "pool") + " · " + (miner.software_name || "miner") + " " + (miner.software_version || "") + (d.preview_mode ? " · EARLY PREVIEW" : "");
    if (links.pool_url || links.pool_mining_url) document.getElementById("poolLink").href = links.pool_url || links.pool_mining_url;
    if (links.wallet_url) document.getElementById("walletLink").href = links.wallet_url;
    if (links.benchmarks_url) document.getElementById("benchLink").href = links.benchmarks_url;

    document.getElementById("kProxy").textContent = fmtHS(hr.proxy_verified_hs);
    document.getElementById("kShares").textContent = (st.shares_accepted || 0) + " acc / " + (st.shares_rejected_by_pool || 0) + " pool rej";
    document.getElementById("kMiner").textContent = fmtHS(hr.miner_reported_hs);
    document.getElementById("kRatio").textContent = hr.miner_vs_proxy_ratio != null ? ("ratio " + Number(hr.miner_vs_proxy_ratio).toFixed(3) + "x") : "API idle";

    const rtt = st.ack_rtt_ms || {};
    document.getElementById("kRtt").textContent = rtt.samples ? (Number(rtt.avg).toFixed(1) + " ms") : "—";
    document.getElementById("kRttRange").textContent = rtt.samples ? ("min " + Number(rtt.min).toFixed(1) + " / max " + Number(rtt.max).toFixed(1) + " ms") : "no shares yet";
    document.getElementById("kBypass").textContent = Number(wd.bypass_pct || 0).toFixed(2) + "%";
    document.getElementById("kActive").textContent = "socket time · active " + fmtDur(d.active_mining_sec) + " · adv " + (miner.advertised_devfee_pct ?? 1) + "%";

    const totalSaved = saved.total_rejects_prevented ?? ((st.shares_dropped_stale_local || 0) + (st.shares_dropped_duplicate_local || 0));
    const stales = saved.stales_dropped_local ?? (st.shares_dropped_stale_local || 0);
    const dups = saved.duplicates_dropped_local ?? (st.shares_dropped_duplicate_local || 0);
    const savedPct = saved.prevented_pct_of_submits != null ? (" (" + Number(saved.prevented_pct_of_submits).toFixed(2) + "% of submits)") : "";
    document.getElementById("kValueSaved").textContent = totalSaved + " pool reject(s) prevented" + savedPct;
    document.getElementById("kValueDetail").textContent = stales + " stale · " + dups + " duplicate shares dropped locally before hitting pool";

    const arBadge = document.getElementById("autoReportBadge");
    if (ar.enabled) {
      arBadge.textContent = ar.checkpoints_submitted > 0 ? ("AUTO-REPORTED (" + ar.checkpoints_submitted + ")") : "AUTO-REPORT ARMED";
      arBadge.className = "vbadge ok";
    } else {
      arBadge.textContent = "AUTO-REPORT OFF";
      arBadge.className = "vbadge pending";
    }

    const rBadge = document.getElementById("reconcileBadge");
    if (verdict.accuracy_status === "normal_within_luck") {
      rBadge.textContent = verdict.stage === "high_confidence" ? "WITHIN LUCK RANGE · HIGH CONF" : "WITHIN LUCK RANGE";
      rBadge.className = "vbadge ok";
    } else if (verdict.accuracy_status === "investigate_gap") {
      rBadge.textContent = "GAP DETECTED";
      rBadge.className = "vbadge warn";
    } else {
      rBadge.textContent = "COLLECTING BASELINE";
      rBadge.className = "vbadge pending";
    }

    const vals = [
      { label: "Proxy Verified", win: hr.proxy_window_label || "session cumulative", val: hr.proxy_verified_hs || 0, cls: "" },
      { label: "Miner Reported", win: hr.miner_window_label || "live GPU avg", val: hr.miner_reported_hs || 0, cls: "muted" },
      { label: "Pool Reported", win: hr.pool_window_label || "unavailable", val: hr.pool_reported_hs || 0, cls: "muted" }
    ];
    const maxV = Math.max(1, ...vals.map((x) => x.val));
    document.getElementById("hashBars").innerHTML = vals.map((x) => {
      const pct = x.val > 0 ? Math.max(2, Math.min(100, (x.val / maxV) * 100)) : 0;
      return '<div class="bar-row"><div class="bar-meta"><span>' + esc(x.label) + ' <span class="muted-txt">(' + esc(x.win) + ')</span></span><span>' + esc(fmtHS(x.val)) + '</span></div><div class="bar-track"><div class="bar-fill ' + x.cls + '" style="width:' + pct.toFixed(1) + '%"></div></div></div>';
    }).join("");

    const ciLine = verdict.proxy_ci_high_hs > 0 ? ("95% Poisson CI: " + fmtHS(verdict.proxy_ci_low_hs) + " – " + fmtHS(verdict.proxy_ci_high_hs)) : "";
    document.getElementById("verdictBox").textContent = (verdict.explanation || "Collecting baseline…") + (ciLine ? (" [" + ciLine + "]") : "");
    if (hr.proxy_overhead_note) document.getElementById("overheadNote").textContent = hr.proxy_overhead_note;

    const baseWrap = document.getElementById("baselineWrap");
    if (verdict.baseline_ready === false) {
      baseWrap.style.display = "block";
      const pct = Math.max(0, Math.min(100, Number(verdict.progress_pct || 0)));
      document.getElementById("baselineLabel").textContent = "Baseline progress (" + pct.toFixed(1) + "%)";
      document.getElementById("baselineEta").textContent = verdict.estimated_remaining_sec > 0 ? ("~" + fmtDur(verdict.estimated_remaining_sec) + " remaining") : "waiting for shares";
      document.getElementById("baselineFill").style.width = pct.toFixed(1) + "%";
    } else {
      baseWrap.style.display = "none";
    }

    const shaShort = miner.binary_sha256 ? miner.binary_sha256.slice(0, 12) + "…" : "pending";
    document.getElementById("minerMeta").textContent = "Wallet alerts: " + ((st.wallet_switch_alerts || []).length) + " · Binary SHA-256: " + shaShort;

    const ts = Array.isArray(d.timeseries) ? d.timeseries : [];
    const rttPts = ts.filter((p) => p.avg_rtt_ms != null && p.avg_rtt_ms > 0);
    document.getElementById("rttSamples").textContent = (rtt.samples || 0) + " acks";
    if (rttPts.length >= 2) {
      const lows = Math.min(...rttPts.map((p) => p.avg_rtt_ms));
      const highs = Math.max(...rttPts.map((p) => p.avg_rtt_ms));
      const span = Math.max(1, highs - lows);
      const pts = rttPts.map((p, i) => ((300 * i) / (rttPts.length - 1)).toFixed(1) + "," + (76 - (64 * (p.avg_rtt_ms - lows)) / span).toFixed(1)).join(" ");
      document.getElementById("rttSpark").innerHTML = '<svg viewBox="0 0 300 84" preserveAspectRatio="none"><path d="M0 42H300" stroke="#222226" stroke-dasharray="3 5"/><polyline fill="none" stroke="#e5b8b8" stroke-width="2" vector-effect="non-scaling-stroke" points="' + pts + '"/></svg>';
    } else if (rttPts.length === 1) {
      document.getElementById("rttSpark").innerHTML = '<svg viewBox="0 0 300 84"><line x1="0" y1="42" x2="300" y2="42" stroke="#c48484" stroke-width="2"/><circle cx="150" cy="42" r="4" fill="#f5efef"/></svg>';
    } else {
      document.getElementById("rttSpark").innerHTML = '<div class="muted-txt" style="padding:28px 8px;text-align:center">Collecting 1-minute RTT buckets…</div>';
    }
    document.getElementById("staleSummary").textContent = "Local drops: " + stales + " stale · " + dups + " dup · jobs " + (st.notify_jobs_total || 0) + " (" + (st.clean_jobs_total || 0) + " clean)";

    const bypassEvents = wd.bypass_events_count || 0;
    const bBadge = document.getElementById("bypassVerdict");
    if (wd.devfee_status === "preliminary_hourly_slice") {
      bBadge.textContent = "PRELIMINARY HOURLY SLICE (<60M)";
      bBadge.className = "vbadge pending";
    } else if (wd.devfee_status === "elevated_investigate") {
      bBadge.textContent = "ELEVATED BYPASS (" + fmtDur(wd.bypass_duration_sec || 0) + ")";
      bBadge.className = "vbadge warn";
    } else if (wd.devfee_status === "normal_amortized") {
      bBadge.textContent = "AMORTIZED NORMAL (" + fmtDur(wd.bypass_duration_sec || 0) + ")";
      bBadge.className = "vbadge ok";
    } else if (bypassEvents > 0) {
      bBadge.textContent = bypassEvents + " slice(s) · " + fmtDur(wd.bypass_duration_sec || 0);
      bBadge.className = "vbadge ok";
    } else {
      bBadge.textContent = "Clean · 0 bypasses";
      bBadge.className = "vbadge ok";
    }
    if (wd.devfee_note) document.getElementById("devfeeNote").textContent = wd.devfee_note;
    const slots = ts.length ? ts.slice(-30) : [{ bypass_active: bypassEvents > 0 }];
    document.getElementById("bypassTimeline").innerHTML = slots.map((p) => '<div class="slot ' + (p.bypass_active ? "bypass" : "clean") + '" title="' + (p.bypass_active ? "Bypass active" : "Clean") + '"></div>').join("");

    const dests = Array.isArray(d.devfee_destinations) && d.devfee_destinations.length
      ? d.devfee_destinations
      : (Array.isArray(wd.destinations) ? wd.destinations : []);
    const tbody = document.getElementById("destTableBody");
    if (dests.length) {
      tbody.innerHTML = dests.map((x) => {
        const cls = x.classification === "known_devfee" ? "ok" : "warn";
        const label = x.classification === "known_devfee" ? "Verified DevFee" : "Unverified External";
        const pct = x.pct_of_active != null ? Number(x.pct_of_active).toFixed(2) + "%" : "—";
        return '<tr><td>' + esc(x.remote_addr) + '</td><td>' + esc(fmtDur(x.observed_sec)) + '</td><td>' + esc(pct) + '</td><td><span class="vbadge ' + cls + '">' + esc(label) + '</span></td><td>' + esc(x.hits ?? "—") + '</td></tr>';
      }).join("");
    } else {
      tbody.innerHTML = '<tr><td colspan="5" class="muted-txt">No external devfee bypass sockets observed.</td></tr>';
    }

    const won = Array.isArray(d.pearls_won) ? d.pearls_won : [];
    document.getElementById("pearlsList").innerHTML = won.length
      ? won.map((p) => '<a class="pill rose" target="_blank" rel="noopener noreferrer" href="' + esc(p.pearl_url) + '">Pearl #' + esc(p.height) + ' won ↗</a>').join("")
      : '<span class="muted-txt">Pearls won this session: 0</span>';

    const gpus = Array.isArray(d.gpus) ? d.gpus : [];
    const gpuCard = document.getElementById("gpuCard");
    if (gpuCard) {
      if (gpus.length) {
        gpuCard.style.display = "block";
        document.getElementById("gpuCountBadge").textContent = gpus.length + (gpus.length === 1 ? " GPU" : " GPUs");
        document.getElementById("gpuTableBody").innerHTML = gpus.map((g) => {
          const pw = g.power_w != null && g.power_w > 0 ? (Number(g.power_w).toFixed(1) + " W") : "—";
          const eff = g.efficiency_th_per_w != null && g.efficiency_th_per_w > 0 ? (Number(g.efficiency_th_per_w).toFixed(3) + " TH/W") : "—";
          const rawBadge = g.raw_device_name && g.raw_device_name !== g.gpu_name && /^(?:gfx[0-9a-f]+|(?:0x)?[0-9a-f]{4}:[0-9a-f]{4}|0x[0-9a-f]{4})$/i.test(String(g.raw_device_name))
            ? ' <code style="font-size:10px;opacity:0.75">' + esc(g.raw_device_name) + '</code>'
            : "";
          return '<tr><td>' + esc(g.gpu_name) + rawBadge + '</td><td>' + esc(g.rig_id || "local") + '</td><td>' + esc(fmtHS(g.reported_hs)) + '</td><td>' + esc(fmtHS(g.calibrated_hs)) + '</td><td>' + esc(pw) + '</td><td>' + esc(eff) + '</td></tr>';
        }).join("");
      } else {
        gpuCard.style.display = "none";
      }
    }
    requestAnimationFrame(notifySize);
  }

  window.addEventListener("message", (event) => {
    const m = event.data;
    if (!m || typeof m !== "object" || m.jsonrpc !== "2.0") return;
    if (m.id === 1 && m.result) {
      hostOpenLinks = !!(m.result.hostCapabilities && m.result.hostCapabilities.openLinks);
      post({ jsonrpc: "2.0", method: "ui/notifications/initialized" });
      notifySize();
      return;
    }
    if (m.method === "ping" && m.id != null) {
      post({ jsonrpc: "2.0", id: m.id, result: {} });
      return;
    }
    if (m.method === "ui/notifications/tool-result" && m.params) {
      const sc = m.params.structuredContent;
      if (sc) { render(sc); return; }
      const txt = m.params.content && m.params.content[0] && m.params.content[0].text;
      if (txt) { try { render(JSON.parse(txt)); } catch (_) {} }
      return;
    }
    if (m.result && m.result.structuredContent) {
      render(m.result.structuredContent);
    }
  });

  document.getElementById("refreshBtn").addEventListener("click", () => {
    post({ jsonrpc: "2.0", id: ++reqId, method: "tools/call", params: { name: "get_audit_report", arguments: { force_preview: true } } });
  });

  post({
    jsonrpc: "2.0",
    id: 1,
    method: "ui/initialize",
    params: { appInfo: { name: "pearl-observer-live-audit", version: "1.3.1" }, appCapabilities: {}, protocolVersion: "2026-01-26" }
  });
})();
</script>
</body>
</html>`
