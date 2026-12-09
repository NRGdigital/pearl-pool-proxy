#!/usr/bin/env python3
"""
Pearl Observer Multi-Pool & Multi-Miner 3-Node Audit Orchestrator

Coordinates 3 independent GPU nodes:
  - Node 1 (NROG):         Windows 11 laptop, RTX 5060 Laptop GPU
  - Node 2 (r9700-pearl1): Ubuntu ROCm 7.2 server (r9700), R9700 PCI 43:00.0 (renderD128)
  - Node 3 (r9700-pearl2): Ubuntu ROCm 7.2 server (r9700), R9700 PCI 03:00.0 (renderD129)

All NROG windows run minimized/headless (CREATE_NO_WINDOW). Both R9700 production
GPUpool containers are paused cleanly before testing and always restored on exit or
via --rollback.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import json
import os
import pathlib
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
from typing import Any


PEARL_WALLET = "prl1p708uug0ymk6ec5j6sfyplafmlyq35c8aey07ju8qaxvnhx9lcj9q0jwz0l"
NOCK_WALLET = "AkVyF1BWSbtEEKSRQfWvQbkh42K4GZiWmKNoXadrQYeeZVGNwafpfJ1"
F2POOL_ACCOUNT = "nrgdigital"

NROG_ROOT = pathlib.Path(r"C:\Users\ngall\pearl-audit")
NROG_MINERS = NROG_ROOT / "miners"
NROG_RECEIPTS = NROG_ROOT / "receipts"
NROG_LOGS = NROG_ROOT / "logs"
NROG_PROXY_EXE = pathlib.Path(r"C:\Users\ngall\Documents\dev\Pearl-Pool-Proxy\pearl-pool-proxy.exe")

R9700_HOST = "r9700"
R9700_ROOT = "/home/nrg/pearl-audit"
R9700_PROXY_BIN = f"{R9700_ROOT}/bin/pearl-pool-proxy"
R9700_PROD_CONTAINERS = ["gpupool-r9700-pearl-pilot", "gpupool-r9700-pearl2-pilot"]

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


@dataclasses.dataclass(frozen=True)
class PoolConfig:
    slug: str
    name: str
    upstream: str
    fee_pct: float
    auth_user: str = ""
    merge_style: str = "none"  # "none" | "plus_nock" | "at_nock"


POOLS: dict[str, PoolConfig] = {
    "pearlhash": PoolConfig(
        slug="pearlhash",
        name="PearlHash",
        upstream="stratum+tcp://pool.pearlhash.xyz:9000",
        fee_pct=1.0,
        merge_style="at_nock",
    ),
    "pearl-fortune": PoolConfig(
        slug="pearl-fortune",
        name="Pearl Fortune",
        upstream="stratum+tcp://us.pearlfortune.org:8888",
        fee_pct=1.0,
    ),
    "luckypool": PoolConfig(
        slug="luckypool",
        name="LuckyPool",
        upstream="stratum+tcp://pearl-us-west.luckypool.io:3360",
        fee_pct=1.0,
        merge_style="plus_nock",
    ),
    "f2pool": PoolConfig(
        slug="f2pool",
        name="F2Pool",
        upstream="stratum+tcp://pearl.f2pool.com:5500",
        fee_pct=1.0,
        auth_user=F2POOL_ACCOUNT,
    ),
    "herominers": PoolConfig(
        slug="herominers",
        name="HeroMiners",
        upstream="stratum+tcp://us.pearl.herominers.com:1200",
        fee_pct=1.0,
    ),
    "gpupool": PoolConfig(
        slug="gpupool",
        name="GPUPool",
        upstream="stratum+tcp://prl.gpupool.org:3336",
        fee_pct=1.0,
    ),
    "kryptex": PoolConfig(
        slug="kryptex",
        name="Kryptex",
        upstream="stratum+tcp://prl.kryptex.network:7048",
        fee_pct=1.0,
    ),
}


@dataclasses.dataclass(frozen=True)
class MinerSpec:
    key: str
    label: str
    devfee_pct: float
    proc_name: str
    win_exe: pathlib.Path | None = None
    linux_bin: str | None = None
    docker_image: str | None = None
    is_bzminer: bool = False


MINERS: dict[str, MinerSpec] = {
    "onezero-1.8.7": MinerSpec(
        key="onezero-1.8.7",
        label="OneZeroMiner v1.8.7",
        devfee_pct=2.0,
        proc_name="onezerominer",
        win_exe=NROG_MINERS / "onezerominer-1.8.7" / "onezerominer-win64-1.8.7" / "onezerominer.exe",
    ),
    "peak-2.22.4": MinerSpec(
        key="peak-2.22.4",
        label="PeakMiner v2.22.4rc1",
        devfee_pct=1.0,
        proc_name="peakminer",
        win_exe=NROG_MINERS / "peakminer-2.22.3" / "peakminer.exe",
    ),
    "forge-2.1.4": MinerSpec(
        key="forge-2.1.4",
        label="ForgeMiner v2.1.4",
        devfee_pct=1.0,
        proc_name="forge",
        win_exe=NROG_MINERS / "forgeminer-2.1.4" / "ForgeMiner-2.1.4-windows" / "forge.exe",
    ),
    "tw-3.6.0": MinerSpec(
        key="tw-3.6.0",
        label="tw-pearl-miner v3.6.0",
        devfee_pct=1.0,
        proc_name="pearl-gpu-miner",
        win_exe=NROG_MINERS / "tw-pearl-miner-3.6.0" / "pearl-gpu-miner.exe",
    ),
    "six-0.1.6": MinerSpec(
        key="six-0.1.6",
        label="six-pearl-miner v0.1.6",
        devfee_pct=1.0,
        proc_name="six-pearl-miner",
        win_exe=NROG_MINERS / "six-pearl-miner" / "six-pearl-miner.exe",
    ),
    "bz-100.82": MinerSpec(
        key="bz-100.82",
        label="BzMiner v100.82",
        devfee_pct=1.0,
        proc_name="bzminer",
        linux_bin=f"{R9700_ROOT}/bins/bzminer-100.82",
        docker_image="gpupool-pearl-bz:v100.82-rocm7.2",
        is_bzminer=True,
    ),
    "bz-100.93": MinerSpec(
        key="bz-100.93",
        label="BzMiner v100.93",
        devfee_pct=1.0,
        proc_name="bzminer",
        win_exe=NROG_MINERS / "bzminer-100.93" / "bzminer_v100.93_windows" / "bzminer.exe",
        linux_bin=f"{R9700_ROOT}/bins/bzminer-100.93",
        docker_image="pearl-audit-bz:v100.93-rocm7.2",
        is_bzminer=True,
    ),
    "srb-3.8.9": MinerSpec(
        key="srb-3.8.9",
        label="SRBMiner-Multi 3.8.9",
        devfee_pct=0.85,
        proc_name="SRBMiner-MULTI",
        linux_bin=f"{R9700_ROOT}/bins/srbminer-3.8.9",
        docker_image="pearl-audit-srb:3.8.9-rocm7.2",
    ),
    "srb-3.9.3": MinerSpec(
        key="srb-3.9.3",
        label="SRBMiner-Multi 3.9.3",
        devfee_pct=0.85,
        proc_name="SRBMiner-MULTI",
        win_exe=NROG_MINERS / "srbminer-3.9.3" / "SRBMiner-Multi-3-9-3" / "SRBMiner-MULTI.exe",
        linux_bin=f"{R9700_ROOT}/bins/srbminer-3.9.3",
        docker_image="pearl-audit-srb:3.9.3-rocm7.2",
    ),
    "dyno-0.1.13": MinerSpec(
        key="dyno-0.1.13",
        label="DynoHash v0.1.13",
        devfee_pct=2.0,
        proc_name="dynohash",
        win_exe=NROG_MINERS / "dynohash-0.1.13" / "dynohash-0.1.13-windows-x64" / "dynohash.exe",
        linux_bin=f"{R9700_ROOT}/bins/dynohash-0.1.13",
        docker_image="pearl-audit-dyno:v0.1.13-rocm7.2",
    ),
}


@dataclasses.dataclass(frozen=True)
class NodeDef:
    node_id: str
    host_kind: str  # "windows" | "r9700"
    worker_name: str
    stratum_port: int
    api_port: int
    bz_port: int
    alt_api_port: int
    pci_addr: str = ""
    bz_device: str = ""
    render_dev: str = ""
    container_name: str = ""


NODES: dict[str, NodeDef] = {
    "nrog": NodeDef(
        node_id="nrog",
        host_kind="windows",
        worker_name="nrog",
        stratum_port=3333,
        api_port=3334,
        bz_port=4014,
        alt_api_port=13200,
    ),
    "r9700-1": NodeDef(
        node_id="r9700-1",
        host_kind="r9700",
        worker_name="r9700-pearl1",
        stratum_port=3333,
        api_port=3334,
        bz_port=4014,
        alt_api_port=21550,
        pci_addr="0000:43:00.0",
        bz_device="43:0",
        render_dev="/dev/dri/renderD128",
        container_name="pearl-audit-gpu1",
    ),
    "r9700-2": NodeDef(
        node_id="r9700-2",
        host_kind="r9700",
        worker_name="r9700-pearl2",
        stratum_port=3335,
        api_port=3336,
        bz_port=4015,
        alt_api_port=21551,
        pci_addr="0000:03:00.0",
        bz_device="03:0",
        render_dev="/dev/dri/renderD129",
        container_name="pearl-audit-gpu2",
    ),
}


@dataclasses.dataclass(frozen=True)
class WaveDef:
    wave: int
    pool_slug: str
    assignments: dict[str, str]  # node_id -> miner_key
    minutes_override: int | None = None


WAVES: list[WaveDef] = [
    WaveDef(1,  "herominers",    {"nrog": "onezero-1.8.7", "r9700-1": "bz-100.82",   "r9700-2": "srb-3.8.9"}),
    WaveDef(2,  "pearl-fortune", {"nrog": "peak-2.22.4",   "r9700-1": "srb-3.8.9",   "r9700-2": "dyno-0.1.13"}),
    WaveDef(3,  "luckypool",     {"nrog": "forge-2.1.4",   "r9700-1": "dyno-0.1.13", "r9700-2": "bz-100.82"}),
    WaveDef(4,  "f2pool",        {"nrog": "tw-3.6.0",      "r9700-1": "bz-100.82",   "r9700-2": "srb-3.8.9"}),
    WaveDef(5,  "herominers",    {"nrog": "forge-2.1.4",   "r9700-1": "srb-3.9.3",   "r9700-2": "dyno-0.1.13"}),
    WaveDef(6,  "pearl-fortune", {"nrog": "bz-100.93",     "r9700-1": "bz-100.93",   "r9700-2": "srb-3.9.3"}),
    WaveDef(7,  "luckypool",     {"nrog": "srb-3.9.3",     "r9700-1": "srb-3.9.3",   "r9700-2": "bz-100.93"}),
    WaveDef(8,  "f2pool",        {"nrog": "dyno-0.1.13",   "r9700-1": "bz-100.93",   "r9700-2": "srb-3.9.3"}),
    WaveDef(9,  "herominers",    {"nrog": "bz-100.93",     "r9700-1": "bz-100.93",   "r9700-2": "srb-3.9.3"}),
    WaveDef(10, "gpupool",       {"nrog": "onezero-1.8.7", "r9700-1": "bz-100.82",   "r9700-2": "srb-3.8.9"},   minutes_override=30),
    WaveDef(11, "gpupool",       {"nrog": "peak-2.22.4",   "r9700-1": "srb-3.8.9",   "r9700-2": "dyno-0.1.13"}, minutes_override=30),
    WaveDef(12, "gpupool",       {"nrog": "forge-2.1.4",   "r9700-1": "dyno-0.1.13", "r9700-2": "bz-100.82"},   minutes_override=30),
    WaveDef(13, "gpupool",       {"nrog": "tw-3.6.0",      "r9700-1": "bz-100.93",   "r9700-2": "srb-3.9.3"},   minutes_override=30),
    WaveDef(14, "gpupool",       {"nrog": "bz-100.93",     "r9700-1": "srb-3.9.3",   "r9700-2": "bz-100.93"},   minutes_override=30),
    WaveDef(15, "gpupool",       {"nrog": "srb-3.9.3",     "r9700-1": "srb-3.8.9",   "r9700-2": "dyno-0.1.13"}, minutes_override=30),
    WaveDef(16, "gpupool",       {"nrog": "dyno-0.1.13",   "r9700-1": "bz-100.82",   "r9700-2": "srb-3.9.3"},   minutes_override=30),
    WaveDef(17, "kryptex",       {"nrog": "bz-100.93",     "r9700-1": "bz-100.93",   "r9700-2": "srb-3.9.3"}),
]


def check_pool_payout_status(pool_slug: str) -> tuple[bool, str]:
    """Returns (threshold_or_payout_reached, status_note) for the target pool."""
    try:
        if pool_slug == "luckypool":
            data = fetch_local_json(f"https://pearl.luckypool.io/api/stats_address?address={PEARL_WALLET}", timeout=8.0)
            st = data.get("stats", {})
            paid = int(st.get("paid") or 0)
            unlocked = int(st.get("unlocked") or 0)
            locked = int(st.get("locked") or 0)
            thresh = int(st.get("paymentThreshold") or 100_000_000)
            bal = unlocked + locked
            done = paid > 0 or unlocked >= thresh or bal >= thresh
            return done, f"luckypool paid={paid/1e8:.4f} unlocked={unlocked/1e8:.4f} locked={locked/1e8:.4f} thresh={thresh/1e8:.2f} PRL"
        if pool_slug == "herominers":
            data = fetch_local_json(f"https://pearl.herominers.com/api/stats_address?address={PEARL_WALLET}", timeout=8.0)
            st = data.get("stats", {})
            paid = int(st.get("paid_today") or 0) + int(st.get("paid_7d") or 0)
            bal = int(st.get("balance") or 0)
            thresh = int(st.get("minPayoutEffective") or 100_000_000)
            done = paid > 0 or bal >= thresh
            return done, f"herominers paid={paid/1e8:.4f} bal={bal/1e8:.4f} thresh={thresh/1e8:.2f} PRL"
        if pool_slug == "pearl-fortune":
            data = fetch_local_json(f"https://pearlfortune.org/api/v1/miners/{PEARL_WALLET}", timeout=8.0)
            d = data.get("data", {})
            bal = int((d.get("balance") or {}).get("balance_atomic") or 0)
            credits_total = int((d.get("credits") or {}).get("total") or 0)
            thresh = 100_000_000
            done = credits_total > 0 or bal >= thresh
            return done, f"pearl-fortune bal={bal/1e8:.4f} credits={credits_total} target={thresh/1e8:.2f} PRL"
        if pool_slug == "f2pool":
            addr = fetch_local_json(f"https://api.pearl.observer/api/address/{PEARL_WALLET}?page=0", timeout=8.0)
            rec = float(addr.get("received") or 0)
            return False, f"f2pool (account={F2POOL_ACCOUNT}, onchain_received={rec:.4f} PRL)"
    except Exception as exc:
        return False, f"{pool_slug} poll error: {exc}"
    return False, pool_slug


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run_ssh(script: str, timeout: int = 30, check: bool = True) -> subprocess.CompletedProcess[str]:
    clean_bytes = script.replace("\r\n", "\n").encode("utf-8")
    raw = subprocess.run(
        ["ssh", "-o", "ConnectTimeout=8", "-o", "BatchMode=yes", R9700_HOST, "bash", "-s"],
        input=clean_bytes,
        capture_output=True,
        timeout=timeout,
    )
    res = subprocess.CompletedProcess(
        args=raw.args,
        returncode=raw.returncode,
        stdout=raw.stdout.decode("utf-8", errors="replace"),
        stderr=raw.stderr.decode("utf-8", errors="replace"),
    )
    if check and res.returncode != 0:
        raise RuntimeError(
            f"SSH command failed (rc={res.returncode})\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res


def format_wallet_base(pool: PoolConfig, miner_key: str, force_plain_pearlhash: bool = False) -> str:
    if pool.auth_user:
        return pool.auth_user
    if pool.merge_style == "plus_nock":
        if miner_key.startswith("dyno-"):
            return PEARL_WALLET  # DynoHash takes --merge-nock separately
        return f"{PEARL_WALLET}+{NOCK_WALLET}"
    if pool.merge_style == "at_nock" and not force_plain_pearlhash:
        return f"{PEARL_WALLET}@NOCK={NOCK_WALLET}"
    return PEARL_WALLET


def build_proxy_args(
    node: NodeDef,
    pool: PoolConfig,
    miner: MinerSpec,
    audit_minutes: int,
    auto_report: bool,
    receipt_dir: str,
) -> list[str]:
    args = [
        "--mode", "rig",
        "--listen", f"127.0.0.1:{node.stratum_port}",
        "--api-listen", f"127.0.0.1:{node.api_port}",
        "--upstream", pool.upstream,
        "--wallet", PEARL_WALLET,
        "--miner-proc", miner.proc_name,
        "--pool-fee-pct", f"{pool.fee_pct}",
        "--miner-devfee-pct", f"{miner.devfee_pct}",
        "--receipt-dir", receipt_dir,
    ]
    if pool.auth_user:
        args.extend(["--auth-user", pool.auth_user])
    if miner.is_bzminer:
        args.extend(["--bzminer-url", f"http://127.0.0.1:{node.bz_port}"])
    else:
        args.append("--no-bzminer")
    bin_path = str(miner.win_exe) if node.host_kind == "windows" else miner.linux_bin
    if bin_path:
        args.extend(["--miner-bin", bin_path])
    if auto_report:
        args.extend(["--auto-report", "--report-interval", "1h"])
    if audit_minutes > 0:
        args.extend(["--audit-duration", f"{audit_minutes}m"])
    return args


def build_miner_args(
    node: NodeDef,
    pool: PoolConfig,
    miner: MinerSpec,
    force_plain_pearlhash: bool = False,
) -> tuple[list[str], dict[str, str]]:
    """Returns (argv, extra_env) for launching the miner against 127.0.0.1:<node.stratum_port>."""
    local_stratum = f"stratum+tcp://127.0.0.1:{node.stratum_port}"
    wallet_base = format_wallet_base(pool, miner.key, force_plain_pearlhash=force_plain_pearlhash)
    worker = node.worker_name.replace("-", "_") if pool.slug == "f2pool" else node.worker_name
    dot_login = f"{wallet_base}.{worker}"
    extra_env: dict[str, str] = {}

    if miner.is_bzminer:
        if node.host_kind == "windows":
            args = [
                "-a", "pearl",
                "-p", local_stratum,
                "-w", wallet_base,
                "--worker", worker,
                "--pass", "x",
                "--nvidia", "1", "--amd", "0", "--intel", "0", "--igpu", "0", "--cpu", "0", "--nc", "1",
                "--set", "http_address=127.0.0.1",
                "--set", f"http_port={node.bz_port}",
            ]
        else:
            extra_env["BZ_PEARL_OPENCL_NATIVE_WGS"] = "32"
            args = [
                "-a", "pearl", "--amd", "--cpu", "0",
                "--devices", node.bz_device,
                "--oc-reset", "false", "--no-bandwidth-test",
                "-p", local_stratum,
                "-w", wallet_base,
                "--worker", worker,
                "--pass", "x",
                "--set", "http_address=127.0.0.1",
                "--set", f"http_port={node.bz_port}",
            ]
        return args, extra_env

    if miner.key.startswith("srb-"):
        args = [
            "--disable-cpu",
            "--algorithm", "pearlhash",
            "--pool", f"127.0.0.1:{node.stratum_port}",
            "--wallet", wallet_base,
            "--worker", worker,
            "--password", "x",
            "--api-enable",
            "--api-port", str(node.alt_api_port),
        ]
        if node.host_kind == "windows":
            args.extend(["--disable-gpu-amd", "--disable-gpu-intel"])
        else:
            args.extend(["--disable-gpu-nvidia", "--disable-gpu-intel"])
        return args, extra_env

    if miner.key.startswith("dyno-"):
        dyno_port = node.alt_api_port if node.host_kind == "windows" else (13200 if node.node_id == "r9700-1" else 13202)
        state_dir = str(NROG_ROOT / "dyno-state") if node.host_kind == "windows" else "/tmp/dyno-state"
        args = [
            "mine",
            "--pool", local_stratum,
            "--wallet", wallet_base,
            "--worker", worker,
            "--confirm-payout",
            "--no-update-check",
            "--no-regional-backup",
            "--state-dir", state_dir,
            "--api-port", str(dyno_port),
            "--devices", "all",
        ]
        if pool.merge_style == "plus_nock":
            args.extend(["--merge-nock", NOCK_WALLET])
        return args, extra_env

    if miner.key.startswith("onezero-"):
        args = [
            "-a", "pearl",
            "-w", dot_login,
            "-o", local_stratum,
            "--kernel", "2",
            "--no-cert-validation",
        ]
        return args, extra_env

    if miner.key.startswith("peak-"):
        args = [
            "--coin", "pearl",
            "-o", local_stratum,
            "-u", wallet_base,
            "-w", worker,
            "--keepalive",
        ]
        return args, extra_env

    if miner.key.startswith("forge-"):
        extra_env["FORGE_AMD"] = "0"
        args = [
            "--algorithm", "pearlhash",
            "--pool", local_stratum,
            "--tls", "false",
            "--wallet", wallet_base,
            "--worker", worker,
            "--no-color",
        ]
        return args, extra_env

    if miner.key.startswith("tw-"):
        args = [
            "--pool", local_stratum,
            "--wallet", wallet_base,
            "--worker", worker,
            "--no-tui",
        ]
        if pool.slug == "f2pool":
            args.append("--f2")
        elif pool.slug == "pearl-fortune":
            args.append("--pf")
        return args, extra_env

    if miner.key.startswith("six-"):
        # --protocol lucky honors --pool-host / --pool-port without hardcoding upstream IPs
        args = [
            "--protocol", "lucky",
            "--pool-host", "127.0.0.1",
            "--pool-port", str(node.stratum_port),
            "--pool-tls=false",
            "--wallet", wallet_base,
            "--worker", worker,
        ]
        return args, extra_env

    raise ValueError(f"Unsupported miner key: {miner.key}")


def fetch_local_json(url: str, timeout: float = 4.0) -> dict[str, Any]:
    req = urllib.request.Request(
        url,
        method="GET",
        headers={"User-Agent": "Pearl-Pool-Proxy/1.3.1"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def post_local_mcp_submit(port: int) -> dict[str, Any]:
    payload = json.dumps({
        "jsonrpc": "2.0",
        "id": 99,
        "method": "tools/call",
        "params": {
            "name": "submit_audit_receipt",
            "arguments": {"dry_run": False},
        },
    }).encode("utf-8")
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/mcp",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=25) as resp:
        return json.loads(resp.read().decode("utf-8"))


def fetch_r9700_json(port: int, path: str) -> dict[str, Any]:
    res = run_ssh(f"curl -sf http://127.0.0.1:{port}{path}", timeout=10, check=True)
    return json.loads(res.stdout)


def submit_r9700_mcp_receipt(port: int) -> dict[str, Any]:
    body = json.dumps({
        "jsonrpc": "2.0",
        "id": 99,
        "method": "tools/call",
        "params": {"name": "submit_audit_receipt", "arguments": {"dry_run": False}},
    })
    res = run_ssh(
        f"curl -sf -X POST http://127.0.0.1:{port}/mcp -H 'Content-Type: application/json' -d '{body}'",
        timeout=30,
        check=True,
    )
    return json.loads(res.stdout)


def pause_r9700_prod() -> None:
    script = f"""
set -euo pipefail
pkill -f 'pearl-proxy-overnight/relay.py' >/dev/null 2>&1 || true
for p in 0000:43:00.0 0000:03:00.0; do
  for cap in /sys/bus/pci/devices/"$p"/hwmon/*/power1_cap; do
    val=$(cat "$cap")
    if [ "$val" != "210000000" ]; then
      echo "ERROR: $p power1_cap=$val (expected 210000000)" >&2
      exit 2
    fi
  done
done
for c in {' '.join(R9700_PROD_CONTAINERS)}; do
  if [ "$(docker inspect -f '{{{{.State.Running}}}}' "$c" 2>/dev/null || echo false)" = "true" ]; then
    docker stop --time 60 "$c" >/dev/null
  fi
done
"""
    run_ssh(script, timeout=150, check=True)


def stop_r9700_audit() -> None:
    script = f"""
docker rm -f pearl-audit-gpu1 pearl-audit-gpu2 >/dev/null 2>&1 || true
pkill -f '{R9700_PROXY_BIN}' >/dev/null 2>&1 || true
"""
    run_ssh(script, timeout=30, check=False)


def restore_r9700_prod() -> None:
    stop_r9700_audit()
    script = f"""
set -euo pipefail
for c in {' '.join(R9700_PROD_CONTAINERS)}; do
  docker start "$c" >/dev/null
done
docker ps --format 'table {{{{.Names}}}}\\t{{{{.Status}}}}' | grep -E 'gpupool-r9700-pearl|NAMES'
"""
    res = run_ssh(script, timeout=60, check=True)
    print(res.stdout.strip())


def stop_nrog_audit(procs: list[subprocess.Popen[Any]]) -> None:
    for p in reversed(procs):
        if p.poll() is None:
            try:
                subprocess.run(["taskkill", "/F", "/T", "/PID", str(p.pid)], capture_output=True, timeout=10)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
    # Clean up any stray audit processes or child workers (e.g. bzminer --bz-worker-process)
    ps_cmd = (
        "Get-CimInstance Win32_Process | Where-Object { "
        "$_.ExecutablePath -like '*pearl-audit*' -or "
        "$_.CommandLine -like '*pearl-audit*' -or "
        "($_.Name -eq 'bzminer.exe' -and $_.CommandLine -like '*127.0.0.1:3333*') "
        "} | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
    )
    subprocess.run(["powershell", "-NoProfile", "-Command", ps_cmd], capture_output=True, timeout=15)


def start_nrog_slot(
    tag: str,
    pool: PoolConfig,
    miner: MinerSpec,
    audit_minutes: int,
    auto_report: bool,
    force_plain_pearlhash: bool = False,
) -> tuple[list[subprocess.Popen[Any]], list[Any]]:
    assert miner.win_exe is not None
    if not miner.win_exe.exists():
        raise FileNotFoundError(f"Missing Windows miner executable: {miner.win_exe}")
    node = NODES["nrog"]
    NROG_LOGS.mkdir(parents=True, exist_ok=True)
    NROG_RECEIPTS.mkdir(parents=True, exist_ok=True)

    proxy_log = open(NROG_LOGS / f"{tag}_nrog_proxy.log", "w", encoding="utf-8")
    miner_log = open(NROG_LOGS / f"{tag}_nrog_miner.log", "w", encoding="utf-8")

    proxy_args = build_proxy_args(node, pool, miner, audit_minutes, auto_report, str(NROG_RECEIPTS))
    proxy_proc = subprocess.Popen(
        [str(NROG_PROXY_EXE), *proxy_args],
        cwd=str(NROG_RECEIPTS),
        stdout=proxy_log,
        stderr=subprocess.STDOUT,
        creationflags=CREATE_NO_WINDOW,
    )

    deadline = time.time() + 15.0
    while time.time() < deadline:
        try:
            h = fetch_local_json(f"http://127.0.0.1:{node.api_port}/health", timeout=1.5)
            if h.get("status") == "ok":
                break
        except Exception:
            if proxy_proc.poll() is not None:
                raise RuntimeError(f"NROG proxy exited early with code {proxy_proc.returncode}")
            time.sleep(0.5)
    else:
        raise RuntimeError("NROG proxy failed to respond on /health within 15s")

    miner_args, extra_env = build_miner_args(node, pool, miner, force_plain_pearlhash=force_plain_pearlhash)
    env = os.environ.copy()
    env.update(extra_env)
    miner_proc = subprocess.Popen(
        [str(miner.win_exe), *miner_args],
        cwd=str(miner.win_exe.parent),
        env=env,
        stdout=miner_log,
        stderr=subprocess.STDOUT,
        creationflags=CREATE_NO_WINDOW,
    )
    return [proxy_proc, miner_proc], [proxy_log, miner_log]


def start_r9700_slot(
    tag: str,
    node: NodeDef,
    pool: PoolConfig,
    miner: MinerSpec,
    audit_minutes: int,
    auto_report: bool,
    force_plain_pearlhash: bool = False,
) -> None:
    assert miner.docker_image is not None
    proxy_args = build_proxy_args(node, pool, miner, audit_minutes, auto_report, f"{R9700_ROOT}/receipts")
    miner_args, extra_env = build_miner_args(node, pool, miner, force_plain_pearlhash=force_plain_pearlhash)

    env_flags = " ".join(f"-e {k}={v}" for k, v in extra_env.items())
    proxy_cmd = " ".join(f"'{a}'" for a in [R9700_PROXY_BIN, *proxy_args])
    miner_cmd = " ".join(f"'{a}'" for a in miner_args)

    script = f"""
set -euo pipefail
for cap in /sys/bus/pci/devices/{node.pci_addr}/hwmon/*/power1_cap; do
  test "$(cat "$cap")" = "210000000"
done
docker rm -f {node.container_name} >/dev/null 2>&1 || true
nohup {proxy_cmd} > {R9700_ROOT}/logs/{tag}_{node.node_id}_proxy.log 2>&1 </dev/null &
for i in $(seq 1 30); do
  if curl -sf http://127.0.0.1:{node.api_port}/health >/dev/null 2>&1; then break; fi
  sleep 0.5
done
curl -sf http://127.0.0.1:{node.api_port}/health >/dev/null
docker run -d --rm --name {node.container_name} --network host --init \\
  --user 1000:1000 --group-add 44 --group-add 991 \\
  --device /dev/kfd --device {node.render_dev} \\
  {env_flags} --read-only --tmpfs /tmp:rw,mode=1777,size=2g --cap-drop ALL \\
  --security-opt no-new-privileges:true --cpus 4 --memory 8g --memory-swap 8g \\
  --pids-limit 256 --stop-timeout 60 \\
  --log-driver json-file --log-opt max-size=10m --log-opt max-file=3 \\
  --mount type=bind,source=/etc/ssl/certs,target=/etc/ssl/certs,readonly \\
  {miner.docker_image} {miner_cmd} >/dev/null
"""
    run_ssh(script, timeout=45, check=True)


def summarize_snapshot(node_id: str, snap: dict[str, Any]) -> dict[str, Any]:
    st = snap.get("stratum", {})
    miner = snap.get("miner", {})
    hr = snap.get("hashrate_reconciliation", {})
    wd = snap.get("devfee_watchdog", {})
    ar = snap.get("auto_report", {})
    v = snap.get("verdict", {})
    return {
        "node": node_id,
        "pool": snap.get("pool", {}).get("host"),
        "software": miner.get("software_name"),
        "version": miner.get("software_version"),
        "sha256_prefix": (miner.get("binary_sha256") or "")[:12],
        "sessions": snap.get("active_sessions", 0),
        "active_sec": snap.get("active_mining_sec", 0),
        "jobs": st.get("notify_jobs_total", 0),
        "accepted": st.get("shares_accepted", 0),
        "rejected": st.get("shares_rejected_by_pool", 0),
        "stale_dropped": st.get("shares_dropped_stale_local", 0),
        "wallet_alerts": len(st.get("wallet_switch_alerts") or []),
        "proxy_ths": round((hr.get("proxy_verified_hs") or 0.0) / 1e12, 2),
        "bypass_pct": round(wd.get("bypass_pct") or 0.0, 2),
        "baseline_ready": bool(v.get("baseline_ready")),
        "last_receipt_id": ar.get("last_receipt_id"),
        "last_submitted_at": ar.get("last_submitted_at"),
    }


def cmd_status() -> int:
    print(f"Status @ {utc_now()}")
    rows = []
    try:
        rows.append(summarize_snapshot("nrog", fetch_local_json(f"http://127.0.0.1:{NODES['nrog'].api_port}/audit/live")))
    except Exception as exc:
        rows.append({"node": "nrog", "error": str(exc)})
    for nid in ("r9700-1", "r9700-2"):
        try:
            rows.append(summarize_snapshot(nid, fetch_r9700_json(NODES[nid].api_port, "/audit/live")))
        except Exception as exc:
            rows.append({"node": nid, "error": str(exc)})
    print(json.dumps(rows, indent=2))
    return 0


def cmd_rollback() -> int:
    print("Stopping all audit proxies/miners and restoring r9700 production containers...")
    stop_nrog_audit([])
    restore_r9700_prod()
    print("Rollback complete.")
    return 0


def run_smoke_test(smoke_seconds: int, skip_missing_windows: bool, smoke_filter: str = "") -> int:
    NROG_LOGS.mkdir(parents=True, exist_ok=True)
    print(f"=== Pearl Observer Smoke Test ({smoke_seconds}s per pairing) ===")
    pause_r9700_prod()
    results: list[dict[str, Any]] = []
    nrog_procs: list[subprocess.Popen[Any]] = []
    nrog_files: list[Any] = []
    flt = smoke_filter.strip().lower()

    try:
        # 1. Test unique R9700 pairs concurrently (verifying dual-GPU isolation + rocm-smi)
        r9700_pairs = [
            ("smoke_r9700_hero", "herominers", "bz-100.82", "srb-3.8.9"),
            ("smoke_r9700_lucky", "luckypool", "dyno-0.1.13", "bz-100.93"),
            ("smoke_r9700_f2", "f2pool", "srb-3.9.3", "bz-100.93"),
        ]
        for tag, pool_slug, m1_key, m2_key in r9700_pairs:
            if flt and flt not in tag and flt not in m1_key and flt not in m2_key and flt not in pool_slug:
                continue
            pool = POOLS[pool_slug]
            stop_r9700_audit()
            print(f"[r9700] {tag}: pool={pool.name} | gpu1={m1_key} | gpu2={m2_key}", flush=True)
            start_r9700_slot(tag, NODES["r9700-1"], pool, MINERS[m1_key], audit_minutes=0, auto_report=False)
            start_r9700_slot(tag, NODES["r9700-2"], pool, MINERS[m2_key], audit_minutes=0, auto_report=False)
            time.sleep(smoke_seconds)
            rocm_out = run_ssh("rocm-smi --showpower 2>/dev/null | grep -i 'Power' || true", check=False).stdout.strip()
            for nid, mkey in (("r9700-1", m1_key), ("r9700-2", m2_key)):
                try:
                    snap = fetch_r9700_json(NODES[nid].api_port, "/audit/live")
                    s = summarize_snapshot(nid, snap)
                    ok = s["sessions"] >= 1 and s["jobs"] > 0 and s["wallet_alerts"] == 0 and bool(s["sha256_prefix"])
                    s["pass"] = ok
                    s["miner_key"] = mkey
                    s["power_note"] = rocm_out.replace("\n", " | ")
                except Exception as exc:
                    s = {"node": nid, "miner_key": mkey, "pool": pool.slug, "pass": False, "error": str(exc)}
                results.append(s)
                print("  ->", json.dumps(s), flush=True)
            stop_r9700_audit()

        # 2. Test NROG Windows miners one by one
        nrog_cases = [
            ("smoke_nrog_onezero", "herominers", "onezero-1.8.7"),
            ("smoke_nrog_peak", "pearl-fortune", "peak-2.22.4"),
            ("smoke_nrog_six_lucky", "luckypool", "six-0.1.6"),
            ("smoke_nrog_tw_f2", "f2pool", "tw-3.6.0"),
            ("smoke_nrog_forge_hero", "herominers", "forge-2.1.4"),
            ("smoke_nrog_bz_pf", "pearl-fortune", "bz-100.93"),
            ("smoke_nrog_srb_lucky", "luckypool", "srb-3.9.3"),
            ("smoke_nrog_dyno_f2", "f2pool", "dyno-0.1.13"),
        ]
        for tag, pool_slug, mkey in nrog_cases:
            if flt and flt not in tag and flt not in mkey and flt not in pool_slug:
                continue
            miner = MINERS[mkey]
            pool = POOLS[pool_slug]
            if miner.win_exe is None or not miner.win_exe.exists():
                msg = f"SKIP missing Windows exe: {miner.win_exe}"
                print(f"[nrog] {tag}: {msg}", flush=True)
                results.append({"node": "nrog", "miner_key": mkey, "pool": pool.slug, "pass": False, "skipped": True, "error": msg})
                if not skip_missing_windows:
                    continue
                continue
            print(f"[nrog] {tag}: pool={pool.name} | miner={mkey}", flush=True)
            nrog_procs, nrog_files = start_nrog_slot(tag, pool, miner, audit_minutes=0, auto_report=False)
            time.sleep(smoke_seconds)
            try:
                snap = fetch_local_json(f"http://127.0.0.1:{NODES['nrog'].api_port}/audit/live")
                s = summarize_snapshot("nrog", snap)
                ok = s["sessions"] >= 1 and s["jobs"] > 0 and s["wallet_alerts"] == 0 and bool(s["sha256_prefix"])
                s["pass"] = ok
                s["miner_key"] = mkey
            except Exception as exc:
                s = {"node": "nrog", "miner_key": mkey, "pool": pool.slug, "pass": False, "error": str(exc)}
            results.append(s)
            print("  ->", json.dumps(s), flush=True)
            stop_nrog_audit(nrog_procs)
            for fh in nrog_files:
                fh.close()
            nrog_procs, nrog_files = [], []
            time.sleep(2)
    finally:
        stop_nrog_audit(nrog_procs)
        for fh in nrog_files:
            try:
                fh.close()
            except Exception:
                pass
        restore_r9700_prod()

    out_path = NROG_LOGS / "smoke_test_results.json"
    out_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"Smoke test results saved to {out_path}")
    failures = [r for r in results if not r.get("pass") and not r.get("skipped")]
    return 1 if failures else 0


def run_matrix(
    start_wave: int,
    wave_minutes: int,
    audit_minutes: int,
    skip_missing_windows: bool,
    wait_for_payout: bool = False,
    max_hold_minutes: int = 540,
) -> int:
    NROG_LOGS.mkdir(parents=True, exist_ok=True)
    NROG_RECEIPTS.mkdir(parents=True, exist_ok=True)
    progress_path = NROG_LOGS / "matrix_progress.jsonl"
    summary_path = NROG_LOGS / "audit_summary.md"

    pause_r9700_prod()
    nrog_procs: list[subprocess.Popen[Any]] = []
    nrog_files: list[Any] = []
    wave_summaries: list[dict[str, Any]] = []

    def handle_sig(signum: int, _frame: Any) -> None:
        raise KeyboardInterrupt(f"Signal {signum}")

    signal.signal(signal.SIGINT, handle_sig)
    signal.signal(signal.SIGTERM, handle_sig)

    try:
        for w in WAVES:
            if w.wave < start_wave:
                continue
            pool = POOLS[w.pool_slug]
            effective_wave_minutes = w.minutes_override or wave_minutes
            effective_audit_minutes = min(audit_minutes, max(20, effective_wave_minutes - 5))
            tag = f"wave{w.wave}_{pool.slug}"
            print(f"\n=== Starting Wave {w.wave}/{len(WAVES)}: {pool.name} ({pool.upstream}, {effective_wave_minutes}m) ===", flush=True)
            stop_r9700_audit()
            stop_nrog_audit(nrog_procs)
            for fh in nrog_files:
                fh.close()
            nrog_procs, nrog_files = [], []

            active_nodes: list[str] = []
            # Start r9700 slots
            for nid in ("r9700-1", "r9700-2"):
                m = MINERS[w.assignments[nid]]
                start_r9700_slot(tag, NODES[nid], pool, m, audit_minutes=effective_audit_minutes, auto_report=True)
                active_nodes.append(nid)
                print(f"  [{nid}] started {m.label}", flush=True)

            # Start NROG slot
            nrog_miner = MINERS[w.assignments["nrog"]]
            if nrog_miner.win_exe and nrog_miner.win_exe.exists():
                nrog_procs, nrog_files = start_nrog_slot(
                    tag, pool, nrog_miner, audit_minutes=effective_audit_minutes, auto_report=True
                )
                active_nodes.append("nrog")
                print(f"  [nrog] started {nrog_miner.label}", flush=True)
            elif skip_missing_windows:
                print(f"  [nrog] SKIPPED missing {nrog_miner.win_exe}", flush=True)
            else:
                raise FileNotFoundError(f"Missing Windows miner for Wave {w.wave}: {nrog_miner.win_exe}")

            wave_start = time.time()
            wave_end = wave_start + effective_wave_minutes * 60.0
            max_end = wave_start + max(effective_wave_minutes, max_hold_minutes) * 60.0
            is_last_wave_for_pool = w.wave == max(ww.wave for ww in WAVES if ww.pool_slug == w.pool_slug)
            fallback_done = False

            while True:
                now_ts = time.time()
                if now_ts >= wave_end:
                    if not (wait_for_payout and is_last_wave_for_pool and pool.slug != "gpupool"):
                        break
                    reached, note = check_pool_payout_status(pool.slug)
                    print(f"  [payout-hold] {note} reached={reached}", flush=True)
                    if reached or now_ts >= max_end:
                        break
                sleep_for = 300.0 if now_ts >= wave_end else min(300.0, max(1.0, wave_end - now_ts))
                time.sleep(sleep_for)
                elapsed_min = (time.time() - wave_start) / 60.0

                for nid in active_nodes:
                    try:
                        snap = (
                            fetch_local_json(f"http://127.0.0.1:{NODES[nid].api_port}/audit/live")
                            if nid == "nrog"
                            else fetch_r9700_json(NODES[nid].api_port, "/audit/live")
                        )
                        row = summarize_snapshot(nid, snap)
                        row["ts"] = utc_now()
                        row["wave"] = w.wave
                        row["elapsed_min"] = round(elapsed_min, 1)
                    except Exception as exc:
                        row = {"ts": utc_now(), "wave": w.wave, "node": nid, "error": str(exc)}
                    with open(progress_path, "a", encoding="utf-8") as pf:
                        pf.write(json.dumps(row) + "\n")

                # Fallback publish check after effective_audit_minutes + 2m
                if not fallback_done and elapsed_min >= max(22.0, effective_audit_minutes + 2.0):
                    fallback_done = True
                    for nid in active_nodes:
                        try:
                            snap = (
                                fetch_local_json(f"http://127.0.0.1:{NODES[nid].api_port}/audit/live")
                                if nid == "nrog"
                                else fetch_r9700_json(NODES[nid].api_port, "/audit/live")
                            )
                            s = summarize_snapshot(nid, snap)
                            recent_submit = (s["last_submitted_at"] or 0) >= int(wave_start + max(0, effective_audit_minutes - 5) * 60)
                            if s["baseline_ready"] and not recent_submit:
                                print(f"  [{nid}] triggering fallback MCP submit_audit_receipt...", flush=True)
                                if nid == "nrog":
                                    post_local_mcp_submit(NODES[nid].api_port)
                                else:
                                    submit_r9700_mcp_receipt(NODES[nid].api_port)
                                snap = (
                                    fetch_local_json(f"http://127.0.0.1:{NODES[nid].api_port}/audit/live")
                                    if nid == "nrog"
                                    else fetch_r9700_json(NODES[nid].api_port, "/audit/live")
                                )
                                s = summarize_snapshot(nid, snap)
                            s["wave"] = w.wave
                            wave_summaries.append(s)
                        except Exception as exc:
                            wave_summaries.append({"wave": w.wave, "node": nid, "error": str(exc)})

            stop_nrog_audit(nrog_procs)
            for fh in nrog_files:
                fh.close()
            nrog_procs, nrog_files = [], []
            stop_r9700_audit()
            time.sleep(15)
    finally:
        stop_nrog_audit(nrog_procs)
        for fh in nrog_files:
            try:
                fh.close()
            except Exception:
                pass
        restore_r9700_prod()
        lines = [
            "# Pearl Observer Audit Matrix Summary",
            f"Generated: {utc_now()}",
            "",
            "| Wave | Pool | Node | Miner | Active (s) | Accepted | TH/s | Bypass % | Receipt ID |",
            "| :---: | :--- | :--- | :--- | ---: | ---: | ---: | ---: | :--- |",
        ]
        for r in wave_summaries:
            lines.append(
                f"| {r.get('wave')} | {r.get('pool','')} | {r.get('node')} | {r.get('software','')} "
                f"| {r.get('active_sec',0)} | {r.get('accepted',0)} | {r.get('proxy_ths',0)} "
                f"| {r.get('bypass_pct',0)}% | `{r.get('last_receipt_id') or r.get('error','')}` |"
            )
        lines.append("")
        lines.append("Benchmarks: https://pearl.observer/benchmarks")
        summary_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"Summary written to {summary_path}")

    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Pearl Observer 3-node multi-pool audit orchestrator")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--smoke-test", action="store_true", help="Run quick pre-flight check across all pairings")
    mode.add_argument("--run", action="store_true", help="Run full multi-wave audit rotation")
    mode.add_argument("--status", action="store_true", help="Query live status across all 3 nodes")
    mode.add_argument("--rollback", action="store_true", help="Stop audit containers/proxies and restore r9700")
    ap.add_argument("--start-wave", type=int, default=1, help="First wave number to execute (default: 1)")
    ap.add_argument("--wave-minutes", type=int, default=105, help="Total minutes per wave (default: 105)")
    ap.add_argument("--audit-minutes", type=int, default=100, help="Scheduled --audit-duration minutes (default: 100)")
    ap.add_argument("--smoke-seconds", type=int, default=45, help="Seconds per smoke-test pairing (default: 45)")
    ap.add_argument("--smoke-filter", type=str, default="", help="Only run smoke-test tags/miners/pools matching substring")
    ap.add_argument("--skip-missing-windows", action="store_true", help="Skip Windows miners missing on disk")
    ap.add_argument("--wait-for-payout", action="store_true", help="On each pool's last wave, keep mining until payout threshold is reached")
    ap.add_argument("--max-hold-minutes", type=int, default=540, help="Max minutes to hold a pool's last wave waiting for payout (default: 540)")
    args = ap.parse_args()

    if args.status:
        return cmd_status()
    if args.rollback:
        return cmd_rollback()
    if args.smoke_test:
        return run_smoke_test(args.smoke_seconds, args.skip_missing_windows, args.smoke_filter)
    return run_matrix(
        args.start_wave,
        args.wave_minutes,
        args.audit_minutes,
        args.skip_missing_windows,
        args.wait_for_payout,
        args.max_hold_minutes,
    )


if __name__ == "__main__":
    raise SystemExit(main())
