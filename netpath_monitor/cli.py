"""Command-line interface for netpath-monitor and warp-auto."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from . import __version__
from .advisor import (
    decide_for_command,
    evaluate_host_advice,
    evaluate_system,
    format_env_prefix,
    shell_join,
)
from .config import DEFAULT_CONFIG_PATH, MonitorConfig, load_config, write_default_config
from .history import (
    aggregate_by_hour,
    format_history_csv,
    format_history_table,
    format_hourly_table,
    load_probe_history,
)
from .network import (
    check_all_transports,
    classify_host,
    detect_network_environment,
)
from .probe import run_speed_probe
from .proxy import SmartProxyServer, load_proxy_stats
from .sockets import TransferTracker
from .state import (
    load_probe_cache,
    load_status_snapshot,
    save_probe_cache,
    save_status_snapshot,
)
from .tui import HAS_RICH, build_rich_renderable, render_plain_snapshot, run_daemon_loop, run_watch_tui

if HAS_RICH:
    from rich.console import Console


def _print_json(data: object) -> None:
    print(json.dumps(data, indent=2))


def cmd_status(args: argparse.Namespace, cfg: MonitorConfig) -> int:
    env = detect_network_environment(check_isp=cfg.isp_check_enabled and not args.no_isp)
    transports = check_all_transports(cfg.transports)
    probe = load_probe_cache(cfg.cache_dir, max_age_seconds=cfg.thresholds.probe_cache_ttl_seconds)

    tracker = TransferTracker(cfg)
    tracker.poll_once(vpn_ips=env.vpn_ips)
    if args.sample_seconds > 0:
        time.sleep(args.sample_seconds)
    transfers, total_rx = tracker.poll_once(vpn_ips=env.vpn_ips)

    snap = evaluate_system(cfg, env, transports, probe, transfers, total_rx)
    save_status_snapshot(cfg.cache_dir, snap)

    if args.json:
        _print_json(snap.to_dict())
    elif HAS_RICH and not args.plain and sys.stdout.isatty():
        Console().print(build_rich_renderable(snap, probing=False, interactive=False))
    else:
        print(render_plain_snapshot(snap, probing=False))
    return 0


def cmd_probe(args: argparse.Namespace, cfg: MonitorConfig) -> int:
    transports = check_all_transports(cfg.transports)
    # If a transport (e.g. WARP right after `warp-cli connect`) is mid-handshake, wait briefly once.
    if any(t.enabled and not t.ready and "connecting" in t.detail.lower() for t in transports):
        if not args.json:
            print("Waiting briefly for connecting transport(s)...", file=sys.stderr)
        for _ in range(6):
            time.sleep(0.5)
            transports = check_all_transports(cfg.transports)
            if not any(t.enabled and not t.ready and "connecting" in t.detail.lower() for t in transports):
                break
    if not args.json:
        print("Running speed probe (Direct IPv4 vs Direct IPv6 vs ready alternate transports)...", file=sys.stderr)
    report = run_speed_probe(
        cfg=cfg,
        transports=transports,
        url_override=args.url,
        probe_bytes=args.bytes,
    )
    if not args.url:
        save_probe_cache(cfg.cache_dir, report)

    if args.json:
        _print_json(report.to_dict())
        return 0

    print(f"Probe URL   : {report.probe_url}")
    if report.direct_ipv4:
        v4 = report.direct_ipv4
        print(
            f"Direct IPv4 : {v4.speed_MBps:6.2f} MB/s ({v4.speed_mbps:6.1f} Mbps) "
            f"connect={v4.connect_ms:.0f}ms ttfb={v4.ttfb_ms:.0f}ms "
            f"{'OK' if v4.ok else 'FAIL: ' + v4.error}"
        )
    if report.direct_ipv6:
        v6 = report.direct_ipv6
        print(
            f"Direct IPv6 : {v6.speed_MBps:6.2f} MB/s ({v6.speed_mbps:6.1f} Mbps) "
            f"connect={v6.connect_ms:.0f}ms ttfb={v6.ttfb_ms:.0f}ms "
            f"{'OK' if v6.ok else 'FAIL: ' + v6.error}"
        )
    for alt in report.alternates:
        print(
            f"Alt {alt.path_name:<7} : {alt.speed_MBps:6.2f} MB/s ({alt.speed_mbps:6.1f} Mbps) "
            f"connect={alt.connect_ms:.0f}ms ttfb={alt.ttfb_ms:.0f}ms "
            f"{'OK' if alt.ok else 'FAIL: ' + alt.error}"
        )
    if not report.alternates:
        down = [t for t in transports if t.enabled and not t.ready]
        if down:
            print(f"Alternates  : none ready ({', '.join(f'{t.name}: {t.detail}' for t in down)})")
    print(f"\nVerdict     : {report.verdict}")
    print(f"Summary     : {report.summary}")
    return 0


def cmd_check(args: argparse.Namespace, cfg: MonitorConfig) -> int:
    host_info = classify_host(args.target, cfg.ipv4_only_host_hints)
    env = detect_network_environment(check_isp=False)
    transports = check_all_transports(cfg.transports)
    probe = load_probe_cache(cfg.cache_dir, max_age_seconds=cfg.thresholds.probe_cache_ttl_seconds)

    bench_report = None
    if args.bench:
        url = args.target if "://" in args.target else f"https://{args.target}/"
        bench_report = run_speed_probe(cfg, transports, url_override=url)

    rec = evaluate_host_advice(cfg, host_info, env, transports, bench_report or probe)

    if args.json:
        _print_json(
            {
                "host": host_info.to_dict(),
                "recommendation": rec.to_dict(),
                "benchmark": bench_report.to_dict() if bench_report else None,
            }
        )
        return 0

    print(f"Host        : {host_info.host}")
    print(f"DNS Mode    : {host_info.ip_mode}")
    print(f"A  (IPv4)   : {', '.join(host_info.ipv4_addrs) if host_info.ipv4_addrs else 'none'}")
    print(f"AAAA (IPv6) : {', '.join(host_info.ipv6_addrs) if host_info.ipv6_addrs else 'none'}")
    if host_info.matches_known_hint:
        print("Hint Match  : matches known IPv4-only / 464XLAT-sensitive host list")
    print(f"\nAdvice      : [{rec.severity}] {rec.title}")
    print(f"Reason      : {rec.reason}")
    if rec.surgical_command:
        print(f"Surgical    : {rec.surgical_command}")
    if rec.start_hint:
        print(f"Start Proxy : {rec.start_hint}")
    if bench_report:
        print(f"\nEndpoint Benchmark: {bench_report.verdict} — {bench_report.summary}")
    return 0


def cmd_run(args: argparse.Namespace, cfg: MonitorConfig) -> int:
    command = list(args.command)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print("Error: no command specified. Usage: netpath-monitor run -- <command...>", file=sys.stderr)
        return 2

    env = detect_network_environment(check_isp=False)
    transports = check_all_transports(cfg.transports)
    probe = load_probe_cache(cfg.cache_dir, max_age_seconds=cfg.thresholds.probe_cache_ttl_seconds)

    decision = decide_for_command(
        argv=command,
        cfg=cfg,
        env=env,
        transports=transports,
        probe=probe,
        force_proxy=args.force_proxy,
        preferred_transport=args.transport,
    )

    if not args.quiet:
        tag = f"PROXY({decision.transport.name})" if (decision.use_proxy and decision.transport) else "DIRECT"
        print(f"[netpath-monitor:{tag}] {decision.reason}", file=sys.stderr)

    if args.dry_run:
        if decision.use_proxy and decision.transport:
            print(f"{format_env_prefix(decision.transport)} {shell_join(command)}")
        else:
            print(shell_join(command))
        return 0

    child_env = os.environ.copy()
    if decision.use_proxy:
        child_env.update(decision.injected_env)

    try:
        proc = subprocess.run(command, env=child_env, check=False)
        return proc.returncode
    except FileNotFoundError:
        print(f"Error: command not found: {command[0]}", file=sys.stderr)
        return 127


def cmd_prompt(args: argparse.Namespace, cfg: MonitorConfig) -> int:
    """Print a tiny status badge for shell prompt / tmux / status bar."""
    snap = load_status_snapshot(cfg.cache_dir)
    if snap and (time.time() - float(snap.get("updated_at", 0.0))) <= args.max_age:
        overall = str(snap.get("overall_status", "OK"))
        transports = snap.get("transports", [])
        ready_names = [t["name"] for t in transports if t.get("ready")]
        alt = ready_names[0].upper() if ready_names else "NO-ALT"
    else:
        env = detect_network_environment(check_isp=False)
        transports = check_all_transports(cfg.transports)
        ready_names = [t.name for t in transports if t.ready]
        alt = ready_names[0].upper() if ready_names else "NO-ALT"
        if env.xlat_likely:
            overall = "XLAT_BOTTLENECK" if ready_names else "PROXY_DOWN"
        else:
            overall = "OK"

    badges = {
        "OK": "[NET:OK]",
        "XLAT_BOTTLENECK": f"[464XLAT:{alt}]",
        "ACTION_NEEDED": f"[CLAT-CAP! USE {alt}]",
        "PROXY_DOWN": "[464XLAT:PROXY-DOWN]",
    }
    print(badges.get(overall, f"[NET:{overall}]"))
    return 0


def cmd_proxy(args: argparse.Namespace, cfg: MonitorConfig) -> int:
    host = args.host or cfg.proxy.listen_host
    port = args.port if args.port is not None else cfg.proxy.listen_port
    mode = args.mode or cfg.proxy.mode
    server = SmartProxyServer(
        cfg=cfg,
        host=host,
        port=port,
        mode=mode,
        verbose=args.verbose,
        allow_non_loopback=args.allow_non_loopback,
    )
    try:
        asyncio.run(server.serve_forever())
    except PermissionError as exc:
        print(f"Security error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        pass
    return 0


def cmd_history(args: argparse.Namespace, cfg: MonitorConfig) -> int:
    entries = load_probe_history(cfg.cache_dir, limit=None if args.by_hour else args.limit)
    if args.csv:
        print(format_history_csv(entries), end="")
        return 0
    if args.json:
        if args.by_hour:
            _print_json([b.to_dict() for b in aggregate_by_hour(entries)])
        else:
            _print_json([e.to_dict() for e in entries])
        return 0
    if args.by_hour:
        print(format_hourly_table(aggregate_by_hour(entries)))
    else:
        print(format_history_table(entries))
    return 0


def cmd_doctor(args: argparse.Namespace, cfg: MonitorConfig) -> int:
    print(f"netpath-monitor {__version__} doctor")
    print(f"Config path : {args.config or DEFAULT_CONFIG_PATH} ({'exists' if Path(args.config or DEFAULT_CONFIG_PATH).exists() else 'using defaults'})")
    print(f"Cache dir   : {cfg.cache_dir}")
    print("\nSystem tools:")
    for tool in ("ss", "ip", "curl", "warp-cli", "notify-send", "wg-quick"):
        found = shutil.which(tool)
        print(f"  {tool:<12} : {found or 'NOT FOUND'}")

    env = detect_network_environment(check_isp=False)
    print("\nNetwork:")
    print(f"  IPv4 default : {env.default_v4_dev or 'none'} ({', '.join(env.global_ipv4_addrs[:3]) or 'no global IPv4'})")
    print(f"  IPv6 default : {env.default_v6_dev or 'none'} ({', '.join(env.global_ipv6_addrs[:2]) or 'no global IPv6'})")
    print(f"  NAT64/DNS64  : {'YES (' + env.nat64_prefix + ')' if env.has_nat64_dns64 else 'no'}")
    print(f"  464XLAT/TMO  : {'LIKELY' if env.xlat_likely else 'not detected'} ({'; '.join(env.reasons) or 'none'})")

    print("\nConfigured transports:")
    for tr in check_all_transports(cfg.transports):
        state = "READY" if tr.ready else ("DISABLED" if not tr.enabled else "DOWN")
        print(f"  [{state:8}] {tr.name} ({tr.kind}, prio={tr.priority}): {tr.detail}")
        if tr.enabled and not tr.ready and tr.start_hint:
            print(f"             Start hint: {tr.start_hint}")

    pstats = load_proxy_stats(cfg.cache_dir, max_age_seconds=120.0)
    if pstats:
        print(
            f"\nLocal Smart Proxy: {pstats.get('listen_url')} ({pstats.get('mode')} mode) — "
            f"proxied={pstats.get('proxied_conns', 0)} v6_direct={pstats.get('direct_ipv6_conns', 0)} "
            f"v4_direct={pstats.get('direct_ipv4_conns', 0)} local={pstats.get('direct_local_conns', 0)}"
        )
    return 0


def cmd_init_config(args: argparse.Namespace, _cfg: MonitorConfig) -> int:
    target = Path(args.config) if args.config else DEFAULT_CONFIG_PATH
    existed = target.exists()
    out = write_default_config(target, force=args.force)
    if existed and not args.force:
        print(f"Config already exists at {out} (pass --force to overwrite).")
    else:
        print(f"Wrote default config to {out}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netpath-monitor",
        description=(
            "Monitor T-Mobile 464XLAT / IPv4 bottlenecks and recommend (or surgically apply) "
            "Cloudflare WARP / alternate VPN proxy routing."
        ),
    )
    parser.add_argument("--version", action="version", version=f"netpath-monitor {__version__}")
    parser.add_argument("--config", help=f"Path to TOML config (default: {DEFAULT_CONFIG_PATH})")

    sub = parser.add_subparsers(dest="subcommand")

    p_watch = sub.add_parser("watch", help="Launch live terminal monitor dashboard (default)")
    p_watch.add_argument("--interval", type=float, default=None, help="Polling interval in seconds")
    p_watch.add_argument("--probe", action="store_true", help="Run a live speed probe immediately on startup")
    p_watch.add_argument("--notify", action="store_true", help="Also send desktop notifications while watching")

    p_status = sub.add_parser("status", help="Show one-shot network, proxy, and transfer status")
    p_status.add_argument("--json", action="store_true", help="Output JSON")
    p_status.add_argument("--plain", action="store_true", help="Force plain text output")
    p_status.add_argument("--no-isp", action="store_true", help="Skip external ISP lookup")
    p_status.add_argument("--sample-seconds", type=float, default=1.0, help="Seconds to measure live socket throughput")

    p_probe = sub.add_parser("probe", help="Benchmark Direct IPv4 vs Direct IPv6 vs WARP/alt transports")
    p_probe.add_argument("--bytes", type=int, default=None, help="Bytes to download per path (default from config)")
    p_probe.add_argument("--url", default=None, help="Custom URL to benchmark instead of Cloudflare speed test")
    p_probe.add_argument("--json", action="store_true", help="Output JSON")

    p_check = sub.add_parser("check", help="Check if a hostname or URL is IPv4-only (464XLAT risk)")
    p_check.add_argument("target", help="Hostname or URL (e.g. cas-server.xethub.hf.co)")
    p_check.add_argument("--bench", action="store_true", help="Also run a direct vs WARP benchmark on this target")
    p_check.add_argument("--json", action="store_true", help="Output JSON")

    p_run = sub.add_parser("run", help="Run a command with surgical WARP/alt proxy injection only when needed")
    p_run.add_argument("--force-proxy", action="store_true", help="Always inject the best ready proxy")
    p_run.add_argument("--transport", default=None, help="Prefer a specific transport name (e.g. warp)")
    p_run.add_argument("--dry-run", action="store_true", help="Print the command that would run without executing it")
    p_run.add_argument("--quiet", "-q", action="store_true", help="Suppress decision message on stderr")
    p_run.add_argument("command", nargs=argparse.REMAINDER, help="Command to execute (prefix with --)")

    p_daemon = sub.add_parser("daemon", help="Run headless background monitor with desktop notifications")
    p_daemon.add_argument("--interval", type=float, default=None, help="Socket poll interval in seconds")
    p_daemon.add_argument("--probe-interval", type=float, default=None, help="Periodic speed probe interval (0 to disable)")
    p_daemon.add_argument("--no-notify", action="store_true", help="Disable desktop notifications")

    p_prompt = sub.add_parser("prompt", help="Print compact status badge for shell prompt / tmux / status bar")
    p_prompt.add_argument("--max-age", type=float, default=60.0, help="Max cache age in seconds before quick refresh")

    p_init = sub.add_parser("init-config", help="Create annotated default config.toml")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing config file")

    p_proxy = sub.add_parser("proxy", help="Run smart auto-routing HTTP proxy / HTTP-to-SOCKS5 bridge")
    p_proxy.add_argument("--host", default=None, help="Bind host (default from config: 127.0.0.1)")
    p_proxy.add_argument("--port", type=int, default=None, help="Bind port (default from config: 40001)")
    p_proxy.add_argument(
        "--mode",
        choices=("smart", "bridge"),
        default=None,
        help="smart = IPv4-only via WARP/alt, IPv6/LAN direct; bridge = all external via WARP/alt",
    )
    p_proxy.add_argument("--verbose", "-v", action="store_true", help="Log every routing decision")
    p_proxy.add_argument(
        "--allow-non-loopback",
        action="store_true",
        help="Explicitly allow binding to a non-loopback address (WARNING: unauthenticated proxy)",
    )

    p_hist = sub.add_parser("history", help="View time-of-day probe history and hourly congestion stats")
    p_hist.add_argument("--limit", type=int, default=20, help="Number of recent probes to show (default: 20)")
    p_hist.add_argument("--by-hour", action="store_true", help="Aggregate average speeds and 464XLAT%% by hour of day")
    p_hist.add_argument("--csv", action="store_true", help="Export history as CSV")
    p_hist.add_argument("--json", action="store_true", help="Output JSON")

    sub.add_parser("doctor", help="Check dependencies, network stack, and configured transports")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    cfg = load_config(args.config)

    cmd = args.subcommand or "watch"
    if cmd == "watch":
        return run_watch_tui(
            cfg,
            interval=getattr(args, "interval", None),
            probe_on_start=getattr(args, "probe", False),
            notify=getattr(args, "notify", False),
        )
    if cmd == "status":
        return cmd_status(args, cfg)
    if cmd == "probe":
        return cmd_probe(args, cfg)
    if cmd == "check":
        return cmd_check(args, cfg)
    if cmd == "run":
        return cmd_run(args, cfg)
    if cmd == "daemon":
        return run_daemon_loop(
            cfg,
            interval=args.interval,
            probe_interval=args.probe_interval,
            notify=not args.no_notify,
        )
    if cmd == "prompt":
        return cmd_prompt(args, cfg)
    if cmd == "init-config":
        return cmd_init_config(args, cfg)
    if cmd == "proxy":
        return cmd_proxy(args, cfg)
    if cmd == "history":
        return cmd_history(args, cfg)
    if cmd == "doctor":
        return cmd_doctor(args, cfg)

    parser.print_help()
    return 1


def warp_auto_main(argv: list[str] | None = None) -> int:
    """Shorthand entrypoint `warp-auto <cmd...>` equivalent to `netpath-monitor run -- <cmd...>`."""
    raw = list(sys.argv[1:] if argv is None else argv)
    if not raw or raw[0] in ("-h", "--help"):
        print("Usage: warp-auto [--dry-run] [--force-proxy] [--transport NAME] [--] <command...>")
        print("Surgically injects HTTPS_PROXY=socks5h://127.0.0.1:40000 (or best ready alt proxy) only when 464XLAT hurts.")
        return 0
    return main(["run", *raw])


if __name__ == "__main__":
    raise SystemExit(main())
