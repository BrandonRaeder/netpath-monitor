"""Rich live terminal dashboard (with graceful plain-text fallback) for netpath-monitor."""

from __future__ import annotations

import select
import sys
import termios
import threading
import time
import tty
from datetime import datetime
from typing import Callable

from .advisor import MonitorSnapshot, evaluate_system
from .config import MonitorConfig
from .network import check_all_transports, detect_network_environment
from .probe import ProbeReport, run_speed_probe
from .security import redact_url_credentials
from .sockets import TransferTracker
from .state import DesktopNotifier, load_probe_cache, save_probe_cache, save_status_snapshot

try:
    from rich import box
    from rich.console import Console, Group
    from rich.live import Live
    from rich.markup import escape as rich_escape
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text

    HAS_RICH = True
except ImportError:
    HAS_RICH = False

    def rich_escape(text: str) -> str:  # type: ignore[misc]
        return text


def _fmt_age(ts: float) -> str:
    delta = max(0, int(time.time() - ts))
    if delta < 60:
        return f"{delta}s ago"
    if delta < 3600:
        return f"{delta // 60}m ago"
    return f"{delta // 3600}h {(delta % 3600) // 60}m ago"


def render_plain_snapshot(snap: MonitorSnapshot, probing: bool = False) -> str:
    """Plain-text rendering (used by `status` when non-rich or fallback)."""
    lines: list[str] = []
    lines.append(f"=== netpath-monitor [{snap.overall_status}] ===")
    lines.append(f"Verdict : {snap.banner}")
    env = snap.network
    net_bits = [
        f"IPv4={'yes' if env.has_ipv4 else 'no'}",
        f"IPv6={'yes' if env.has_ipv6 else 'no'}",
        f"NAT64={'yes (' + env.nat64_prefix + ')' if env.has_nat64_dns64 else 'no'}",
        f"T-Mobile={'likely' if env.is_tmobile_likely else 'no'}",
        f"464XLAT={'likely' if env.xlat_likely else 'no'}",
    ]
    if env.isp_hint:
        net_bits.append(f"ISP={env.isp_hint}")
    lines.append("Network : " + " | ".join(net_bits))

    lines.append("\nAlternate Transports:")
    for tr in snap.transports:
        st = "READY" if tr.ready else ("OFF" if not tr.enabled else "DOWN")
        loc = tr.proxy_url or tr.interface
        lines.append(f"  - [{st:5}] {tr.name} ({tr.kind}) {loc} :: {tr.detail}")
        if not tr.ready and tr.enabled and tr.start_hint:
            lines.append(f"            Start: {tr.start_hint}")

    lines.append("\nSpeed Probe" + (" (probing...)" if probing else "") + ":")
    if snap.probe:
        p = snap.probe
        lines.append(f"  Last run: {_fmt_age(p.timestamp)} | Verdict: {p.verdict}")
        if p.direct_ipv4:
            v4 = p.direct_ipv4
            lines.append(
                f"  Direct IPv4 : {v4.speed_mbps:6.1f} Mbps ({v4.speed_MBps:5.2f} MB/s) "
                f"{'OK' if v4.ok else 'FAIL: ' + v4.error}"
            )
        if p.direct_ipv6:
            v6 = p.direct_ipv6
            lines.append(
                f"  Direct IPv6 : {v6.speed_mbps:6.1f} Mbps ({v6.speed_MBps:5.2f} MB/s) "
                f"{'OK' if v6.ok else 'FAIL: ' + v6.error}"
            )
        for alt in p.alternates:
            lines.append(
                f"  Alt {alt.path_name:7} : {alt.speed_mbps:6.1f} Mbps ({alt.speed_MBps:5.2f} MB/s) "
                f"{'OK' if alt.ok else 'FAIL: ' + alt.error}"
            )
        if p.alt_vs_ipv4_ratio:
            lines.append(f"  Speedup     : {p.alt_vs_ipv4_ratio:.1f}x faster via {p.best_alternate} vs Direct IPv4")
    else:
        lines.append("  No probe yet (run `netpath-monitor probe` or press `p` in watch mode).")

    lines.append(f"\nActive Downloads (total RX {snap.total_rx_mbps:.1f} Mbps):")
    if snap.transfers:
        for t in snap.transfers:
            host = t.remote_hosts[0] if t.remote_hosts else (t.remote_ips[0] if t.remote_ips else "-")
            flag = "CLAT-CAP!" if t.is_clat_suspect else "OK"
            rtt = f"{t.avg_rtt_ms:.0f}ms" if t.avg_rtt_ms is not None else "-"
            lines.append(
                f"  PID {t.pid:<6} {t.process_name:<16} {t.family:<4} {t.via:<11} "
                f"{t.rx_MBps:6.2f} MB/s ({t.rx_mbps:5.1f} Mbps) rtt={rtt:<6} [{flag}] {host}"
            )
    else:
        lines.append("  (none above threshold)")

    lines.append("\nRecommendations:")
    for rec in snap.recommendations:
        lines.append(f"  [{rec.severity}] {rec.title}")
        lines.append(f"    {rec.reason}")
        if rec.surgical_command:
            lines.append(f"    Command: {rec.surgical_command}")
        if rec.start_hint:
            lines.append(f"    Start  : {rec.start_hint}")
    return "\n".join(lines)


def _short_error(err: str, limit: int = 38) -> str:
    clean = " ".join(err.split())
    if "Timeout" in clean or "timed out" in clean.lower():
        return "timeout"
    if "Could not resolve" in clean:
        return "DNS failed"
    return (clean[: limit - 1] + "…") if len(clean) > limit else clean


def _short_transport_detail(detail: str) -> str:
    # Condense verbose warp-cli strings into one clean line so the top panel never bounces height
    d = " ".join(detail.split())
    if "Status update: Connected" in d:
        proto = "SOCKS5" if "[SOCKS5]" in d else "proxy"
        if "Network: healthy" in d:
            return f"{proto} • Connected (healthy)"
        if "Network: unstable" in d:
            return f"{proto} • Connected (unstable)"
        return f"{proto} • Connected"
    if len(d) > 42:
        return d[:41] + "…"
    return d


def build_rich_renderable(snap: MonitorSnapshot, probing: bool = False, interactive: bool = True) -> Group:
    """Build Rich renderable layout for TUI and rich status display."""
    status_styles = {
        "OK": "bold green",
        "XLAT_BOTTLENECK": "bold yellow",
        "ACTION_NEEDED": "bold red",
        "PROXY_DOWN": "bold magenta",
    }
    banner_style = status_styles.get(snap.overall_status, "bold white")
    now_str = datetime.now().strftime("%H:%M:%S")
    footer_hint = "  [dim](keys: [bold]p[/bold]=probe now  [bold]q[/bold]=quit)[/dim]" if interactive else ""
    header = Panel(
        Text.from_markup(
            f"[{banner_style}]{rich_escape(snap.banner)}[/{banner_style}]\n[dim]Updated {now_str}[/dim]{footer_hint}"
        ),
        title="netpath-monitor — T-Mobile 464XLAT & WARP/VPN Advisor",
        border_style=banner_style.split()[-1],
    )

    # Top grid: Network/Probe + Transports side by side
    top_grid = Table.grid(expand=True, padding=(0, 1))
    top_grid.add_column(ratio=1)
    top_grid.add_column(ratio=1)

    # Left: Network & Probe
    env = snap.network
    net_table = Table(show_header=False, box=None, padding=(0, 1), expand=True)
    net_table.add_column("Key", style="bold cyan", no_wrap=True, min_width=11)
    net_table.add_column("Val", ratio=1, overflow="ellipsis", no_wrap=True)
    net_table.add_row(
        "Stack",
        f"v4:{'[green]ok[/green]' if env.has_ipv4 else '[red]no[/red]'}({rich_escape(env.default_v4_dev or '-')}) "
        f"v6:{'[green]ok[/green]' if env.has_ipv6 else '[yellow]no[/yellow]'}({rich_escape(env.default_v6_dev or '-')})",
    )
    xlat_tag = "[yellow]LIKELY (464XLAT/TMO)[/yellow]" if env.xlat_likely else "[green]Not detected[/green]"
    if env.has_nat64_dns64:
        xlat_tag += f" [dim]{rich_escape(env.nat64_prefix)}[/dim]"
    net_table.add_row("464XLAT", xlat_tag)
    if env.isp_hint:
        net_table.add_row("ISP", rich_escape(env.isp_hint))
    if env.vpn_interfaces:
        net_table.add_row("VPN Ifaces", rich_escape(", ".join(env.vpn_interfaces)))

    if probing:
        net_table.add_row("Speed Probe", "[bold cyan]Running live benchmark...[/bold cyan]")
    elif snap.probe:
        p = snap.probe
        v4_s = (
            f"{p.direct_ipv4.speed_MBps:.2f} MB/s ({p.direct_ipv4.speed_mbps:.1f}M)"
            if (p.direct_ipv4 and p.direct_ipv4.ok)
            else f"[red]FAIL ({rich_escape(_short_error(p.direct_ipv4.error if p.direct_ipv4 else 'n/a'))})[/red]"
        )
        v6_s = (
            f"{p.direct_ipv6.speed_MBps:.2f} MB/s ({p.direct_ipv6.speed_mbps:.1f}M)"
            if (p.direct_ipv6 and p.direct_ipv6.ok)
            else f"[dim]n/a ({rich_escape(_short_error(p.direct_ipv6.error))})[/dim]" if p.direct_ipv6 else "[dim]n/a[/dim]"
        )
        net_table.add_row("Direct IPv4", v4_s)
        net_table.add_row("Direct IPv6", v6_s)
        for alt in p.alternates:
            alt_s = (
                f"[green]{alt.speed_MBps:.2f} MB/s ({alt.speed_mbps:.1f}M)[/green]"
                if alt.ok
                else f"[red]FAIL ({rich_escape(_short_error(alt.error))})[/red]"
            )
            net_table.add_row(f"Alt ({rich_escape(alt.path_name)})", alt_s)
        ratio_bits = []
        if p.alt_vs_ipv4_ratio:
            ratio_bits.append(f"[bold green]{p.alt_vs_ipv4_ratio:.1f}x[/bold green] {rich_escape(p.best_alternate)}")
        if p.ipv6_vs_ipv4_ratio:
            ratio_bits.append(f"{p.ipv6_vs_ipv4_ratio:.1f}x IPv6")
        ratio_txt = " | ".join(ratio_bits) if ratio_bits else rich_escape(p.verdict)
        net_table.add_row("Verdict", f"{ratio_txt} [dim]({_fmt_age(p.timestamp)})[/dim]")
    else:
        net_table.add_row("Speed Probe", "[dim]None yet — press 'p' to probe[/dim]")

    # Right: Alternate Transports
    tr_table = Table(show_header=True, header_style="bold", box=None, padding=(0, 1), expand=True)
    tr_table.add_column("Name", style="bold", no_wrap=True, min_width=6)
    tr_table.add_column("State", no_wrap=True, min_width=5)
    tr_table.add_column("Endpoint / Info", ratio=1, overflow="ellipsis", no_wrap=True)
    for tr in snap.transports:
        if not tr.enabled:
            st = "[dim]OFF[/dim]"
        elif tr.ready:
            st = "[bold green]READY[/bold green]"
        else:
            st = "[bold red]DOWN[/bold red]"
        endpoint = redact_url_credentials(tr.proxy_url) or tr.interface or "-"
        lat = f" ({tr.latency_ms:.1f}ms)" if tr.latency_ms is not None else ""
        tr_table.add_row(
            rich_escape(tr.name),
            st,
            f"{rich_escape(endpoint)}{lat}\n[dim]{rich_escape(_short_transport_detail(tr.detail))}[/dim]",
        )

    top_grid.add_row(
        Panel(net_table, title="Network & Path Benchmark", border_style="cyan"),
        Panel(tr_table, title="Alternate Transports", border_style="blue"),
    )

    # Active Transfers Table — SIMPLE_HEAD + pad_edge=False keeps all columns crisp at 80-120 cols
    xf_table = Table(expand=True, show_header=True, header_style="bold", box=box.SIMPLE_HEAD, pad_edge=False, padding=(0, 1))
    xf_table.add_column("PID", justify="right", no_wrap=True)
    xf_table.add_column("Proc", no_wrap=True, max_width=10, overflow="ellipsis")
    xf_table.add_column("IP", justify="center", no_wrap=True)
    xf_table.add_column("Path", no_wrap=True, max_width=7, overflow="ellipsis")
    xf_table.add_column("#", justify="right", no_wrap=True)
    xf_table.add_column("Speed", justify="right", no_wrap=True)
    xf_table.add_column("RTT", justify="right", no_wrap=True)
    xf_table.add_column("Target", ratio=2, min_width=14, no_wrap=True, overflow="ellipsis")
    xf_table.add_column("Status", no_wrap=True)

    if snap.transfers:
        for t in snap.transfers:
            host = (
                t.remote_hosts[0]
                if t.remote_hosts
                else (t.remote_ips[0] if t.remote_ips else "-")
            )
            rtt_s = f"{t.avg_rtt_ms:.0f}ms" if t.avg_rtt_ms is not None else "-"
            short_via = t.via.replace("proxy:", "") if t.via.startswith("proxy:") else t.via
            via_style = f"[green]{short_via}[/green]" if t.via != "direct" else short_via
            ip_style = "[yellow]v4[/yellow]" if t.family == "ipv4" else "[cyan]v6[/cyan]"
            if t.is_clat_suspect:
                verdict = f"[bold red]CLAT {t.throttled_duration_s:.0f}s→WARP[/bold red]"
            elif t.via != "direct":
                verdict = "[green]BYPASSED[/green]"
            elif t.family == "ipv6":
                verdict = "[cyan]IPv6 OK[/cyan]"
            elif t.throttled_duration_s > 0:
                verdict = f"[yellow]check {t.throttled_duration_s:.0f}s[/yellow]"
            else:
                verdict = "[green]OK[/green]"

            xf_table.add_row(
                str(t.pid),
                rich_escape(t.process_name),
                ip_style,
                via_style,
                str(t.connection_count),
                f"{t.rx_MBps:.2f}MB/s ({t.rx_mbps:.1f}M)",
                rtt_s,
                rich_escape(host),
                verdict,
            )
    else:
        xf_table.add_row("-", "[dim]idle[/dim]", "-", "-", "-", "-", "-", "[dim]No active downloads[/dim]", "-")

    xf_panel = Panel(
        xf_table,
        title=f"Active Downloads (Total RX: {snap.total_rx_mbps:.1f} Mbps)",
        border_style="white",
    )

    # Recommendations Panel
    rec_lines: list[str] = []
    for rec in snap.recommendations:
        color = {
            "ACTION_RECOMMENDED": "bold red",
            "PROXY_DOWN": "bold magenta",
            "ADVISORY": "bold yellow",
            "OK": "bold green",
        }.get(rec.severity, "white")
        rec_lines.append(f"[{color}]• {rich_escape(rec.title)}[/{color}]")
        rec_lines.append(f"  {rich_escape(rec.reason)}")
        if rec.surgical_command:
            rec_lines.append(f"  [bold cyan]Surgical fix:[/bold cyan] [white]{rich_escape(rec.surgical_command)}[/white]")
        if rec.start_hint:
            rec_lines.append(f"  [bold magenta]Start proxy:[/bold magenta] [white]{rich_escape(rec.start_hint)}[/white]")
    rec_panel = Panel(
        Text.from_markup("\n".join(rec_lines)),
        title="Surgical Routing Recommendations",
        border_style="green" if snap.overall_status == "OK" else "yellow",
    )

    return Group(header, top_grid, xf_panel, rec_panel)


def run_watch_tui(
    cfg: MonitorConfig,
    interval: float | None = None,
    probe_on_start: bool = False,
    notify: bool = False,
) -> int:
    """Interactive live monitor loop."""
    poll_s = interval or cfg.thresholds.poll_interval_seconds
    tracker = TransferTracker(cfg)
    notifier = DesktopNotifier(
        enabled=notify and cfg.notifications_enabled,
        cooldown_seconds=cfg.thresholds.notify_cooldown_seconds,
    )

    env = detect_network_environment(check_isp=cfg.isp_check_enabled)
    transports = check_all_transports(cfg.transports)
    probe_lock = threading.Lock()
    probe_state: dict[str, object] = {
        "report": load_probe_cache(cfg.cache_dir, max_age_seconds=cfg.thresholds.probe_cache_ttl_seconds),
        "running": False,
    }

    def trigger_probe() -> None:
        with probe_lock:
            if probe_state["running"]:
                return
            probe_state["running"] = True

        def _worker() -> None:
            try:
                cur_tr = check_all_transports(cfg.transports)
                rep = run_speed_probe(cfg, cur_tr)
                save_probe_cache(cfg.cache_dir, rep)
                with probe_lock:
                    probe_state["report"] = rep
            finally:
                with probe_lock:
                    probe_state["running"] = False

        threading.Thread(target=_worker, daemon=True).start()

    if probe_on_start:
        trigger_probe()

    last_env_refresh = time.monotonic()
    last_tr_refresh = time.monotonic()

    def next_snapshot() -> tuple[MonitorSnapshot, bool]:
        nonlocal env, transports, last_env_refresh, last_tr_refresh
        now = time.monotonic()
        if (now - last_env_refresh) >= 30.0:
            env = detect_network_environment(check_isp=False)
            last_env_refresh = now
        if (now - last_tr_refresh) >= 6.0:
            transports = check_all_transports(cfg.transports)
            last_tr_refresh = now

        transfers, total_rx = tracker.poll_once(vpn_ips=env.vpn_ips)
        with probe_lock:
            cur_probe = probe_state["report"]
            is_probing = bool(probe_state["running"])

        snap = evaluate_system(
            cfg=cfg,
            env=env,
            transports=transports,
            probe=cur_probe if isinstance(cur_probe, ProbeReport) else None,
            transfers=transfers,
            total_rx_mbps=total_rx,
        )
        save_status_snapshot(cfg.cache_dir, snap)
        for rec in snap.recommendations:
            notifier.notify_recommendation(rec)
        return snap, is_probing

    # Prime first socket sample so deltas are ready immediately
    tracker.poll_once(vpn_ips=env.vpn_ips)

    is_tty = sys.stdin.isatty() and sys.stdout.isatty()
    old_tty_settings = None
    if is_tty:
        try:
            old_tty_settings = termios.tcgetattr(sys.stdin.fileno())
            tty.setcbreak(sys.stdin.fileno())
        except termios.error:
            old_tty_settings = None

    def poll_keypress(wait_s: float) -> str:
        deadline = time.monotonic() + wait_s
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                return ""
            if not is_tty:
                time.sleep(rem)
                return ""
            r, _, _ = select.select([sys.stdin], [], [], min(0.15, rem))
            if r:
                ch = sys.stdin.read(1)
                return ch.lower()

    try:
        if HAS_RICH:
            console = Console()
            snap, is_probing = next_snapshot()
            with Live(build_rich_renderable(snap, probing=is_probing, interactive=is_tty), console=console, refresh_per_second=4, screen=True) as live:
                while True:
                    key = poll_keypress(poll_s)
                    if key == "q":
                        break
                    if key == "p":
                        trigger_probe()
                    snap, is_probing = next_snapshot()
                    live.update(build_rich_renderable(snap, probing=is_probing, interactive=is_tty))
        else:
            while True:
                snap, is_probing = next_snapshot()
                sys.stdout.write("\033[2J\033[H" + render_plain_snapshot(snap, probing=is_probing) + "\n")
                sys.stdout.flush()
                key = poll_keypress(poll_s)
                if key == "q":
                    break
                if key == "p":
                    trigger_probe()
    except KeyboardInterrupt:
        pass
    finally:
        if old_tty_settings is not None:
            try:
                termios.tcsetattr(sys.stdin.fileno(), termios.TCSADRAIN, old_tty_settings)
            except termios.error:
                pass
    return 0


def run_daemon_loop(
    cfg: MonitorConfig,
    interval: float | None = None,
    probe_interval: float | None = None,
    notify: bool = True,
    max_ticks: int | None = None,
    on_tick: Callable[[MonitorSnapshot], None] | None = None,
) -> int:
    """Headless background watcher for systemd --user: updates status.json & sends desktop alerts."""
    poll_s = interval or cfg.thresholds.poll_interval_seconds
    probe_every = probe_interval if probe_interval is not None else cfg.thresholds.daemon_probe_interval_seconds
    tracker = TransferTracker(cfg)
    notifier = DesktopNotifier(
        enabled=notify and cfg.notifications_enabled,
        cooldown_seconds=cfg.thresholds.notify_cooldown_seconds,
    )

    env = detect_network_environment(check_isp=cfg.isp_check_enabled)
    transports = check_all_transports(cfg.transports)
    probe_report = load_probe_cache(cfg.cache_dir, max_age_seconds=cfg.thresholds.probe_cache_ttl_seconds)

    last_env_refresh = time.monotonic()
    last_tr_refresh = time.monotonic()
    last_probe_at = probe_report.timestamp if probe_report else 0.0

    # Prime baseline sample
    tracker.poll_once(vpn_ips=env.vpn_ips)
    ticks = 0
    try:
        while True:
            time.sleep(poll_s)
            now_mono = time.monotonic()
            now_wall = time.time()

            if (now_mono - last_env_refresh) >= 60.0:
                env = detect_network_environment(check_isp=False)
                last_env_refresh = now_mono
            if (now_mono - last_tr_refresh) >= 10.0:
                transports = check_all_transports(cfg.transports)
                last_tr_refresh = now_mono

            transfers, total_rx = tracker.poll_once(vpn_ips=env.vpn_ips)

            # Periodic low-impact probe when link is not busy
            if probe_every > 0 and (now_wall - last_probe_at) >= probe_every and total_rx < cfg.thresholds.busy_link_mbps:
                probe_report = run_speed_probe(cfg, transports)
                save_probe_cache(cfg.cache_dir, probe_report)
                last_probe_at = now_wall

            snap = evaluate_system(
                cfg=cfg,
                env=env,
                transports=transports,
                probe=probe_report,
                transfers=transfers,
                total_rx_mbps=total_rx,
            )
            save_status_snapshot(cfg.cache_dir, snap)
            for rec in snap.recommendations:
                notifier.notify_recommendation(rec)

            if on_tick:
                on_tick(snap)

            ticks += 1
            if max_ticks is not None and ticks >= max_ticks:
                break
    except KeyboardInterrupt:
        pass
    return 0
