"""Decision engine: recommends when to use WARP / alternate VPN and builds surgical commands."""

from __future__ import annotations

import os
import re
import shlex
from dataclasses import asdict, dataclass, field
from typing import Any

from .config import MonitorConfig
from .network import HostClassification, NetworkEnv, TransportStatus, classify_host, extract_hostname, host_matches_hints
from .probe import ProbeReport
from .security import redact_url_credentials
from .sockets import ProcessTransfer

_URL_RE = re.compile(r"https?://[^\s'\"<>]+")


@dataclass
class Recommendation:
    severity: str  # "OK", "ADVISORY", "ACTION_RECOMMENDED", "PROXY_DOWN"
    title: str
    reason: str
    transport_name: str = ""
    proxy_url: str = ""
    surgical_command: str = ""
    env_prefix: str = ""
    start_hint: str = ""
    pid: int = 0
    process_name: str = ""
    remote_target: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["proxy_url"] = redact_url_credentials(self.proxy_url)
        return d


@dataclass
class MonitorSnapshot:
    overall_status: str  # "OK", "XLAT_BOTTLENECK", "ACTION_NEEDED", "PROXY_DOWN"
    banner: str
    network: NetworkEnv
    transports: list[TransportStatus]
    probe: ProbeReport | None
    transfers: list[ProcessTransfer]
    total_rx_mbps: float
    recommendations: list[Recommendation] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "overall_status": self.overall_status,
            "banner": self.banner,
            "network": self.network.to_dict(),
            "transports": [t.to_dict() for t in self.transports],
            "probe": self.probe.to_dict() if self.probe else None,
            "transfers": [t.to_dict() for t in self.transfers],
            "total_rx_mbps": self.total_rx_mbps,
            "recommendations": [r.to_dict() for r in self.recommendations],
        }


def select_best_proxy_transport(
    transports: list[TransportStatus],
    probe: ProbeReport | None = None,
    preferred_name: str | None = None,
) -> TransportStatus | None:
    """Pick the best ready proxy transport, skipping any transport probed slower than Direct IPv4."""
    ready_proxies = [
        t for t in transports if t.enabled and t.ready and t.kind in ("http_proxy", "socks5_proxy") and t.proxy_url
    ]
    if not ready_proxies:
        return None

    # Filter out transports that were explicitly probed and found broken or slower than Direct IPv4
    if probe and probe.alternates:
        v4_mbps = probe.direct_ipv4.speed_mbps if (probe.direct_ipv4 and probe.direct_ipv4.ok) else 0.0
        probed_by_name = {a.path_name: a for a in probe.alternates}
        filtered: list[TransportStatus] = []
        for t in ready_proxies:
            p_res = probed_by_name.get(t.name)
            if p_res is None:
                filtered.append(t)
            elif p_res.ok and (v4_mbps <= 0 or p_res.speed_mbps > v4_mbps * 1.1):
                filtered.append(t)
        ready_proxies = filtered
        if not ready_proxies:
            return None

    if preferred_name:
        for t in ready_proxies:
            if t.name == preferred_name:
                return t
    if probe and probe.best_alternate:
        for t in ready_proxies:
            if t.name == probe.best_alternate:
                return t
    return sorted(ready_proxies, key=lambda t: t.priority)[0]


def select_primary_configured_transport(transports: list[TransportStatus]) -> TransportStatus | None:
    enabled = [t for t in transports if t.enabled]
    if not enabled:
        return None
    return sorted(enabled, key=lambda t: t.priority)[0]


def format_env_prefix(transport: TransportStatus) -> str:
    if not transport.proxy_url:
        return ""
    vars_to_set = transport.env_vars or ["HTTPS_PROXY"]
    primary = "HTTPS_PROXY" if "HTTPS_PROXY" in vars_to_set else vars_to_set[0]
    return f"{primary}={redact_url_credentials(transport.proxy_url)}"


def build_surgical_command(transport: TransportStatus, cmdline: str) -> str:
    prefix = format_env_prefix(transport)
    if not prefix:
        return ""
    if cmdline.strip():
        return f"{prefix} {cmdline.strip()}"
    return f"{prefix} <your-download-command>"


def _is_bottleneck_environment(env: NetworkEnv, probe: ProbeReport | None) -> bool:
    if probe and probe.verdict in ("BOTTLENECK_CONFIRMED", "IPV4_DEGRADED_NO_ALT"):
        return True
    if probe and probe.verdict == "ALL_FAST":
        return False
    return env.xlat_likely or env.is_tmobile_likely


def evaluate_system(
    cfg: MonitorConfig,
    env: NetworkEnv,
    transports: list[TransportStatus],
    probe: ProbeReport | None,
    transfers: list[ProcessTransfer],
    total_rx_mbps: float,
) -> MonitorSnapshot:
    """Produce live recommendations and overall monitor verdict."""
    best_proxy = select_best_proxy_transport(transports, probe)
    any_proxy_online = any(
        t.enabled and t.ready and t.kind in ("http_proxy", "socks5_proxy") and t.proxy_url for t in transports
    )
    primary_cfg = select_primary_configured_transport(transports)
    bottleneck_env = _is_bottleneck_environment(env, probe)

    recommendations: list[Recommendation] = []
    has_active_throttled = False

    # 1. Check live transfers for sustained direct IPv4 throttling
    for tr in transfers:
        if not tr.is_clat_suspect or tr.rx_mbps < cfg.thresholds.active_transfer_min_mbps:
            continue

        # Also check if any remote host/URL matches known IPv4-only hints
        target_label = (
            tr.remote_hosts[0]
            if tr.remote_hosts
            else (extract_hostname(tr.detected_urls[0]) if tr.detected_urls else (tr.remote_ips[0] if tr.remote_ips else "unknown"))
        )
        known_hit = any(host_matches_hints(h, cfg.ipv4_only_host_hints) for h in tr.remote_hosts) or any(
            host_matches_hints(extract_hostname(u), cfg.ipv4_only_host_hints) for u in tr.detected_urls
        )

        # Trigger if we are on T-Mobile/464XLAT OR probe confirmed bottleneck OR known IPv4-only CDN hit
        if not (bottleneck_env or known_hit):
            continue

        has_active_throttled = True
        speed_note = f"{tr.rx_mbps:.1f} Mbps ({tr.rx_MBps:.2f} MB/s) for {tr.throttled_duration_s:.0f}s"
        ratio_note = ""
        if probe and probe.alt_vs_ipv4_ratio and probe.best_alternate:
            ratio_note = f" ({probe.best_alternate} tested {probe.best_alternate_mbps:.0f} Mbps / {probe.alt_vs_ipv4_ratio:.1f}x faster)"

        if best_proxy:
            recommendations.append(
                Recommendation(
                    severity="ACTION_RECOMMENDED",
                    title=f"Use {best_proxy.name} for {tr.process_name} (PID {tr.pid})",
                    reason=f"Direct IPv4 download from {target_label} capped at {speed_note}{ratio_note}.",
                    transport_name=best_proxy.name,
                    proxy_url=best_proxy.proxy_url,
                    env_prefix=format_env_prefix(best_proxy),
                    surgical_command=build_surgical_command(best_proxy, tr.cmdline),
                    pid=tr.pid,
                    process_name=tr.process_name,
                    remote_target=target_label,
                )
            )
        else:
            start_hint = primary_cfg.start_hint if primary_cfg else "warp-cli mode proxy && warp-cli proxy port 40000 && warp-cli connect"
            recommendations.append(
                Recommendation(
                    severity="PROXY_DOWN",
                    title=f"Start WARP/alternate VPN for {tr.process_name} (PID {tr.pid})",
                    reason=f"Direct IPv4 download from {target_label} capped at {speed_note}, and no alternate proxy is ready.",
                    transport_name=primary_cfg.name if primary_cfg else "warp",
                    start_hint=start_hint,
                    pid=tr.pid,
                    process_name=tr.process_name,
                    remote_target=target_label,
                )
            )

    # 2. General environment / probe advisory when no active transfer is throttled yet
    if not recommendations:
        if probe and probe.verdict == "BOTTLENECK_CONFIRMED":
            if best_proxy:
                recommendations.append(
                    Recommendation(
                        severity="ADVISORY",
                        title=f"464XLAT bottleneck active — keep {best_proxy.name} surgical for IPv4-only downloads",
                        reason=probe.summary,
                        transport_name=best_proxy.name,
                        proxy_url=best_proxy.proxy_url,
                        env_prefix=format_env_prefix(best_proxy),
                        surgical_command=f"{format_env_prefix(best_proxy)} <download-command>",
                    )
                )
        elif probe and probe.verdict == "IPV4_DEGRADED_NO_ALT":
            if any_proxy_online:
                recommendations.append(
                    Recommendation(
                        severity="PROXY_DOWN",
                        title="IPv4 throttled, and active alternate proxy is currently degraded",
                        reason=probe.summary,
                        transport_name=primary_cfg.name if primary_cfg else "warp",
                    )
                )
            else:
                recommendations.append(
                    Recommendation(
                        severity="PROXY_DOWN",
                        title="IPv4 throttled, but WARP / alternate proxy is offline",
                        reason=probe.summary,
                        transport_name=primary_cfg.name if primary_cfg else "warp",
                        start_hint=primary_cfg.start_hint if primary_cfg else "",
                    )
                )
        elif env.xlat_likely:
            if best_proxy:
                recommendations.append(
                    Recommendation(
                        severity="ADVISORY",
                        title=f"T-Mobile / 464XLAT detected — {best_proxy.name} ready for IPv4-only hosts",
                        reason=(
                            f"Use {format_env_prefix(best_proxy)} on IPv4-only endpoints (e.g. HF Xet / S3). "
                            "Dual-stack IPv6 downloads can stay direct."
                        ),
                        transport_name=best_proxy.name,
                        proxy_url=best_proxy.proxy_url,
                        env_prefix=format_env_prefix(best_proxy),
                        surgical_command=f"{format_env_prefix(best_proxy)} <download-command>",
                    )
                )
            elif primary_cfg:
                recommendations.append(
                    Recommendation(
                        severity="PROXY_DOWN",
                        title=f"T-Mobile / 464XLAT detected, but {primary_cfg.name} is offline",
                        reason="Start your alternate proxy so IPv4-only downloads can bypass the ~10 Mbps CLAT cap.",
                        transport_name=primary_cfg.name,
                        start_hint=primary_cfg.start_hint,
                    )
                )
        else:
            recommendations.append(
                Recommendation(
                    severity="OK",
                    title="Direct path looks healthy",
                    reason=probe.summary if (probe and probe.summary) else "No T-Mobile 464XLAT bottleneck detected.",
                )
            )

    # Compute top-level banner & status
    if has_active_throttled:
        if best_proxy:
            overall = "ACTION_NEEDED"
            banner = f"BOTTLENECKED IPv4 DOWNLOAD DETECTED — USE {format_env_prefix(best_proxy)}"
        else:
            overall = "PROXY_DOWN"
            banner = "BOTTLENECKED IPv4 DOWNLOAD DETECTED — START WARP/ALT PROXY"
    elif probe and probe.verdict == "BOTTLENECK_CONFIRMED":
        overall = "XLAT_BOTTLENECK"
        banner = (
            f"464XLAT ACTIVE ({probe.direct_ipv4.speed_mbps:.1f} Mbps IPv4 vs {probe.best_alternate_mbps:.1f} Mbps {probe.best_alternate}) "  # type: ignore[union-attr]
            f"— SURGICAL {format_env_prefix(best_proxy) if best_proxy else 'WARP'} FOR IPv4-ONLY HOSTS"
        )
    elif probe and probe.verdict == "IPV4_DEGRADED_NO_ALT":
        overall = "PROXY_DOWN"
        banner = (
            "464XLAT BOTTLENECK ACTIVE — ACTIVE PROXY DEGRADED (TRY ALT VPN)"
            if any_proxy_online
            else "464XLAT BOTTLENECK ACTIVE — NO ALTERNATE PROXY READY"
        )
    elif env.xlat_likely:
        overall = "XLAT_BOTTLENECK"
        banner = (
            f"T-MOBILE / 464XLAT NETWORK — {best_proxy.name.upper()} READY ({best_proxy.proxy_url})"
            if best_proxy
            else "T-MOBILE / 464XLAT NETWORK — WARP/ALT PROXY OFFLINE"
        )
    else:
        overall = "OK"
        banner = "DIRECT NETWORK OK — NO PROXY NEEDED"

    return MonitorSnapshot(
        overall_status=overall,
        banner=banner,
        network=env,
        transports=transports,
        probe=probe,
        transfers=transfers,
        total_rx_mbps=total_rx_mbps,
        recommendations=recommendations,
    )


def evaluate_host_advice(
    cfg: MonitorConfig,
    host_info: HostClassification,
    env: NetworkEnv,
    transports: list[TransportStatus],
    probe: ProbeReport | None = None,
) -> Recommendation:
    """Advise whether a specific hostname/URL should use direct routing or surgical WARP/VPN."""
    best_proxy = select_best_proxy_transport(transports, probe)
    any_proxy_online = any(
        t.enabled and t.ready and t.kind in ("http_proxy", "socks5_proxy") and t.proxy_url for t in transports
    )
    primary_cfg = select_primary_configured_transport(transports)
    bottleneck_env = _is_bottleneck_environment(env, probe)

    if host_info.ip_mode == "ipv4_only" or (host_info.ip_mode == "unresolved" and host_info.matches_known_hint):
        if best_proxy:
            env_note = (
                "T-Mobile/464XLAT bottleneck active"
                if bottleneck_env
                else "host is IPv4-only (will hit CLAT whenever on T-Mobile/464XLAT)"
            )
            return Recommendation(
                severity="ACTION_RECOMMENDED" if bottleneck_env else "ADVISORY",
                title=f"USE {best_proxy.name.upper()} for {host_info.host}",
                reason=f"{host_info.host} has A records only (no AAAA) and {env_note}.",
                transport_name=best_proxy.name,
                proxy_url=best_proxy.proxy_url,
                env_prefix=format_env_prefix(best_proxy),
                surgical_command=f"{format_env_prefix(best_proxy)} <download-command>",
                remote_target=host_info.host,
            )
        any_proxy_online = any(
            t.enabled and t.ready and t.kind in ("http_proxy", "socks5_proxy") and t.proxy_url for t in transports
        )
        if any_proxy_online:
            return Recommendation(
                severity="PROXY_DOWN",
                title=f"IPv4-only host ({host_info.host}), but active proxy is degraded",
                reason=(
                    f"{host_info.host} has no AAAA (IPv6) record (464XLAT risk), and your last probe showed "
                    "the active proxy was slower than Direct IPv4 — try an alternate VPN/proxy or re-run `probe`."
                ),
                transport_name=primary_cfg.name if primary_cfg else "warp",
                remote_target=host_info.host,
            )
        return Recommendation(
            severity="PROXY_DOWN",
            title=f"IPv4-only host ({host_info.host}), but no alternate proxy is ready",
            reason=f"{host_info.host} has no AAAA (IPv6) record and will route through 464XLAT on T-Mobile.",
            transport_name=primary_cfg.name if primary_cfg else "warp",
            start_hint=primary_cfg.start_hint if primary_cfg else "",
            remote_target=host_info.host,
        )

    if host_info.ip_mode in ("dual_stack", "ipv6_only"):
        return Recommendation(
            severity="OK",
            title=f"DIRECT OK for {host_info.host}",
            reason=(
                f"{host_info.host} supports IPv6 ({len(host_info.ipv6_addrs)} AAAA record(s)) and bypasses "
                "T-Mobile's 464XLAT CLAT layer directly."
            ),
            remote_target=host_info.host,
        )

    return Recommendation(
        severity="ADVISORY",
        title=f"Could not resolve {host_info.host}",
        reason=host_info.error or "DNS lookup returned no A or AAAA records.",
        remote_target=host_info.host,
    )


@dataclass
class RunDecision:
    use_proxy: bool
    transport: TransportStatus | None
    reason: str
    injected_env: dict[str, str] = field(default_factory=dict)
    inspected_hosts: list[HostClassification] = field(default_factory=list)


def decide_for_command(
    argv: list[str],
    cfg: MonitorConfig,
    env: NetworkEnv,
    transports: list[TransportStatus],
    probe: ProbeReport | None = None,
    force_proxy: bool = False,
    preferred_transport: str | None = None,
) -> RunDecision:
    """Decide whether `netpath-monitor run -- <argv>` should surgically inject proxy env vars."""
    best_proxy = select_best_proxy_transport(transports, probe, preferred_name=preferred_transport)
    if not best_proxy:
        return RunDecision(
            use_proxy=False,
            transport=None,
            reason="No healthy alternate proxy transport available; running directly.",
        )

    if force_proxy:
        injected = _build_proxy_env_dict(best_proxy)
        return RunDecision(
            use_proxy=True,
            transport=best_proxy,
            reason=f"Forced proxy via {best_proxy.name} ({best_proxy.proxy_url}).",
            injected_env=injected,
        )

    # Check if command is a known HF / Xet tool that always pulls blobs from IPv4-only endpoints
    exe = os.path.basename(argv[0]) if argv else ""
    joined = " ".join(argv)
    is_hf_tool = exe in cfg.hf_tool_hints or any(
        token in joined for token in ("huggingface_hub", "hf_hub_download", "snapshot_download", "xethub.hf.co", "cdn.hf.co")
    )

    urls = _URL_RE.findall(joined)
    inspected: list[HostClassification] = []
    has_ipv4_only_target = False
    for u in urls:
        info = classify_host(u, cfg.ipv4_only_host_hints)
        inspected.append(info)
        if info.ip_mode == "ipv4_only" or (info.ip_mode == "unresolved" and info.matches_known_hint):
            has_ipv4_only_target = True

    bottleneck_env = _is_bottleneck_environment(env, probe)

    if not bottleneck_env and probe and probe.verdict == "ALL_FAST":
        return RunDecision(
            use_proxy=False,
            transport=best_proxy,
            reason=f"Recent probe showed Direct IPv4 is fast ({probe.direct_ipv4.speed_mbps:.1f} Mbps); running directly.",  # type: ignore[union-attr]
            inspected_hosts=inspected,
        )

    if has_ipv4_only_target and (bottleneck_env or probe is None):
        v4_hosts = [h.host for h in inspected if h.ip_mode == "ipv4_only" or h.matches_known_hint]
        return RunDecision(
            use_proxy=True,
            transport=best_proxy,
            reason=f"IPv4-only target ({', '.join(v4_hosts)}) detected on 464XLAT/unprobed network -> routing via {best_proxy.name}.",
            injected_env=_build_proxy_env_dict(best_proxy),
            inspected_hosts=inspected,
        )

    if is_hf_tool and bottleneck_env:
        return RunDecision(
            use_proxy=True,
            transport=best_proxy,
            reason=f"HuggingFace/Xet tool (`{exe}`) pulls from IPv4-only CDN endpoints while 464XLAT is active -> routing via {best_proxy.name}.",
            injected_env=_build_proxy_env_dict(best_proxy),
            inspected_hosts=inspected,
        )

    if inspected and all(h.ip_mode in ("dual_stack", "ipv6_only") for h in inspected):
        return RunDecision(
            use_proxy=False,
            transport=best_proxy,
            reason="All target hosts support IPv6 (bypass CLAT natively); running directly.",
            inspected_hosts=inspected,
        )

    if probe and probe.verdict == "BOTTLENECK_CONFIRMED" and not inspected:
        return RunDecision(
            use_proxy=True,
            transport=best_proxy,
            reason=f"Confirmed 464XLAT bottleneck ({probe.alt_vs_ipv4_ratio}x via {best_proxy.name}); routing command via {best_proxy.name}.",
            injected_env=_build_proxy_env_dict(best_proxy),
            inspected_hosts=inspected,
        )

    return RunDecision(
        use_proxy=False,
        transport=best_proxy,
        reason="No 464XLAT bottleneck trigger matched; running directly.",
        inspected_hosts=inspected,
    )


def _build_proxy_env_dict(transport: TransportStatus) -> dict[str, str]:
    out: dict[str, str] = {}
    for var in transport.env_vars or ["HTTPS_PROXY", "HTTP_PROXY"]:
        out[var] = transport.proxy_url
        out[var.lower()] = transport.proxy_url
    return out


def shell_join(argv: list[str]) -> str:
    return " ".join(shlex.quote(a) for a in argv)
