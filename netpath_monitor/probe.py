"""Active speed & latency probes comparing Direct IPv4, Direct IPv6, and WARP/alt transports."""

from __future__ import annotations

import shutil
import subprocess
import time
from dataclasses import asdict, dataclass, field
from typing import Any

from .config import MonitorConfig
from .network import TransportStatus
from .security import is_valid_http_url


@dataclass
class PathProbeResult:
    path_name: str  # "direct_ipv4", "direct_ipv6", or transport name e.g. "warp"
    kind: str  # "direct_ipv4", "direct_ipv6", "http_proxy", "socks5_proxy", "vpn_interface"
    ok: bool = False
    speed_Bps: float = 0.0
    speed_MBps: float = 0.0
    speed_mbps: float = 0.0
    bytes_downloaded: int = 0
    connect_ms: float = 0.0
    ttfb_ms: float = 0.0
    http_code: int = 0
    remote_ip: str = ""
    url: str = ""
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ProbeReport:
    timestamp: float = field(default_factory=time.time)
    probe_url: str = ""
    direct_ipv4: PathProbeResult | None = None
    direct_ipv6: PathProbeResult | None = None
    alternates: list[PathProbeResult] = field(default_factory=list)
    best_alternate: str = ""
    best_alternate_mbps: float = 0.0
    ipv6_vs_ipv4_ratio: float | None = None
    alt_vs_ipv4_ratio: float | None = None
    verdict: str = "UNAVAILABLE"
    # Verdicts:
    # - BOTTLENECK_CONFIRMED: IPv4 is slow and WARP/alt (or IPv6) is much faster
    # - IPV4_DEGRADED_NO_ALT: IPv4 is slow, IPv6 is fast, but no working alt proxy/VPN
    # - ALL_FAST: IPv4 is fast enough, no workaround needed
    # - ALL_SLOW: Both IPv4 and IPv6/alt are slow (general link/tower congestion)
    # - UNAVAILABLE: Probe failed / offline
    summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProbeReport:
        def _mk(d: dict[str, Any] | None) -> PathProbeResult | None:
            return PathProbeResult(**d) if isinstance(d, dict) else None

        return cls(
            timestamp=float(data.get("timestamp", 0.0)),
            probe_url=str(data.get("probe_url", "")),
            direct_ipv4=_mk(data.get("direct_ipv4")),
            direct_ipv6=_mk(data.get("direct_ipv6")),
            alternates=[PathProbeResult(**a) for a in data.get("alternates", []) if isinstance(a, dict)],
            best_alternate=str(data.get("best_alternate", "")),
            best_alternate_mbps=float(data.get("best_alternate_mbps", 0.0)),
            ipv6_vs_ipv4_ratio=data.get("ipv6_vs_ipv4_ratio"),
            alt_vs_ipv4_ratio=data.get("alt_vs_ipv4_ratio"),
            verdict=str(data.get("verdict", "UNAVAILABLE")),
            summary=str(data.get("summary", "")),
        )


def parse_curl_metrics(stdout: str, path_name: str, kind: str, url: str) -> PathProbeResult:
    """Parse `-w '%{speed_download} %{time_connect} %{time_starttransfer} %{size_download} %{http_code} %{remote_ip}'`."""
    parts = stdout.strip().split()
    if len(parts) < 5:
        return PathProbeResult(path_name=path_name, kind=kind, ok=False, url=url, error=f"unexpected curl output: {stdout!r}")
    try:
        speed_bps_bytes = float(parts[0])
        connect_s = float(parts[1])
        ttfb_s = float(parts[2])
        size_bytes = int(float(parts[3]))
        http_code = int(parts[4])
        remote_ip = parts[5] if len(parts) > 5 else ""
    except ValueError as exc:
        return PathProbeResult(path_name=path_name, kind=kind, ok=False, url=url, error=f"parse error: {exc}")

    ok = (200 <= http_code < 400) and size_bytes > 0 and speed_bps_bytes > 0
    return PathProbeResult(
        path_name=path_name,
        kind=kind,
        ok=ok,
        speed_Bps=round(speed_bps_bytes, 1),
        speed_MBps=round(speed_bps_bytes / 1_000_000.0, 2),
        speed_mbps=round((speed_bps_bytes * 8.0) / 1_000_000.0, 2),
        bytes_downloaded=size_bytes,
        connect_ms=round(connect_s * 1000.0, 1),
        ttfb_ms=round(ttfb_s * 1000.0, 1),
        http_code=http_code,
        remote_ip=remote_ip,
        url=url,
        error="" if ok else f"HTTP {http_code}, {size_bytes} bytes",
    )


def _curl_probe(
    url: str,
    path_name: str,
    kind: str,
    timeout: float,
    extra_args: list[str],
    clear_proxy_env: bool = True,
) -> PathProbeResult:
    if not shutil.which("curl"):
        return PathProbeResult(path_name=path_name, kind=kind, ok=False, url=url, error="curl not installed")

    if not is_valid_http_url(url):
        return PathProbeResult(path_name=path_name, kind=kind, ok=False, url=url, error="invalid or non-HTTP(S) URL")

    cmd = [
        "curl",
        "-sS",
        "-L",
        "-o",
        "/dev/null",
        "--proto",
        "=http,https",
        "--proto-redir",
        "=http,https",
        "--connect-timeout",
        str(min(5.0, timeout)),
        "--max-time",
        str(timeout),
        "-w",
        "%{speed_download} %{time_connect} %{time_starttransfer} %{size_download} %{http_code} %{remote_ip}",
        *extra_args,
        "--",
        url,
    ]
    env = None
    if clear_proxy_env:
        import os

        env = {
            k: v
            for k, v in os.environ.items()
            if k.lower() not in ("http_proxy", "https_proxy", "all_proxy", "no_proxy")
        }

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 2.0, env=env, check=False)
    except subprocess.TimeoutExpired:
        return PathProbeResult(path_name=path_name, kind=kind, ok=False, url=url, error="probe timed out")
    except OSError as exc:
        return PathProbeResult(path_name=path_name, kind=kind, ok=False, url=url, error=str(exc))

    # Note: curl exit code 28 = max-time reached. If it still downloaded significant data
    # (common when IPv4 is severely throttled at ~10 Mbps for a 10MB file), curl still writes -w stats!
    result = parse_curl_metrics(proc.stdout, path_name=path_name, kind=kind, url=url)
    if proc.returncode == 28 and result.bytes_downloaded >= 200_000 and result.speed_Bps > 0:
        result.ok = True
        result.error = "partial (capped by max-time)"
        return result
    if proc.returncode != 0 and not result.ok:
        err = proc.stderr.strip().splitlines()[-1] if proc.stderr.strip() else f"curl exit {proc.returncode}"
        result.error = err
    return result


def evaluate_probe_report(
    direct_v4: PathProbeResult | None,
    direct_v6: PathProbeResult | None,
    alternates: list[PathProbeResult],
    ipv4_slow_mbps: float = 20.0,
    speed_ratio_threshold: float = 2.0,
    probe_url: str = "",
) -> ProbeReport:
    """Compute speedup ratios and 464XLAT bottleneck verdict from probe results."""
    report = ProbeReport(
        probe_url=probe_url,
        direct_ipv4=direct_v4,
        direct_ipv6=direct_v6,
        alternates=alternates,
    )

    ok_alts = [a for a in alternates if a.ok and a.speed_mbps > 0]
    if ok_alts:
        best_alt = max(ok_alts, key=lambda a: a.speed_mbps)
        report.best_alternate = best_alt.path_name
        report.best_alternate_mbps = best_alt.speed_mbps

    v4_ok = bool(direct_v4 and direct_v4.ok and direct_v4.speed_mbps > 0)
    v6_ok = bool(direct_v6 and direct_v6.ok and direct_v6.speed_mbps > 0)

    if v4_ok and v6_ok and direct_v4 and direct_v6:
        report.ipv6_vs_ipv4_ratio = round(direct_v6.speed_mbps / direct_v4.speed_mbps, 2)
    if v4_ok and report.best_alternate_mbps > 0 and direct_v4:
        report.alt_vs_ipv4_ratio = round(report.best_alternate_mbps / direct_v4.speed_mbps, 2)

    if not v4_ok and not v6_ok and not ok_alts:
        report.verdict = "UNAVAILABLE"
        report.summary = "All probes failed (offline or blocked)."
        return report

    if not v4_ok and (v6_ok or ok_alts):
        report.verdict = "BOTTLENECK_CONFIRMED" if ok_alts else "IPV4_DEGRADED_NO_ALT"
        report.summary = (
            f"Direct IPv4 probe failed while {'alternate ' + report.best_alternate if ok_alts else 'IPv6'} succeeded."
        )
        return report

    assert direct_v4 is not None
    v4_mbps = direct_v4.speed_mbps
    v4_slow = v4_mbps <= ipv4_slow_mbps
    alt_much_faster = (report.alt_vs_ipv4_ratio or 0.0) >= speed_ratio_threshold
    v6_much_faster = (report.ipv6_vs_ipv4_ratio or 0.0) >= speed_ratio_threshold

    if v4_slow and alt_much_faster:
        report.verdict = "BOTTLENECK_CONFIRMED"
        report.summary = (
            f"T-Mobile 464XLAT/IPv4 bottleneck active: Direct IPv4={v4_mbps:.1f} Mbps ({direct_v4.speed_MBps:.2f} MB/s) "
            f"vs {report.best_alternate}={report.best_alternate_mbps:.1f} Mbps ({report.alt_vs_ipv4_ratio:.1f}x faster)."
        )
    elif v4_slow and v6_much_faster:
        alt_ratio = report.alt_vs_ipv4_ratio or 0.0
        if ok_alts and alt_ratio >= 1.25:
            report.verdict = "BOTTLENECK_CONFIRMED"
            report.summary = (
                f"IPv4 capped at {v4_mbps:.1f} Mbps while IPv6 gets {direct_v6.speed_mbps:.1f} Mbps "  # type: ignore[union-attr]
                f"({report.ipv6_vs_ipv4_ratio:.1f}x); {report.best_alternate} gives {report.best_alternate_mbps:.1f} Mbps "
                f"({alt_ratio:.1f}x vs IPv4)."
            )
        elif ok_alts:
            report.verdict = "IPV4_DEGRADED_NO_ALT"
            report.summary = (
                f"IPv4 capped at {v4_mbps:.1f} Mbps while IPv6 gets {direct_v6.speed_mbps:.1f} Mbps "  # type: ignore[union-attr]
                f"({report.ipv6_vs_ipv4_ratio:.1f}x), but {report.best_alternate} is degraded "
                f"({report.best_alternate_mbps:.1f} Mbps / {alt_ratio:.2f}x vs IPv4) — try an alternate VPN/proxy."
            )
        else:
            report.verdict = "IPV4_DEGRADED_NO_ALT"
            report.summary = (
                f"IPv4 capped at {v4_mbps:.1f} Mbps while IPv6 gets {direct_v6.speed_mbps:.1f} Mbps "  # type: ignore[union-attr]
                f"({report.ipv6_vs_ipv4_ratio:.1f}x), but no alternate WARP/VPN proxy is active."
            )
    elif not v4_slow:
        report.verdict = "ALL_FAST"
        if alt_much_faster:
            report.summary = (
                f"Direct IPv4 is healthy ({v4_mbps:.1f} Mbps), though {report.best_alternate} is faster "
                f"({report.best_alternate_mbps:.1f} Mbps, {report.alt_vs_ipv4_ratio:.1f}x)."
            )
        else:
            report.summary = f"Direct IPv4 is healthy at {v4_mbps:.1f} Mbps ({direct_v4.speed_MBps:.2f} MB/s)."
    else:
        report.verdict = "ALL_SLOW"
        report.summary = (
            f"Direct IPv4 ({v4_mbps:.1f} Mbps) and alternate paths are similarly slow — likely general link congestion, not just 464XLAT."
        )

    return report


def run_speed_probe(
    cfg: MonitorConfig,
    transports: list[TransportStatus],
    url_override: str | None = None,
    probe_bytes: int | None = None,
) -> ProbeReport:
    """Run active direct IPv4, direct IPv6, and healthy alternate transport probes."""
    nbytes = probe_bytes or cfg.thresholds.probe_bytes
    timeout = cfg.thresholds.probe_timeout_seconds

    candidate_urls = (
        [url_override]
        if url_override
        else [cfg.probe_url.format(bytes=nbytes), *[u.format(bytes=nbytes) for u in cfg.probe_fallback_urls]]
    )

    chosen_url = candidate_urls[0]
    direct_v4: PathProbeResult | None = None
    direct_v6: PathProbeResult | None = None

    for url in candidate_urls:
        chosen_url = url
        direct_v4 = _curl_probe(url, "direct_ipv4", "direct_ipv4", timeout, ["-4"])
        direct_v6 = _curl_probe(url, "direct_ipv6", "direct_ipv6", timeout, ["-6"])
        if direct_v4.ok or direct_v6.ok:
            break

    alternates: list[PathProbeResult] = []
    for tr in transports:
        if not tr.enabled or not tr.ready:
            continue
        if tr.kind in ("http_proxy", "socks5_proxy") and tr.proxy_url:
            res = _curl_probe(chosen_url, tr.name, tr.kind, timeout, ["--proxy", tr.proxy_url])
            alternates.append(res)
        elif tr.kind == "vpn_interface" and tr.interface:
            res = _curl_probe(chosen_url, tr.name, tr.kind, timeout, ["--interface", tr.interface])
            alternates.append(res)

    return evaluate_probe_report(
        direct_v4=direct_v4,
        direct_v6=direct_v6,
        alternates=alternates,
        ipv4_slow_mbps=cfg.thresholds.ipv4_slow_mbps,
        speed_ratio_threshold=cfg.thresholds.speed_ratio_threshold,
        probe_url=chosen_url,
    )
