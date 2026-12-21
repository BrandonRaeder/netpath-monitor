"""Configuration schema and TOML loader for netpath-monitor."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_CONFIG_DIR = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "netpath-monitor"
DEFAULT_CACHE_DIR = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "netpath-monitor"
DEFAULT_CONFIG_PATH = DEFAULT_CONFIG_DIR / "config.toml"


@dataclass
class TransportConfig:
    """An alternate egress transport (Cloudflare WARP proxy, SOCKS5 proxy, WireGuard/VPN)."""

    name: str
    kind: str  # "http_proxy", "socks5_proxy", "vpn_interface"
    priority: int = 10
    proxy_url: str = ""
    host: str = "127.0.0.1"
    port: int = 0
    interface: str = ""
    warp_cli: bool = False
    env_vars: list[str] = field(default_factory=lambda: ["HTTPS_PROXY", "HTTP_PROXY"])
    start_hint: str = ""
    enabled: bool = True


@dataclass
class ThresholdConfig:
    """Detection thresholds for T-Mobile 464XLAT / IPv4 throttling."""

    # Active transfer detection (aggregated per PID for direct IPv4 flows)
    clat_suspect_min_mbps: float = 1.0  # Ignore idle/trickle traffic below ~125 KB/s
    clat_suspect_max_mbps: float = 16.0  # T-Mobile CLAT typically caps around 8-12 Mbps
    sustained_seconds: float = 4.0  # Must stay throttled for this long before recommending
    active_transfer_min_mbps: float = 0.25  # Minimum speed to show in active transfers table

    # Active speed probe comparison
    probe_bytes: int = 4_000_000  # 4 MB probe (~0.15s at 28 MB/s)
    probe_timeout_seconds: float = 10.0
    ipv4_slow_mbps: float = 20.0  # Direct IPv4 below this is considered slow
    speed_ratio_threshold: float = 2.0  # Alt/IPv6 must be >= 2.0x faster than IPv4
    probe_cache_ttl_seconds: float = 900.0  # Reuse probe result for 15 minutes

    # Polling & notification limits
    poll_interval_seconds: float = 2.0
    daemon_probe_interval_seconds: float = 900.0
    notify_cooldown_seconds: float = 180.0
    busy_link_mbps: float = 12.0  # Skip periodic background probes if link is busy


@dataclass
class ProxyConfig:
    """Built-in local smart HTTP proxy / HTTP-to-SOCKS5 bridge settings."""

    listen_host: str = "127.0.0.1"
    listen_port: int = 40001
    mode: str = "smart"  # "smart" (auto-route IPv4-only -> WARP, IPv6 -> direct) or "bridge" (all -> upstream)


@dataclass
class MonitorConfig:
    """Top-level configuration."""

    probe_url: str = "https://speed.cloudflare.com/__down?bytes={bytes}"
    probe_fallback_urls: list[str] = field(
        default_factory=lambda: [
            "https://proof.ovh.net/files/10Mb.dat",
        ]
    )
    isp_check_enabled: bool = True
    notifications_enabled: bool = True
    thresholds: ThresholdConfig = field(default_factory=ThresholdConfig)
    proxy: ProxyConfig = field(default_factory=ProxyConfig)
    transports: list[TransportConfig] = field(default_factory=list)
    ipv4_only_host_hints: list[str] = field(
        default_factory=lambda: [
            "cas-server.xethub.hf.co",
            "*.xethub.hf.co",
            "us.aws.cdn.hf.co",
            "*.cdn.hf.co",
            "cdn-lfs.hf.co",
            "cdn-lfs-us-1.hf.co",
            "cdn-lfs-eu-1.hf.co",
            "objects.githubusercontent.com",
            "release-assets.githubusercontent.com",
            "*.s3.amazonaws.com",
            "*.s3.us-east-1.amazonaws.com",
            "*.s3.us-west-2.amazonaws.com",
        ]
    )
    hf_tool_hints: list[str] = field(
        default_factory=lambda: [
            "hf",
            "huggingface-cli",
            "xet",
            "transformers",
            "datasets-cli",
        ]
    )
    cache_dir: Path = field(default_factory=lambda: DEFAULT_CACHE_DIR)


def default_transports() -> list[TransportConfig]:
    """Default alternate transports: Cloudflare WARP local SOCKS5 proxy on :40000."""
    return [
        TransportConfig(
            name="warp",
            kind="socks5_proxy",
            priority=10,
            proxy_url="socks5h://127.0.0.1:40000",
            host="127.0.0.1",
            port=40000,
            warp_cli=True,
            env_vars=["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"],
            start_hint="warp-cli mode proxy && warp-cli proxy port 40000 && warp-cli connect",
            enabled=True,
        )
    ]


def default_config() -> MonitorConfig:
    return MonitorConfig(transports=default_transports())


def _parse_transport(raw: dict[str, Any]) -> TransportConfig:
    proxy_url = str(raw.get("proxy_url", ""))
    host = str(raw.get("host", "127.0.0.1"))
    port = int(raw.get("port", 0))
    if proxy_url and port == 0:
        # Parse host:port from proxy_url like http://127.0.0.1:40000
        cleaned = proxy_url.split("://", 1)[-1].split("/", 1)[0]
        if "@" in cleaned:
            cleaned = cleaned.rsplit("@", 1)[-1]
        if ":" in cleaned:
            h, p = cleaned.rsplit(":", 1)
            host = h.strip("[]")
            try:
                port = int(p)
            except ValueError:
                port = 0
    return TransportConfig(
        name=str(raw.get("name", "alt-proxy")),
        kind=str(raw.get("kind", "http_proxy")),
        priority=int(raw.get("priority", 50)),
        proxy_url=proxy_url,
        host=host,
        port=port,
        interface=str(raw.get("interface", "")),
        warp_cli=bool(raw.get("warp_cli", False)),
        env_vars=[str(v) for v in raw.get("env_vars", ["HTTPS_PROXY", "HTTP_PROXY"])],
        start_hint=str(raw.get("start_hint", "")),
        enabled=bool(raw.get("enabled", True)),
    )


def load_config(path: Path | str | None = None) -> MonitorConfig:
    """Load config from TOML file, merging onto sensible defaults."""
    cfg = default_config()
    target = Path(path) if path else DEFAULT_CONFIG_PATH
    if not target.exists():
        return cfg

    with target.open("rb") as fh:
        data = tomllib.load(fh)

    general = data.get("general", {})
    if "probe_url" in general:
        cfg.probe_url = str(general["probe_url"])
    if "probe_fallback_urls" in general:
        cfg.probe_fallback_urls = [str(u) for u in general["probe_fallback_urls"]]
    if "isp_check_enabled" in general:
        cfg.isp_check_enabled = bool(general["isp_check_enabled"])
    if "notifications_enabled" in general:
        cfg.notifications_enabled = bool(general["notifications_enabled"])
    if "cache_dir" in general:
        cfg.cache_dir = Path(os.path.expanduser(str(general["cache_dir"])))

    th = data.get("thresholds", {})
    t = cfg.thresholds
    for attr in (
        "clat_suspect_min_mbps",
        "clat_suspect_max_mbps",
        "sustained_seconds",
        "active_transfer_min_mbps",
        "probe_timeout_seconds",
        "ipv4_slow_mbps",
        "speed_ratio_threshold",
        "probe_cache_ttl_seconds",
        "poll_interval_seconds",
        "daemon_probe_interval_seconds",
        "notify_cooldown_seconds",
        "busy_link_mbps",
    ):
        if attr in th:
            setattr(t, attr, float(th[attr]))
    if "probe_bytes" in th:
        t.probe_bytes = int(th["probe_bytes"])

    px = data.get("proxy", {})
    if "listen_host" in px:
        cfg.proxy.listen_host = str(px["listen_host"])
    if "listen_port" in px:
        cfg.proxy.listen_port = int(px["listen_port"])
    if "mode" in px and str(px["mode"]) in ("smart", "bridge"):
        cfg.proxy.mode = str(px["mode"])

    if "ipv4_only_host_hints" in general:
        cfg.ipv4_only_host_hints = [str(h) for h in general["ipv4_only_host_hints"]]
    if "hf_tool_hints" in general:
        cfg.hf_tool_hints = [str(h) for h in general["hf_tool_hints"]]

    raw_transports = data.get("transports")
    if isinstance(raw_transports, list) and raw_transports:
        cfg.transports = sorted(
            [_parse_transport(item) for item in raw_transports],
            key=lambda tr: tr.priority,
        )

    return cfg


SAMPLE_CONFIG_TOML = """# netpath-monitor configuration
# Detects T-Mobile 464XLAT / IPv4 bottlenecks and recommends surgical WARP/VPN proxy routing.

[general]
probe_url = "https://speed.cloudflare.com/__down?bytes={bytes}"
probe_fallback_urls = ["https://proof.ovh.net/files/10Mb.dat"]
isp_check_enabled = true
notifications_enabled = true

# Known IPv4-only / 464XLAT-sensitive hosts (DNS A/AAAA is still checked dynamically)
ipv4_only_host_hints = [
  "cas-server.xethub.hf.co",
  "*.xethub.hf.co",
  "us.aws.cdn.hf.co",
  "*.cdn.hf.co",
  "cdn-lfs.hf.co",
  "cdn-lfs-us-1.hf.co",
  "cdn-lfs-eu-1.hf.co",
  "objects.githubusercontent.com",
  "release-assets.githubusercontent.com",
  "*.s3.amazonaws.com",
]

# CLI tools known to fetch large blobs from IPv4-only CDN endpoints (e.g. HF Xet)
hf_tool_hints = ["hf", "huggingface-cli", "xet", "transformers", "datasets-cli"]

[thresholds]
# Direct IPv4 download band indicating a T-Mobile CLAT (~10 Mbps) bottleneck
clat_suspect_min_mbps = 1.0
clat_suspect_max_mbps = 16.0
sustained_seconds = 4.0
active_transfer_min_mbps = 0.25

# Active speed comparison probe settings
probe_bytes = 4000000
probe_timeout_seconds = 10.0
ipv4_slow_mbps = 20.0
speed_ratio_threshold = 2.0
probe_cache_ttl_seconds = 900.0

# Daemon / TUI polling & desktop notifications
poll_interval_seconds = 2.0
daemon_probe_interval_seconds = 900.0
notify_cooldown_seconds = 180.0
busy_link_mbps = 12.0

# Built-in smart HTTP proxy / HTTP-to-SOCKS5 bridge (`netpath-monitor proxy`)
# Point any app at HTTPS_PROXY=http://127.0.0.1:40001 (works with Python httpx/requests without socksio!)
[proxy]
listen_host = "127.0.0.1"
listen_port = 40001
mode = "smart" # "smart" = IPv4-only via WARP/alt, IPv6/LAN direct | "bridge" = all external via WARP/alt

# Alternate transports, tried in priority order (lower number = higher priority)
[[transports]]
name = "warp"
kind = "socks5_proxy"
priority = 10
proxy_url = "socks5h://127.0.0.1:40000"
warp_cli = true
env_vars = ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"]
start_hint = "warp-cli mode proxy && warp-cli proxy port 40000 && warp-cli connect"
enabled = true

# Example alternate SOCKS5 / VPN proxy (uncomment to enable as fallback)
# [[transports]]
# name = "mullvad-socks"
# kind = "socks5_proxy"
# priority = 20
# proxy_url = "socks5h://127.0.0.1:1080"
# env_vars = ["ALL_PROXY", "HTTPS_PROXY", "HTTP_PROXY"]
# start_hint = "mullvad connect"
# enabled = false

# Example WireGuard interface transport (uncomment to monitor)
# [[transports]]
# name = "wg0"
# kind = "vpn_interface"
# priority = 30
# interface = "wg0"
# start_hint = "sudo wg-quick up wg0"
# enabled = false
"""


def write_default_config(path: Path | str | None = None, force: bool = False) -> Path:
    """Write the annotated default TOML config to disk with 0o600 permissions."""
    from .security import write_private_text

    target = Path(path) if path else DEFAULT_CONFIG_PATH
    if target.exists() and not force:
        return target
    write_private_text(target, SAMPLE_CONFIG_TOML, append=False)
    return target
