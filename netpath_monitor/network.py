"""Network environment detection, 464XLAT/T-Mobile heuristics, DNS A/AAAA classification,
and alternate transport (WARP / VPN / proxy) health checks.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import json
import shutil
import socket
import subprocess
import time
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import urlparse

from .config import TransportConfig
from .security import redact_url_credentials

# Well-known T-Mobile US / Metro / T-Mobile Home Internet IPv6 allocations
TMOBILE_IPV6_PREFIXES = (
    ipaddress.ip_network("2607:fb90::/28"),  # Covers 2607:fb90:: through 2607:fb9f::
    ipaddress.ip_network("2607:7700::/32"),
    ipaddress.ip_network("2607:fc20::/32"),
)

# RFC 6052 Well-Known NAT64 prefix
WELL_KNOWN_NAT64 = ipaddress.ip_network("64:ff9b::/96")

VPN_INTERFACE_PREFIXES = ("wg", "tun", "tap", "tailscale", "mullvad", "CloudflareWARP", "warp", "nordlynx", "proton")


@dataclass
class NetworkEnv:
    has_ipv4: bool = False
    has_ipv6: bool = False
    default_v4_dev: str = ""
    default_v6_dev: str = ""
    global_ipv6_addrs: list[str] = field(default_factory=list)
    global_ipv4_addrs: list[str] = field(default_factory=list)
    vpn_interfaces: list[str] = field(default_factory=list)
    vpn_ips: list[str] = field(default_factory=list)
    has_clat_interface: bool = False
    has_nat64_dns64: bool = False
    nat64_prefix: str = ""
    tmobile_ipv6_match: bool = False
    isp_hint: str = ""
    is_tmobile_likely: bool = False
    xlat_likely: bool = False
    reasons: list[str] = field(default_factory=list)
    checked_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class HostClassification:
    host: str
    ipv4_addrs: list[str] = field(default_factory=list)
    ipv6_addrs: list[str] = field(default_factory=list)
    ip_mode: str = "unresolved"  # "ipv4_only", "dual_stack", "ipv6_only", "unresolved"
    matches_known_hint: bool = False
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class TransportStatus:
    name: str
    kind: str
    priority: int
    proxy_url: str
    interface: str
    enabled: bool
    reachable: bool
    ready: bool
    detail: str
    start_hint: str
    env_vars: list[str] = field(default_factory=list)
    latency_ms: float | None = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["proxy_url"] = redact_url_credentials(self.proxy_url)
        return d


def _run_cmd(cmd: list[str], timeout: float = 3.0) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
        return 127, "", str(exc)


def parse_ip_addr_json(raw_json: str) -> dict[str, Any]:
    """Parse `ip -j addr` output into structured network info."""
    result: dict[str, Any] = {
        "global_ipv4": [],
        "global_ipv6": [],
        "vpn_interfaces": [],
        "vpn_ips": [],
        "has_clat": False,
        "tmobile_ipv6": False,
    }
    try:
        ifaces = json.loads(raw_json)
    except json.JSONDecodeError:
        return result

    for iface in ifaces:
        ifname = str(iface.get("ifname", ""))
        operstate = str(iface.get("operstate", "")).upper()
        flags = set(iface.get("flags", []))
        if ifname == "lo" or "LOOPBACK" in flags:
            continue

        lower_name = ifname.lower()
        if lower_name.startswith(("clat", "v4-", "464")):
            result["has_clat"] = True

        is_vpn = any(ifname.startswith(pref) or lower_name.startswith(pref.lower()) for pref in VPN_INTERFACE_PREFIXES)
        iface_is_up = operstate in ("UP", "UNKNOWN") and "UP" in flags
        if is_vpn and iface_is_up:
            result["vpn_interfaces"].append(ifname)

        for info in iface.get("addr_info", []):
            local = str(info.get("local", ""))
            scope = str(info.get("scope", ""))
            family = str(info.get("family", ""))
            if not local:
                continue
            if is_vpn and iface_is_up:
                result["vpn_ips"].append(local)
                continue
            if scope != "global":
                continue
            try:
                ip_obj = ipaddress.ip_address(local)
            except ValueError:
                continue
            if family == "inet" and not ip_obj.is_loopback:
                result["global_ipv4"].append(local)
            elif family == "inet6" and isinstance(ip_obj, ipaddress.IPv6Address):
                # Prefer true global unicast (e.g. 2607:...) ahead of ULA (fd00::/8)
                if ip_obj.is_global:
                    result["global_ipv6"].insert(0, local)
                else:
                    result["global_ipv6"].append(local)
                for net in TMOBILE_IPV6_PREFIXES:
                    if ip_obj in net:
                        result["tmobile_ipv6"] = True
                        break
    return result


def parse_default_route_dev(raw_json: str) -> str:
    try:
        routes = json.loads(raw_json)
    except json.JSONDecodeError:
        return ""
    for route in routes:
        if route.get("dst") in ("default", "0.0.0.0/0", "::/0"):
            dev = route.get("dev")
            if dev:
                return str(dev)
    return ""


def detect_nat64_dns64() -> tuple[bool, str]:
    """RFC 7050 NAT64/DNS64 detection via ipv4only.arpa AAAA synthesis."""
    try:
        infos = socket.getaddrinfo("ipv4only.arpa", None, socket.AF_INET6)
    except OSError:
        return False, ""

    for info in infos:
        addr = info[4][0]
        try:
            v6 = ipaddress.IPv6Address(addr)
        except ValueError:
            continue
        # ipv4only.arpa resolves to 192.0.0.170 and 192.0.0.171 -> last 32 bits c000:00aa / c000:00ab
        if v6 in WELL_KNOWN_NAT64:
            return True, "64:ff9b::/96"
        # Carrier-specific NAT64 prefix still embeds 192.0.0.170/171
        suffix = int(v6) & 0xFFFFFFFF
        if suffix in (0xC00000AA, 0xC00000AB):
            prefix = ipaddress.IPv6Network((int(v6) & ~0xFFFFFFFF, 96))
            return True, str(prefix)
    return False, ""


def detect_isp_hint(timeout: float = 2.5) -> str:
    """Best-effort, non-fatal ISP detection via ipinfo.io or Cloudflare trace."""
    if not shutil.which("curl"):
        return ""
    # Try ipinfo.io/org first (tiny 1-line response like "AS21928 T-Mobile USA, Inc.")
    rc, out, _ = _run_cmd(["curl", "-fsS", "--max-time", str(timeout), "https://ipinfo.io/org"], timeout=timeout + 1.0)
    if rc == 0 and out.strip():
        return out.strip().splitlines()[0][:120]
    return ""


def detect_network_environment(check_isp: bool = False) -> NetworkEnv:
    """Inspect local interfaces, default routes, NAT64/DNS64, and T-Mobile 464XLAT signals."""
    env = NetworkEnv()

    rc_addr, out_addr, _ = _run_cmd(["ip", "-j", "addr"], timeout=2.0)
    if rc_addr == 0 and out_addr.strip():
        parsed = parse_ip_addr_json(out_addr)
        env.global_ipv4_addrs = parsed["global_ipv4"]
        env.global_ipv6_addrs = parsed["global_ipv6"]
        env.vpn_interfaces = parsed["vpn_interfaces"]
        env.vpn_ips = parsed["vpn_ips"]
        env.has_clat_interface = parsed["has_clat"]
        env.tmobile_ipv6_match = parsed["tmobile_ipv6"]

    rc_v4, out_v4, _ = _run_cmd(["ip", "-j", "-4", "route", "show", "default"], timeout=2.0)
    if rc_v4 == 0:
        env.default_v4_dev = parse_default_route_dev(out_v4)
        env.has_ipv4 = bool(env.default_v4_dev) or bool(env.global_ipv4_addrs)

    rc_v6, out_v6, _ = _run_cmd(["ip", "-j", "-6", "route", "show", "default"], timeout=2.0)
    if rc_v6 == 0:
        env.default_v6_dev = parse_default_route_dev(out_v6)
        env.has_ipv6 = bool(env.default_v6_dev) or bool(env.global_ipv6_addrs)

    nat64, prefix = detect_nat64_dns64()
    env.has_nat64_dns64 = nat64
    env.nat64_prefix = prefix

    if check_isp and (env.has_ipv4 or env.has_ipv6):
        env.isp_hint = detect_isp_hint()

    reasons: list[str] = []
    if env.tmobile_ipv6_match:
        reasons.append("Global IPv6 matches T-Mobile US prefix")
    if env.isp_hint and ("t-mobile" in env.isp_hint.lower() or "as21928" in env.isp_hint.lower()):
        reasons.append(f"ISP detected as {env.isp_hint}")
    if env.has_clat_interface:
        reasons.append("Local CLAT/464XLAT interface present")
    if env.has_nat64_dns64:
        reasons.append(f"DNS64/NAT64 active ({env.nat64_prefix})")
    if env.has_ipv6 and env.default_v4_dev and env.global_ipv4_addrs:
        # Check for CGNAT / RFC 6598 100.64.0.0/10 or RFC 1918 behind T-Mobile gateway
        for ip_str in env.global_ipv4_addrs:
            try:
                v4 = ipaddress.IPv4Address(ip_str)
                if v4 in ipaddress.IPv4Network("100.64.0.0/10"):
                    reasons.append(f"CGNAT IPv4 address ({ip_str})")
                    break
            except ValueError:
                pass

    env.is_tmobile_likely = env.tmobile_ipv6_match or (
        bool(env.isp_hint) and ("t-mobile" in env.isp_hint.lower() or "as21928" in env.isp_hint.lower())
    )
    env.xlat_likely = env.has_clat_interface or env.has_nat64_dns64 or (env.is_tmobile_likely and env.has_ipv6)
    env.reasons = reasons
    return env


def extract_hostname(host_or_url: str) -> str:
    """Extract clean hostname from a URL or bare host[:port]."""
    raw = host_or_url.strip()
    if "://" in raw:
        parsed = urlparse(raw)
        return (parsed.hostname or "").strip().lower()
    # Strip path if user passed "cas-server.xethub.hf.co/foo"
    raw = raw.split("/", 1)[0]
    if raw.startswith("[") and "]" in raw:
        return raw[1 : raw.index("]")].lower()
    if ":" in raw:
        raw = raw.rsplit(":", 1)[0]
    return raw.strip().lower()


def host_matches_hints(hostname: str, hints: list[str]) -> bool:
    h = hostname.lower()
    for pat in hints:
        if fnmatch.fnmatch(h, pat.lower()):
            return True
    return False


def classify_host(host_or_url: str, known_hints: list[str] | None = None) -> HostClassification:
    """Resolve DNS A and AAAA records for a host to determine if it is IPv4-only."""
    hostname = extract_hostname(host_or_url)
    res = HostClassification(host=hostname)
    if known_hints:
        res.matches_known_hint = host_matches_hints(hostname, known_hints)
    if not hostname:
        res.error = "Empty hostname"
        return res

    # If it's already an IP literal
    try:
        ip_obj = ipaddress.ip_address(hostname)
        if isinstance(ip_obj, ipaddress.IPv4Address):
            res.ipv4_addrs = [hostname]
            res.ip_mode = "ipv4_only"
        else:
            res.ipv6_addrs = [hostname]
            res.ip_mode = "ipv6_only"
        return res
    except ValueError:
        pass

    v4_set: list[str] = []
    v6_set: list[str] = []
    errors: list[str] = []

    try:
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET, socket.SOCK_STREAM):
            ip = info[4][0]
            if ip not in v4_set:
                v4_set.append(ip)
    except OSError as exc:
        errors.append(f"A: {exc}")

    try:
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET6, socket.SOCK_STREAM):
            ip = info[4][0]
            if ip not in v6_set:
                v6_set.append(ip)
    except OSError as exc:
        errors.append(f"AAAA: {exc}")

    res.ipv4_addrs = v4_set
    res.ipv6_addrs = v6_set
    if v4_set and v6_set:
        res.ip_mode = "dual_stack"
    elif v4_set and not v6_set:
        res.ip_mode = "ipv4_only"
    elif v6_set and not v4_set:
        res.ip_mode = "ipv6_only"
    else:
        res.ip_mode = "unresolved"
        res.error = "; ".join(errors)
    return res


def parse_warp_cli_status(output: str) -> tuple[bool, str]:
    """Parse `warp-cli status` output into (connected, short_summary)."""
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    summary = " | ".join(lines[:2]) if lines else "no output"
    lower = output.lower()
    if "status update: connected" in lower or ("connected" in lower and "disconnected" not in lower and "connecting" not in lower):
        return True, summary
    return False, summary


def _probe_proxy_protocol(sock: socket.socket, timeout: float = 0.35) -> str:
    """Detect whether an open TCP proxy socket speaks SOCKS5 or HTTP.

    Sends a 3-byte SOCKS5 greeting (VER=5, NMETHODS=1, NO-AUTH=0).
    A SOCKS5 server immediately replies 2 bytes starting with 0x05; an HTTP proxy
    replies starting with 'HTTP/' or closes/ignores.
    Returns 'socks5', 'http', or 'unknown'.
    """
    try:
        sock.settimeout(timeout)
        sock.sendall(b"\x05\x01\x00")
        resp = sock.recv(16)
    except OSError:
        return "unknown"
    if len(resp) >= 2 and resp[0] == 0x05:
        return "socks5"
    if resp.startswith(b"HTTP/"):
        return "http"
    return "unknown"


def check_transport(cfg: TransportConfig, timeout: float = 1.0) -> TransportStatus:
    """Check whether an alternate transport (WARP proxy, SOCKS5, VPN iface) is up and ready."""
    if not cfg.enabled:
        return TransportStatus(
            name=cfg.name,
            kind=cfg.kind,
            priority=cfg.priority,
            proxy_url=cfg.proxy_url,
            interface=cfg.interface,
            enabled=False,
            reachable=False,
            ready=False,
            detail="disabled in config",
            start_hint=cfg.start_hint,
            env_vars=list(cfg.env_vars),
        )

    if cfg.kind in ("http_proxy", "socks5_proxy"):
        reachable = False
        latency_ms: float | None = None
        detail = ""
        effective_kind = cfg.kind
        effective_url = cfg.proxy_url
        detected_proto = "unknown"
        t0 = time.monotonic()
        try:
            with socket.create_connection((cfg.host, cfg.port), timeout=timeout) as sock:
                reachable = True
                latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
                if cfg.kind == "http_proxy" or cfg.warp_cli:
                    detected_proto = _probe_proxy_protocol(sock)
        except OSError as exc:
            detail = f"{cfg.host}:{cfg.port} unreachable ({exc.strerror or exc})"

        # Auto-correct scheme if a configured http_proxy (e.g. WARP :40000) actually speaks SOCKS5
        if reachable and detected_proto == "socks5" and effective_url.startswith("http://"):
            effective_kind = "socks5_proxy"
            effective_url = f"socks5h://{cfg.host}:{cfg.port}"

        ready = reachable
        proto_note = " [SOCKS5]" if detected_proto == "socks5" else ""
        if cfg.warp_cli:
            if shutil.which("warp-cli"):
                rc, out, err = _run_cmd(["warp-cli", "--accept-tos", "status"], timeout=2.0)
                if rc == 0:
                    connected, warp_summary = parse_warp_cli_status(out)
                    if reachable and connected:
                        detail = f"listening on {cfg.host}:{cfg.port}{proto_note} ({warp_summary})"
                        ready = True
                    elif reachable and not connected:
                        detail = f"port {cfg.port} open, but warp-cli reports: {warp_summary}"
                        ready = False
                    else:
                        mode_hint = ""
                        if connected:
                            rc_s, out_s, _ = _run_cmd(["warp-cli", "--accept-tos", "settings", "list"], timeout=2.0)
                            if rc_s == 0:
                                for line in out_s.splitlines():
                                    if "Mode:" in line:
                                        mode_hint = f" [{line.strip().split('Mode:', 1)[1].strip()} mode — not Proxy]"
                                        break
                        detail = f"port {cfg.port} closed{mode_hint}; warp-cli: {warp_summary}"
                        ready = False
                else:
                    clean_err = " ".join(err.split())[:120]
                    if reachable:
                        detail = f"listening on {cfg.host}:{cfg.port}{proto_note} (warp-cli check failed: {clean_err})"
                        ready = True
                    else:
                        detail = f"{cfg.host}:{cfg.port} closed; warp-cli: {clean_err}"
            else:
                if reachable:
                    detail = f"listening on {cfg.host}:{cfg.port}{proto_note}"
        elif reachable:
            detail = f"listening on {cfg.host}:{cfg.port}{proto_note}"

        return TransportStatus(
            name=cfg.name,
            kind=effective_kind,
            priority=cfg.priority,
            proxy_url=effective_url,
            interface=cfg.interface,
            enabled=True,
            reachable=reachable,
            ready=ready,
            detail=detail,
            start_hint=cfg.start_hint,
            env_vars=list(cfg.env_vars),
            latency_ms=latency_ms,
        )

    if cfg.kind == "vpn_interface":
        rc, out, err = _run_cmd(["ip", "-j", "addr", "show", "dev", cfg.interface], timeout=2.0)
        if rc == 0 and out.strip():
            try:
                data = json.loads(out)
                iface = data[0] if data else {}
                flags = set(iface.get("flags", []))
                addrs = [a.get("local", "") for a in iface.get("addr_info", []) if a.get("local")]
                is_up = "UP" in flags and bool(addrs)
                detail = f"{cfg.interface} UP ({', '.join(addrs[:2])})" if is_up else f"{cfg.interface} DOWN"
                return TransportStatus(
                    name=cfg.name,
                    kind=cfg.kind,
                    priority=cfg.priority,
                    proxy_url="",
                    interface=cfg.interface,
                    enabled=True,
                    reachable=is_up,
                    ready=is_up,
                    detail=detail,
                    start_hint=cfg.start_hint,
                    env_vars=list(cfg.env_vars),
                )
            except (json.JSONDecodeError, IndexError):
                pass
        return TransportStatus(
            name=cfg.name,
            kind=cfg.kind,
            priority=cfg.priority,
            proxy_url="",
            interface=cfg.interface,
            enabled=True,
            reachable=False,
            ready=False,
            detail=f"interface {cfg.interface} not found ({err.strip()})" if err.strip() else f"interface {cfg.interface} not found",
            start_hint=cfg.start_hint,
            env_vars=list(cfg.env_vars),
        )

    return TransportStatus(
        name=cfg.name,
        kind=cfg.kind,
        priority=cfg.priority,
        proxy_url=cfg.proxy_url,
        interface=cfg.interface,
        enabled=True,
        reachable=False,
        ready=False,
        detail=f"unsupported transport kind: {cfg.kind}",
        start_hint=cfg.start_hint,
        env_vars=list(cfg.env_vars),
    )


def check_all_transports(transports: list[TransportConfig]) -> list[TransportStatus]:
    return [check_transport(t) for t in sorted(transports, key=lambda x: x.priority)]
