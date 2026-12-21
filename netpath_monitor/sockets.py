"""Live TCP socket and per-process transfer monitor using `ss -tinpH`."""

from __future__ import annotations

import ipaddress
import re
import socket
import subprocess
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .config import MonitorConfig
from .security import sanitize_argv_for_display

_USERS_RE = re.compile(r'users:\(\("([^"]+)",pid=(\d+),fd=\d+\)')
_BYTES_RECV_RE = re.compile(r"\bbytes_received:(\d+)\b")
_BYTES_ACKED_RE = re.compile(r"\bbytes_acked:(\d+)\b")
_RTT_RE = re.compile(r"\brtt:([0-9.]+)/([0-9.]+)\b")
_RETRANS_RE = re.compile(r"\bretrans:(\d+)/(\d+)\b")
_DELIVERY_RE = re.compile(r"\bdelivery_rate\s+([0-9.]+)([KMG]?bps)\b")
_URL_RE = re.compile(r"https?://[^\s'\"<>]+")


@dataclass
class SocketSample:
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    family: str  # "ipv4" or "ipv6"
    pid: int
    process_name: str
    bytes_received: int = 0
    bytes_acked: int = 0
    rtt_ms: float | None = None
    retrans_total: int = 0
    delivery_rate_bps: float | None = None

    @property
    def key(self) -> tuple[str, int, str, int, int]:
        return (self.local_ip, self.local_port, self.remote_ip, self.remote_port, self.pid)


@dataclass
class ProcessTransfer:
    """Aggregated active download state for a process + transport path."""

    pid: int
    process_name: str
    cmdline: str
    family: str  # "ipv4", "ipv6", "mixed"
    via: str  # "direct", "proxy:<name>", "vpn:<iface>"
    connection_count: int
    remote_ips: list[str] = field(default_factory=list)
    remote_hosts: list[str] = field(default_factory=list)
    detected_urls: list[str] = field(default_factory=list)
    rx_Bps: float = 0.0
    rx_MBps: float = 0.0
    rx_mbps: float = 0.0
    tx_mbps: float = 0.0
    avg_rtt_ms: float | None = None
    retrans_delta: int = 0
    throttled_duration_s: float = 0.0
    is_clat_suspect: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _split_addr_port(token: str) -> tuple[str, int, str]:
    """Parse ss Local/Peer address token like `10.0.0.5:51234`, `[2607:...]:443`, `[::ffff:1.2.3.4]:443`."""
    raw = token.strip()
    if raw.startswith("[") and "]:" in raw:
        ip_part, port_part = raw[1:].rsplit("]:", 1)
    else:
        ip_part, port_part = raw.rsplit(":", 1)
    # Strip interface zone index (e.g. fe80::1%eth0)
    if "%" in ip_part:
        ip_part = ip_part.split("%", 1)[0]
    try:
        port = int(port_part)
    except ValueError:
        port = 0

    # Normalize IPv4-mapped IPv6 addresses like ::ffff:18.160.10.22 -> ipv4
    family = "ipv4"
    try:
        ip_obj = ipaddress.ip_address(ip_part)
        if isinstance(ip_obj, ipaddress.IPv6Address):
            if ip_obj.ipv4_mapped is not None:
                ip_part = str(ip_obj.ipv4_mapped)
                family = "ipv4"
            else:
                family = "ipv6"
        else:
            family = "ipv4"
    except ValueError:
        family = "ipv6" if ":" in ip_part else "ipv4"

    return ip_part, port, family


def _parse_rate_bps(val: str, unit: str) -> float:
    mult = {"bps": 1.0, "Kbps": 1e3, "Mbps": 1e6, "Gbps": 1e9}.get(unit, 1.0)
    return float(val) * mult


def parse_ss_output(output: str) -> list[SocketSample]:
    """Parse output of `ss -tinpH state established`."""
    samples: list[SocketSample] = []
    lines = output.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if not line.strip():
            i += 1
            continue
        if line[0].isspace():
            # Orphan detail line
            i += 1
            continue

        # Header line format (with -H and state established):
        # Recv-Q Send-Q Local-Addr:Port Peer-Addr:Port users:(("proc",pid=123,fd=4))
        # (Or if State column is present: ESTAB Recv-Q Send-Q Local Peer users:...)
        parts = line.split()
        if len(parts) < 4:
            i += 1
            continue

        if parts[0].isalpha():
            # State column present
            if len(parts) < 5:
                i += 1
                continue
            local_tok, remote_tok = parts[3], parts[4]
        else:
            local_tok, remote_tok = parts[2], parts[3]

        try:
            local_ip, local_port, local_fam = _split_addr_port(local_tok)
            remote_ip, remote_port, remote_fam = _split_addr_port(remote_tok)
        except ValueError:
            i += 1
            continue

        user_match = _USERS_RE.search(line)
        proc_name = user_match.group(1) if user_match else "unknown"
        pid = int(user_match.group(2)) if user_match else 0

        detail = ""
        if i + 1 < len(lines) and lines[i + 1].startswith((" ", "\t")):
            detail = lines[i + 1]
            i += 2
        else:
            i += 1

        rx_m = _BYTES_RECV_RE.search(detail)
        tx_m = _BYTES_ACKED_RE.search(detail)
        rtt_m = _RTT_RE.search(detail)
        ret_m = _RETRANS_RE.search(detail)
        del_m = _DELIVERY_RE.search(detail)

        samples.append(
            SocketSample(
                local_ip=local_ip,
                local_port=local_port,
                remote_ip=remote_ip,
                remote_port=remote_port,
                family=remote_fam or local_fam,
                pid=pid,
                process_name=proc_name,
                bytes_received=int(rx_m.group(1)) if rx_m else 0,
                bytes_acked=int(tx_m.group(1)) if tx_m else 0,
                rtt_ms=float(rtt_m.group(1)) if rtt_m else None,
                retrans_total=int(ret_m.group(2)) if ret_m else 0,
                delivery_rate_bps=_parse_rate_bps(del_m.group(1), del_m.group(2)) if del_m else None,
            )
        )
    return samples


def read_pid_cmdline(pid: int) -> str:
    if pid <= 0:
        return ""
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
        if not raw:
            return ""
        parts = [p.decode("utf-8", errors="replace") for p in raw.split(b"\x00") if p]
        return sanitize_argv_for_display(parts)
    except OSError:
        return ""


class AsyncReverseDNS:
    """Non-blocking background reverse DNS cache so TUI/daemon never stalls on PTR lookups."""

    def __init__(self, ttl_seconds: float = 600.0) -> None:
        self._ttl = ttl_seconds
        self._lock = threading.Lock()
        self._cache: dict[str, tuple[str, float]] = {}
        self._inflight: set[str] = set()

    def lookup(self, ip: str) -> str:
        if ip in ("127.0.0.1", "::1"):
            return "localhost"
        now = time.monotonic()
        with self._lock:
            entry = self._cache.get(ip)
            if entry and (now - entry[1]) < self._ttl:
                return entry[0]
            if ip in self._inflight:
                return ""
            self._inflight.add(ip)

        t = threading.Thread(target=self._resolve, args=(ip,), daemon=True)
        t.start()
        return ""

    def _resolve(self, ip: str) -> None:
        host = ""
        try:
            host = socket.gethostbyaddr(ip)[0].rstrip(".")
        except OSError:
            host = ""
        with self._lock:
            self._cache[ip] = (host, time.monotonic())
            self._inflight.discard(ip)


class TransferTracker:
    """Polls `ss`, tracks per-socket byte deltas, aggregates by PID + path, and tracks bottleneck duration."""

    def __init__(self, cfg: MonitorConfig, enable_rdns: bool = True) -> None:
        self.cfg = cfg
        self._prev_samples: dict[tuple[str, int, str, int, int], tuple[SocketSample, float]] = {}
        self._pid_throttled_since: dict[tuple[int, str], float] = {}
        self._pid_last_clat_at: dict[tuple[int, str], float] = {}
        self._pid_ema_rx_Bps: dict[tuple[int, str], float] = {}
        self._pid_last_seen: dict[tuple[int, str], tuple[ProcessTransfer, float]] = {}
        self._cmdline_cache: dict[int, tuple[str, float]] = {}
        self._rdns = AsyncReverseDNS() if enable_rdns else None

    def _get_cmdline(self, pid: int, now: float) -> str:
        cached = self._cmdline_cache.get(pid)
        if cached and (now - cached[1]) < 30.0:
            return cached[0]
        cmd = read_pid_cmdline(pid)
        self._cmdline_cache[pid] = (cmd, now)
        return cmd

    def _classify_via(
        self,
        sample: SocketSample,
        vpn_ips: set[str],
        proxy_ports: dict[int, str],
    ) -> str:
        if sample.remote_ip in ("127.0.0.1", "::1") and sample.remote_port in proxy_ports:
            return f"proxy:{proxy_ports[sample.remote_port]}"
        if sample.local_ip in vpn_ips:
            return "vpn:iface"
        return "direct"

    def _is_local_non_proxy(self, sample: SocketSample, proxy_ports: dict[int, str]) -> bool:
        if sample.remote_ip in ("127.0.0.1", "::1") and sample.remote_port not in proxy_ports:
            return True
        # Ignore private LAN traffic (RFC 1918 / link-local) unless it's a known local proxy
        try:
            ip_obj = ipaddress.ip_address(sample.remote_ip)
            if ip_obj.is_loopback and sample.remote_port not in proxy_ports:
                return True
            if ip_obj.is_link_local or ip_obj.is_private:
                if not (ip_obj.is_loopback and sample.remote_port in proxy_ports):
                    return True
        except ValueError:
            pass
        return False

    def poll_once(self, vpn_ips: list[str] | None = None) -> tuple[list[ProcessTransfer], float]:
        """Run `ss` and return (active_transfers, total_rx_mbps)."""
        try:
            proc = subprocess.run(
                ["ss", "-tinpH", "state", "established"],
                capture_output=True,
                text=True,
                timeout=2.5,
                check=False,
            )
            samples = parse_ss_output(proc.stdout) if proc.returncode == 0 else []
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            samples = []
        return self.update_from_samples(samples, now=time.monotonic(), vpn_ips=vpn_ips or [])

    def update_from_samples(
        self,
        samples: list[SocketSample],
        now: float,
        vpn_ips: list[str] | None = None,
    ) -> tuple[list[ProcessTransfer], float]:
        """Process a snapshot of SocketSamples and compute active per-PID transfers."""
        vpn_ip_set = set(vpn_ips or [])
        proxy_ports = {
            tr.port: tr.name
            for tr in self.cfg.transports
            if tr.enabled and tr.kind in ("http_proxy", "socks5_proxy") and tr.port > 0
        }

        # Group delta rates by (pid, via, family)
        groups: dict[tuple[int, str, str], dict[str, Any]] = {}
        total_rx_mbps = 0.0
        current_keys: set[tuple[str, int, str, int, int]] = set()

        for s in samples:
            if self._is_local_non_proxy(s, proxy_ports):
                continue

            key = s.key
            current_keys.add(key)
            prev = self._prev_samples.get(key)
            self._prev_samples[key] = (s, now)
            if prev is None:
                continue

            prev_s, prev_t = prev
            dt = now - prev_t
            if dt <= 0.05:
                continue

            rx_delta = max(0, s.bytes_received - prev_s.bytes_received)
            tx_delta = max(0, s.bytes_acked - prev_s.bytes_acked)
            ret_delta = max(0, s.retrans_total - prev_s.retrans_total)

            rx_Bps = rx_delta / dt
            tx_Bps = tx_delta / dt
            rx_mbps = (rx_Bps * 8.0) / 1_000_000.0
            total_rx_mbps += rx_mbps

            if rx_mbps < 0.05 and tx_Bps < 20_000:
                continue

            via = self._classify_via(s, vpn_ip_set, proxy_ports)
            gkey = (s.pid, via, s.family)
            g = groups.get(gkey)
            if g is None:
                g = {
                    "pid": s.pid,
                    "process_name": s.process_name,
                    "via": via,
                    "family": s.family,
                    "count": 0,
                    "remote_ips": [],
                    "rx_Bps": 0.0,
                    "tx_Bps": 0.0,
                    "rtts": [],
                    "retrans": 0,
                }
                groups[gkey] = g

            g["count"] += 1
            if s.remote_ip not in g["remote_ips"]:
                g["remote_ips"].append(s.remote_ip)
            g["rx_Bps"] += rx_Bps
            g["tx_Bps"] += tx_Bps
            if s.rtt_ms is not None:
                g["rtts"].append(s.rtt_ms)
            g["retrans"] += ret_delta

        # Prune vanished sockets
        stale = [k for k in self._prev_samples if k not in current_keys]
        for k in stale:
            del self._prev_samples[k]

        th = self.cfg.thresholds
        transfers: list[ProcessTransfer] = []
        seen_tkeys: set[tuple[int, str]] = set()
        # Hysteresis window: tolerate brief 1-2 tick pauses/jitter without blinking rows or resetting timer
        grace_s = max(5.0, th.poll_interval_seconds * 2.5)
        ema_alpha = 0.45

        for (pid, via, family), g in groups.items():
            tkey = (pid, f"{via}:{family}")
            raw_rx_Bps = g["rx_Bps"]
            prev_ema = self._pid_ema_rx_Bps.get(tkey)
            rx_Bps = raw_rx_Bps if prev_ema is None else (ema_alpha * raw_rx_Bps + (1.0 - ema_alpha) * prev_ema)
            self._pid_ema_rx_Bps[tkey] = rx_Bps

            rx_MBps = rx_Bps / 1_000_000.0
            rx_mbps = (rx_Bps * 8.0) / 1_000_000.0
            tx_mbps = (g["tx_Bps"] * 8.0) / 1_000_000.0

            if rx_mbps < th.active_transfer_min_mbps:
                continue

            seen_tkeys.add(tkey)
            cmdline = self._get_cmdline(pid, now)
            urls = _URL_RE.findall(cmdline)[:3]
            remote_hosts: list[str] = []
            if self._rdns:
                for ip in g["remote_ips"][:4]:
                    h = self._rdns.lookup(ip)
                    if h and h not in remote_hosts:
                        remote_hosts.append(h)

            # Determine if this aggregated flow is sitting in the T-Mobile CLAT suspect band
            in_clat_band = (
                via == "direct"
                and family == "ipv4"
                and th.clat_suspect_min_mbps <= rx_mbps <= th.clat_suspect_max_mbps
            )
            throttled_duration = 0.0
            if in_clat_band:
                self._pid_last_clat_at[tkey] = now
                since = self._pid_throttled_since.setdefault(tkey, now)
                throttled_duration = now - since
            elif (
                via == "direct"
                and family == "ipv4"
                and rx_mbps <= th.clat_suspect_max_mbps * 1.15
                and tkey in self._pid_throttled_since
                and (now - self._pid_last_clat_at.get(tkey, 0.0)) <= grace_s
            ):
                # Hold timer steady across a brief chunk pause instead of bouncing back to 0s
                throttled_duration = now - self._pid_throttled_since[tkey]
            else:
                self._pid_throttled_since.pop(tkey, None)
                self._pid_last_clat_at.pop(tkey, None)

            avg_rtt = round(sum(g["rtts"]) / len(g["rtts"]), 1) if g["rtts"] else None
            xf = ProcessTransfer(
                pid=pid,
                process_name=g["process_name"],
                cmdline=cmdline,
                family=family,
                via=via,
                connection_count=g["count"],
                remote_ips=g["remote_ips"][:5],
                remote_hosts=remote_hosts,
                detected_urls=urls,
                rx_Bps=round(rx_Bps, 1),
                rx_MBps=round(rx_MBps, 2),
                rx_mbps=round(rx_mbps, 2),
                tx_mbps=round(tx_mbps, 2),
                avg_rtt_ms=avg_rtt,
                retrans_delta=g["retrans"],
                throttled_duration_s=round(throttled_duration, 1),
                is_clat_suspect=(throttled_duration >= th.sustained_seconds and via == "direct" and family == "ipv4"),
            )
            self._pid_last_seen[tkey] = (xf, now)
            transfers.append(xf)

        # Keep recently active flows briefly across 1-2 tick pauses so the UI table doesn't flicker
        for tkey, (last_xf, last_at) in list(self._pid_last_seen.items()):
            if tkey in seen_tkeys:
                continue
            age = now - last_at
            decayed_Bps = self._pid_ema_rx_Bps.get(tkey, last_xf.rx_Bps) * 0.65
            decayed_mbps = (decayed_Bps * 8.0) / 1_000_000.0
            if age <= grace_s and decayed_mbps >= th.active_transfer_min_mbps:
                self._pid_ema_rx_Bps[tkey] = decayed_Bps
                held_xf = ProcessTransfer(
                    pid=last_xf.pid,
                    process_name=last_xf.process_name,
                    cmdline=last_xf.cmdline,
                    family=last_xf.family,
                    via=last_xf.via,
                    connection_count=last_xf.connection_count,
                    remote_ips=last_xf.remote_ips,
                    remote_hosts=last_xf.remote_hosts,
                    detected_urls=last_xf.detected_urls,
                    rx_Bps=round(decayed_Bps, 1),
                    rx_MBps=round(decayed_Bps / 1_000_000.0, 2),
                    rx_mbps=round(decayed_mbps, 2),
                    tx_mbps=0.0,
                    avg_rtt_ms=last_xf.avg_rtt_ms,
                    retrans_delta=0,
                    throttled_duration_s=last_xf.throttled_duration_s,
                    is_clat_suspect=last_xf.is_clat_suspect,
                )
                transfers.append(held_xf)
            else:
                self._pid_last_seen.pop(tkey, None)
                self._pid_ema_rx_Bps.pop(tkey, None)
                self._pid_throttled_since.pop(tkey, None)
                self._pid_last_clat_at.pop(tkey, None)

        # Sort stably by PID (with highest-speed PIDs first only when clearly distinct) to avoid row shuffling
        transfers.sort(key=lambda t: (-round(t.rx_mbps, 0), t.pid))
        return transfers, round(total_rx_mbps, 2)
