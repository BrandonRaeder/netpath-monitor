"""Smart auto-routing HTTP proxy and HTTP-CONNECT -> SOCKS5 bridge.

Listens on a local HTTP proxy port (default http://127.0.0.1:40001) so ANY client
(Python httpx/requests without socksio, curl, pip, uv, apt, browsers, Rust/Go CLIs)
can use `HTTPS_PROXY=http://127.0.0.1:40001`.

Modes:
- `smart` (default):
    * Local/private/Tailscale/LAN hosts -> ALWAYS direct.
    * Dual-stack / IPv6 hosts (have AAAA records) -> direct IPv6 (bypasses 464XLAT natively).
    * IPv4-only hosts (no AAAA) -> tunneled through the best healthy upstream SOCKS5/HTTP
      proxy (e.g. Cloudflare WARP on 127.0.0.1:40000), with automatic failover across
      configured alternate proxies and direct fallback if all upstreams are down.
- `bridge`:
    * Local/private hosts -> direct.
    * All external hosts -> tunneled through the best healthy upstream SOCKS5/HTTP proxy.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import struct
import time
from collections import deque
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .advisor import select_best_proxy_transport
from .config import MonitorConfig
from .network import HostClassification, TransportStatus, check_all_transports, classify_host
from .probe import ProbeReport
from .security import has_control_chars, write_private_text
from .state import load_probe_cache

RELAY_CHUNK_SIZE = 65536
MAX_HEADER_LINES = 100
MAX_LINE_BYTES = 8192
DEFAULT_MAX_CONNECTIONS = 256


def is_loopback_bind_host(host: str) -> bool:
    """Return True only for loopback bind addresses (127.0.0.0/8, ::1, localhost)."""
    h = host.strip().lower().strip("[]")
    if h == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def is_valid_proxy_target(host: str, port: int) -> bool:
    """Reject empty hosts, out-of-range ports, whitespace, or CR/LF/control chars."""
    if not host or len(host) > 255 or not (1 <= port <= 65535):
        return False
    if has_control_chars(host) or any(ch.isspace() for ch in host):
        return False
    if any(ch in host for ch in ("/", "\\", "@")):
        return False
    return True


def is_local_or_private_host(host: str) -> bool:
    """Return True for localhost, loopback, RFC1918 LAN, CGNAT/Tailscale, unspecified, multicast, or ULA/link-local IPs."""
    h = host.strip().lower().strip("[]")
    if h in ("localhost", "localhost.localdomain") or h.endswith(".local") or h.endswith(".ts.net"):
        return True
    try:
        ip_obj = ipaddress.ip_address(h)
    except ValueError:
        return False
    if (
        ip_obj.is_loopback
        or ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_unspecified
        or ip_obj.is_multicast
        or ip_obj.is_reserved
    ):
        return True
    # RFC 6598 100.64.0.0/10 (Tailscale / CGNAT)
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in ipaddress.IPv4Network("100.64.0.0/10"):
        return True
    return False


async def open_socks5_tunnel(
    proxy_host: str,
    proxy_port: int,
    target_host: str,
    target_port: int,
    timeout: float = 8.0,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Open a SOCKS5 TCP tunnel (RFC 1928) using remote DNS resolution (ATYP=0x03 domain or IP)."""
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(proxy_host, proxy_port),
        timeout=timeout,
    )
    try:
        # 1. Greeting: VER=5, NMETHODS=1, METHOD=0 (No Auth)
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        greet_resp = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
        if greet_resp[0] != 0x05 or greet_resp[1] != 0x00:
            raise ConnectionError(f"SOCKS5 greeting rejected: {greet_resp!r}")

        # 2. CONNECT request
        addr_bytes: bytes
        atyp: int
        clean_host = target_host.strip("[]")
        try:
            ip_obj = ipaddress.ip_address(clean_host)
            if isinstance(ip_obj, ipaddress.IPv4Address):
                atyp = 0x01
                addr_bytes = ip_obj.packed
            else:
                atyp = 0x04
                addr_bytes = ip_obj.packed
        except ValueError:
            host_enc = clean_host.encode("idna")
            if len(host_enc) > 255:
                raise ValueError(f"Hostname too long for SOCKS5: {target_host}")
            atyp = 0x03
            addr_bytes = bytes([len(host_enc)]) + host_enc

        req = b"\x05\x01\x00" + bytes([atyp]) + addr_bytes + struct.pack("!H", target_port)
        writer.write(req)
        await writer.drain()

        # 3. Reply header: VER(1) REP(1) RSV(1) ATYP(1)
        head = await asyncio.wait_for(reader.readexactly(4), timeout=timeout)
        if head[0] != 0x05 or head[1] != 0x00:
            raise ConnectionError(f"SOCKS5 CONNECT failed with code 0x{head[1]:02x}")

        rep_atyp = head[3]
        if rep_atyp == 0x01:
            await asyncio.wait_for(reader.readexactly(4 + 2), timeout=timeout)
        elif rep_atyp == 0x04:
            await asyncio.wait_for(reader.readexactly(16 + 2), timeout=timeout)
        elif rep_atyp == 0x03:
            dlen = (await asyncio.wait_for(reader.readexactly(1), timeout=timeout))[0]
            await asyncio.wait_for(reader.readexactly(dlen + 2), timeout=timeout)
        else:
            raise ConnectionError(f"SOCKS5 unknown ATYP 0x{rep_atyp:02x}")
        return reader, writer
    except Exception:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass
        raise


async def open_http_connect_tunnel(
    proxy_host: str,
    proxy_port: int,
    target_host: str,
    target_port: int,
    timeout: float = 8.0,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Open an upstream HTTP CONNECT tunnel."""
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(proxy_host, proxy_port),
        timeout=timeout,
    )
    try:
        host_fmt = f"[{target_host}]" if ":" in target_host and not target_host.startswith("[") else target_host
        req = f"CONNECT {host_fmt}:{target_port} HTTP/1.1\r\nHost: {host_fmt}:{target_port}\r\n\r\n"
        writer.write(req.encode("ascii"))
        await writer.drain()

        status_line = await asyncio.wait_for(reader.readline(), timeout=timeout)
        if not status_line:
            raise ConnectionError("Upstream HTTP proxy closed connection")
        parts = status_line.decode("latin1", errors="replace").split()
        if len(parts) < 2 or not parts[1].startswith("2"):
            raise ConnectionError(f"Upstream HTTP CONNECT rejected: {status_line.decode('latin1', errors='replace').strip()}")
        # Consume remaining response headers
        while True:
            line = await asyncio.wait_for(reader.readline(), timeout=timeout)
            if not line or line in (b"\r\n", b"\n"):
                break
        return reader, writer
    except Exception:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass
        raise


def _parse_proxy_host_port(proxy_url: str) -> tuple[str, int, str]:
    parsed = urlsplit(proxy_url)
    scheme = (parsed.scheme or "http").lower()
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (1080 if scheme.startswith("socks") else 8080)
    return host, port, scheme


@dataclass
class RouteEvent:
    timestamp: float
    host: str
    port: int
    route: str  # "direct_local", "direct_ipv6", "direct_ipv4", "proxy:<name>", "fallback_direct"
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ProxyStats:
    listen_url: str
    mode: str
    started_at: float = field(default_factory=time.time)
    direct_local_conns: int = 0
    direct_ipv6_conns: int = 0
    direct_ipv4_conns: int = 0
    proxied_conns: int = 0
    failover_conns: int = 0
    error_conns: int = 0
    bytes_direct: int = 0
    bytes_proxied: int = 0
    recent: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class SmartProxyServer:
    """Asyncio local HTTP proxy with smart IPv4-only -> WARP/alt routing and SOCKS5 bridging."""

    def __init__(
        self,
        cfg: MonitorConfig,
        host: str = "127.0.0.1",
        port: int = 40001,
        mode: str = "smart",  # "smart" or "bridge"
        verbose: bool = False,
        dns_cache_ttl: float = 300.0,
        transport_refresh_s: float = 15.0,
        upstream_override: list[TransportStatus] | None = None,
        allow_non_loopback: bool = False,
        max_connections: int = DEFAULT_MAX_CONNECTIONS,
    ) -> None:
        self.cfg = cfg
        self.host = host
        self.port = port
        self.mode = mode
        self.verbose = verbose
        self.allow_non_loopback = allow_non_loopback
        self._max_connections = max(1, int(max_connections))
        self._conn_sem: asyncio.Semaphore | None = None
        self._dns_ttl = dns_cache_ttl
        self._transport_refresh_s = transport_refresh_s
        self._upstream_override = upstream_override

        self._dns_cache: dict[str, tuple[HostClassification, float]] = {}
        self._transports: list[TransportStatus] = []
        self._last_transport_check = 0.0
        self._probe: ProbeReport | None = None
        self._recent: deque[RouteEvent] = deque(maxlen=25)
        self._server: asyncio.AbstractServer | None = None
        self.stats = ProxyStats(listen_url=f"http://{host}:{port}", mode=mode)

    @property
    def bound_port(self) -> int:
        if self._server and self._server.sockets:
            return int(self._server.sockets[0].getsockname()[1])
        return self.port

    def _log(self, msg: str) -> None:
        if self.verbose:
            ts = time.strftime("%H:%M:%S")
            print(f"[{ts}] {msg}", flush=True)

    def _save_stats(self) -> None:
        try:
            self.stats.recent = [ev.to_dict() for ev in list(self._recent)[-10:]]
            path = self.cfg.cache_dir / "proxy_stats.json"
            payload = self.stats.to_dict()
            payload["updated_at"] = time.time()
            write_private_text(path, json.dumps(payload, indent=2), append=False)
        except OSError:
            pass

    async def _get_ordered_upstreams(self) -> list[TransportStatus]:
        if self._upstream_override is not None:
            return list(self._upstream_override)

        now = time.monotonic()
        if (now - self._last_transport_check) >= self._transport_refresh_s or not self._transports:
            self._transports = await asyncio.to_thread(check_all_transports, self.cfg.transports)
            self._probe = load_probe_cache(
                self.cfg.cache_dir,
                max_age_seconds=self.cfg.thresholds.probe_cache_ttl_seconds,
            )
            self._last_transport_check = now

        # Build priority-ordered list of healthy proxy transports, preferring probe's best first
        best = select_best_proxy_transport(self._transports, self._probe)
        candidates = [
            t
            for t in self._transports
            if t.enabled and t.ready and t.kind in ("http_proxy", "socks5_proxy") and t.proxy_url
        ]
        # Avoid selecting explicitly degraded transports when a fresh probe exists
        if self._probe and self._probe.alternates:
            v4_mbps = self._probe.direct_ipv4.speed_mbps if (self._probe.direct_ipv4 and self._probe.direct_ipv4.ok) else 0.0
            by_name = {a.path_name: a for a in self._probe.alternates}
            healthy = [
                t
                for t in candidates
                if (t.name not in by_name) or (by_name[t.name].ok and (v4_mbps <= 0 or by_name[t.name].speed_mbps > v4_mbps * 1.1))
            ]
            # In bridge mode, still allow a ready upstream if nothing else is available; in smart mode skip degraded
            candidates = healthy if (healthy or self.mode == "smart") else candidates

        ordered: list[TransportStatus] = []
        if best and best in candidates:
            ordered.append(best)
        for t in sorted(candidates, key=lambda x: x.priority):
            if t not in ordered:
                ordered.append(t)
        return ordered

    async def _classify_host_cached(self, host: str) -> HostClassification:
        now = time.monotonic()
        cached = self._dns_cache.get(host)
        if cached and (now - cached[1]) < self._dns_ttl:
            return cached[0]
        info = await asyncio.to_thread(classify_host, host, self.cfg.ipv4_only_host_hints)
        self._dns_cache[host] = (info, now)
        return info

    async def decide_route(self, host: str) -> tuple[str, list[TransportStatus], str]:
        """Decide how to connect to `host`.

        Returns (route_kind, upstreams, reason) where route_kind is one of:
        'direct_local', 'direct_ipv6', 'direct_ipv4', 'proxy'.
        """
        if is_local_or_private_host(host):
            return "direct_local", [], "local/private address"

        upstreams = await self._get_ordered_upstreams()

        if self.mode == "bridge":
            if upstreams:
                return "proxy", upstreams, f"bridge mode via {upstreams[0].name}"
            return "direct_ipv4", [], "bridge mode fallback (no upstream proxy ready)"

        # Smart mode: classify host A/AAAA records
        info = await self._classify_host_cached(host)
        if info.ip_mode in ("dual_stack", "ipv6_only"):
            return "direct_ipv6", [], f"{info.ip_mode} ({len(info.ipv6_addrs)} AAAA) -> bypass CLAT direct"

        # If recent probe proved Direct IPv4 is completely fast (e.g. off T-Mobile), stay direct
        if self._probe and self._probe.verdict == "ALL_FAST":
            return "direct_ipv4", [], "recent probe confirmed Direct IPv4 is fast"

        if (info.ip_mode == "ipv4_only" or info.matches_known_hint) and upstreams:
            return "proxy", upstreams, f"IPv4-only host -> tunnel via {upstreams[0].name}"

        if info.ip_mode == "ipv4_only" and not upstreams:
            return "direct_ipv4", [], "IPv4-only host, but no healthy upstream proxy available"

        # Unresolved locally (e.g., remote DNS needed): let upstream proxy resolve if available
        if info.ip_mode == "unresolved" and upstreams:
            return "proxy", upstreams, f"unresolved locally -> remote DNS via {upstreams[0].name}"

        return "direct_ipv4", [], "default direct"

    async def _connect_upstream(
        self,
        host: str,
        port: int,
        route_kind: str,
        upstreams: list[TransportStatus],
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, str, bool]:
        """Establish upstream connection. Returns (reader, writer, actual_route_label, is_proxied)."""
        if route_kind == "proxy" and upstreams:
            last_err: Exception | None = None
            for idx, tr in enumerate(upstreams):
                p_host, p_port, p_scheme = _parse_proxy_host_port(tr.proxy_url)
                try:
                    if p_scheme.startswith("socks") or tr.kind == "socks5_proxy":
                        r, w = await open_socks5_tunnel(p_host, p_port, host, port, timeout=8.0)
                    else:
                        r, w = await open_http_connect_tunnel(p_host, p_port, host, port, timeout=8.0)
                    if idx > 0:
                        self.stats.failover_conns += 1
                    self.stats.proxied_conns += 1
                    return r, w, f"proxy:{tr.name}", True
                except Exception as exc:
                    last_err = exc
                    self._log(f"Upstream {tr.name} failed for {host}:{port}: {exc}")
            # Failover to direct if all upstreams failed
            self.stats.failover_conns += 1
            self._log(f"All upstreams failed for {host}:{port} ({last_err}); falling back direct")
            r, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=10.0)
            self.stats.direct_ipv4_conns += 1
            return r, w, "fallback_direct", False

        if route_kind == "direct_ipv6":
            # Prefer IPv6 family directly so it truly bypasses 464XLAT; fallback to any family if v6 fails
            import socket as _socket

            try:
                r, w = await asyncio.wait_for(
                    asyncio.open_connection(host, port, family=_socket.AF_INET6),
                    timeout=6.0,
                )
                self.stats.direct_ipv6_conns += 1
                return r, w, "direct_ipv6", False
            except OSError:
                r, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=8.0)
                self.stats.direct_ipv4_conns += 1
                return r, w, "direct_ipv4", False

        r, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=10.0)
        if route_kind == "direct_local":
            self.stats.direct_local_conns += 1
        else:
            self.stats.direct_ipv4_conns += 1
        return r, w, route_kind, False

    async def _relay(
        self,
        src: asyncio.StreamReader,
        dst: asyncio.StreamWriter,
        is_proxied: bool,
    ) -> None:
        try:
            while True:
                data = await src.read(RELAY_CHUNK_SIZE)
                if not data:
                    break
                dst.write(data)
                await dst.drain()
                if is_proxied:
                    self.stats.bytes_proxied += len(data)
                else:
                    self.stats.bytes_direct += len(data)
        except (OSError, asyncio.CancelledError):
            pass
        finally:
            try:
                if dst.can_write_eof():
                    dst.write_eof()
            except OSError:
                pass

    async def _handle_client(self, client_r: asyncio.StreamReader, client_w: asyncio.StreamWriter) -> None:
        if self._conn_sem is None:
            self._conn_sem = asyncio.Semaphore(self._max_connections)
        if self._conn_sem.locked():
            try:
                client_w.write(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
                await client_w.drain()
            except OSError:
                pass
            client_w.close()
            try:
                await client_w.wait_closed()
            except OSError:
                pass
            return

        async with self._conn_sem:
            await self._handle_client_inner(client_r, client_w)

    async def _handle_client_inner(self, client_r: asyncio.StreamReader, client_w: asyncio.StreamWriter) -> None:
        upstream_w: asyncio.StreamWriter | None = None
        try:
            req_line_raw = await asyncio.wait_for(client_r.readline(), timeout=15.0)
            if not req_line_raw:
                return
            if len(req_line_raw) > MAX_LINE_BYTES:
                client_w.write(b"HTTP/1.1 414 URI Too Long\r\nContent-Length: 0\r\n\r\n")
                await client_w.drain()
                return
            req_line = req_line_raw.decode("latin1", errors="replace").strip()
            parts = req_line.split()
            if len(parts) != 3 or not parts[2].startswith("HTTP/"):
                client_w.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                await client_w.drain()
                return

            method, target, http_ver = parts[0].upper(), parts[1], parts[2]
            if has_control_chars(method) or has_control_chars(target) or has_control_chars(http_ver):
                client_w.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                await client_w.drain()
                return

            headers: list[bytes] = []
            while True:
                hline = await asyncio.wait_for(client_r.readline(), timeout=15.0)
                if not hline or hline in (b"\r\n", b"\n"):
                    break
                if len(hline) > MAX_LINE_BYTES or len(headers) >= MAX_HEADER_LINES:
                    client_w.write(b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\n\r\n")
                    await client_w.drain()
                    return
                headers.append(hline)

            if method == "CONNECT":
                host, port = _parse_connect_authority(target)
                if not is_valid_proxy_target(host, port):
                    client_w.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                    await client_w.drain()
                    return
                route_kind, upstreams, reason = await self.decide_route(host)
                try:
                    up_r, up_w, actual_route, is_proxied = await self._connect_upstream(host, port, route_kind, upstreams)
                    upstream_w = up_w
                except Exception as exc:
                    self.stats.error_conns += 1
                    self._log(f"CONNECT {host}:{port} failed: {exc}")
                    client_w.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    await client_w.drain()
                    return

                self._recent.append(RouteEvent(time.time(), host, port, actual_route, reason))
                self._log(f"CONNECT {host}:{port} -> {actual_route} ({reason})")
                client_w.write(f"{http_ver} 200 Connection Established\r\n\r\n".encode("ascii"))
                await client_w.drain()

                t1 = asyncio.create_task(self._relay(client_r, up_w, is_proxied))
                t2 = asyncio.create_task(self._relay(up_r, client_w, is_proxied))
                await asyncio.gather(t1, t2, return_exceptions=True)
            else:
                # Plain HTTP proxy request: GET http://host:port/path HTTP/1.1
                parsed = urlsplit(target)
                host = parsed.hostname or ""
                if not host:
                    for h in headers:
                        hl = h.decode("latin1", errors="replace")
                        if hl.lower().startswith("host:"):
                            host, _ = _parse_connect_authority(hl.split(":", 1)[1].strip(), default_port=80)
                            break
                port = parsed.port or 80
                if not is_valid_proxy_target(host, port):
                    client_w.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                    await client_w.drain()
                    return
                path = parsed.path or "/"
                if parsed.query:
                    path += f"?{parsed.query}"
                if has_control_chars(path) or any(ch.isspace() for ch in path):
                    client_w.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                    await client_w.drain()
                    return

                route_kind, upstreams, reason = await self.decide_route(host)
                try:
                    up_r, up_w, actual_route, is_proxied = await self._connect_upstream(host, port, route_kind, upstreams)
                    upstream_w = up_w
                except Exception as exc:
                    self.stats.error_conns += 1
                    self._log(f"{method} {host}:{port}{path} failed: {exc}")
                    client_w.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    await client_w.drain()
                    return

                self._recent.append(RouteEvent(time.time(), host, port, actual_route, reason))
                self._log(f"{method} {host}:{port}{path} -> {actual_route} ({reason})")

                # Rewrite absolute-form request target to origin-form and strip hop-by-hop Proxy-* headers
                out_headers = [f"{method} {path} {http_ver}\r\n".encode("ascii")]
                for h in headers:
                    if h.lower().startswith(b"proxy-"):
                        continue
                    out_headers.append(h)
                out_headers.append(b"Connection: close\r\n\r\n")
                up_w.write(b"".join(out_headers))
                await up_w.drain()

                t1 = asyncio.create_task(self._relay(client_r, up_w, is_proxied))
                t2 = asyncio.create_task(self._relay(up_r, client_w, is_proxied))
                await asyncio.gather(t1, t2, return_exceptions=True)
        except (OSError, asyncio.TimeoutError, asyncio.CancelledError):
            pass
        finally:
            if upstream_w is not None:
                upstream_w.close()
                try:
                    await upstream_w.wait_closed()
                except OSError:
                    pass
            client_w.close()
            try:
                await client_w.wait_closed()
            except OSError:
                pass
            self._save_stats()

    async def start(self) -> None:
        if not self.allow_non_loopback and not is_loopback_bind_host(self.host):
            raise PermissionError(
                f"Refusing to bind unauthenticated proxy to non-loopback address {self.host!r}. "
                "Use 127.0.0.1 / ::1, or pass --allow-non-loopback explicitly."
            )
        self._conn_sem = asyncio.Semaphore(self._max_connections)
        self._server = await asyncio.start_server(self._handle_client, self.host, self.port)
        self.stats.listen_url = f"http://{self.host}:{self.bound_port}"
        self._save_stats()

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        self._save_stats()

    async def serve_forever(self) -> None:
        await self.start()
        assert self._server is not None
        print(
            f"netpath-monitor proxy ({self.mode} mode) listening on http://{self.host}:{self.bound_port}",
            flush=True,
        )
        print(f"Use: HTTPS_PROXY=http://{self.host}:{self.bound_port} <command>", flush=True)
        try:
            async with self._server:
                await self._server.serve_forever()
        finally:
            await self.stop()


def _parse_connect_authority(authority: str, default_port: int = 443) -> tuple[str, int]:
    raw = authority.strip()
    if raw.startswith("[") and "]" in raw:
        end = raw.index("]")
        host = raw[1:end]
        rest = raw[end + 1 :]
        port = int(rest[1:]) if rest.startswith(":") else default_port
        return host, port
    if ":" in raw:
        host, port_s = raw.rsplit(":", 1)
        try:
            return host, int(port_s)
        except ValueError:
            return host, default_port
    return raw, default_port


def load_proxy_stats(cache_dir: Path, max_age_seconds: float = 30.0) -> dict[str, Any] | None:
    path = cache_dir / "proxy_stats.json"
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if max_age_seconds > 0 and (time.time() - float(data.get("updated_at", 0.0))) > max_age_seconds:
        return None
    return data
