"""Comprehensive unit & integration tests for netpath-monitor."""

from __future__ import annotations

import json
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from netpath_monitor.advisor import (
    decide_for_command,
    evaluate_host_advice,
    evaluate_system,
    select_best_proxy_transport,
)
from netpath_monitor.cli import main as cli_main
from netpath_monitor.config import TransportConfig, default_config, load_config, write_default_config
from netpath_monitor.network import (
    HostClassification,
    NetworkEnv,
    TransportStatus,
    check_transport,
    extract_hostname,
    host_matches_hints,
    parse_ip_addr_json,
    parse_warp_cli_status,
)
from netpath_monitor.probe import PathProbeResult, evaluate_probe_report, parse_curl_metrics
from netpath_monitor.sockets import TransferTracker, parse_ss_output
from netpath_monitor.state import (
    DesktopNotifier,
    load_probe_cache,
    load_status_snapshot,
    save_probe_cache,
    save_status_snapshot,
)
from netpath_monitor.tui import build_rich_renderable, render_plain_snapshot


SAMPLE_IP_ADDR_TMOBILE = json.dumps(
    [
        {
            "ifname": "lo",
            "flags": ["LOOPBACK", "UP"],
            "operstate": "UNKNOWN",
            "addr_info": [{"family": "inet", "local": "127.0.0.1", "scope": "host"}],
        },
        {
            "ifname": "wlp3s0",
            "flags": ["BROADCAST", "MULTICAST", "UP", "LOWER_UP"],
            "operstate": "UP",
            "addr_info": [
                {"family": "inet", "local": "192.168.12.142", "scope": "global"},
                {"family": "inet6", "local": "fdfe:5e6c:2e69:98de::1", "scope": "global"},
                {"family": "inet6", "local": "2607:fb90:8412:ab00:1234::5", "scope": "global"},
                {"family": "inet6", "local": "fe80::1234", "scope": "link"},
            ],
        },
        {
            "ifname": "wg0",
            "flags": ["POINTOPOINT", "NOARP", "UP", "LOWER_UP"],
            "operstate": "UNKNOWN",
            "addr_info": [{"family": "inet", "local": "10.66.66.2", "scope": "global"}],
        },
    ]
)


SAMPLE_SS_OUTPUT = """\
0 0 192.168.12.142:51234 18.160.10.22:443 users:(("hf",pid=4242,fd=7))
\t cubic wscale:7,7 rto:240 rtt:42.5/12.1 ato:40 mss:1400 pmtu:1420 bytes_acked:12000 bytes_received:1250000 delivery_rate 5000000bps retrans:0/2
0 0 192.168.12.142:51235 18.160.10.22:443 users:(("hf",pid=4242,fd=8))
\t cubic wscale:7,7 rto:240 rtt:45.5/10.0 ato:40 mss:1400 pmtu:1420 bytes_acked:12000 bytes_received:1250000 delivery_rate 5000000bps retrans:0/1
0 0 127.0.0.1:49876 127.0.0.1:40000 users:(("curl",pid=9001,fd=5))
\t cubic wscale:7,7 rto:201 rtt:0.3/0.1 bytes_acked:500 bytes_received:56000000
0 0 [2607:fb90:8412:ab00:1234::5]:44100 [2606:4700::6810:1234]:443 users:(("wget",pid=7777,fd=4))
\t cubic rtt:28.0/5.0 bytes_acked:1000 bytes_received:40000000
0 0 [::ffff:192.168.12.142]:53000 [::ffff:52.84.10.99]:443 users:(("python3",pid=8888,fd=9))
\t cubic rtt:35.0/2.0 bytes_acked:800 bytes_received:900000
"""


class TestConfigAndNetwork(unittest.TestCase):
    def test_default_and_custom_toml_config(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "config.toml"
            write_default_config(cfg_path)
            cfg = load_config(cfg_path)
            self.assertEqual(len(cfg.transports), 1)
            self.assertEqual(cfg.transports[0].name, "warp")
            self.assertEqual(cfg.transports[0].port, 40000)
            self.assertEqual(cfg.thresholds.clat_suspect_max_mbps, 16.0)

            # Custom multi-transport config
            cfg_path.write_text(
                """
[thresholds]
clat_suspect_max_mbps = 14.5
sustained_seconds = 3.0

[[transports]]
name = "alt-socks"
kind = "socks5_proxy"
priority = 20
proxy_url = "socks5h://127.0.0.1:1080"

[[transports]]
name = "warp"
kind = "http_proxy"
priority = 5
proxy_url = "http://127.0.0.1:40000"
""",
                encoding="utf-8",
            )
            cfg2 = load_config(cfg_path)
            self.assertEqual([t.name for t in cfg2.transports], ["warp", "alt-socks"])
            self.assertEqual(cfg2.transports[1].port, 1080)
            self.assertEqual(cfg2.thresholds.sustained_seconds, 3.0)

    def test_parse_ip_addr_tmobile_and_vpn(self) -> None:
        parsed = parse_ip_addr_json(SAMPLE_IP_ADDR_TMOBILE)
        self.assertTrue(parsed["tmobile_ipv6"])
        self.assertIn("wg0", parsed["vpn_interfaces"])
        self.assertIn("10.66.66.2", parsed["vpn_ips"])
        self.assertNotIn("10.66.66.2", parsed["global_ipv4"])
        self.assertEqual(parsed["global_ipv6"][0], "2607:fb90:8412:ab00:1234::5")
        self.assertFalse(parsed["has_clat"])

    def test_hostname_and_hints(self) -> None:
        cfg = default_config()
        self.assertEqual(extract_hostname("https://cas-server.xethub.hf.co:443/v1/blobs"), "cas-server.xethub.hf.co")
        self.assertEqual(extract_hostname("us.aws.cdn.hf.co/model.safetensors"), "us.aws.cdn.hf.co")
        self.assertTrue(host_matches_hints("cas-server.xethub.hf.co", cfg.ipv4_only_host_hints))
        self.assertTrue(host_matches_hints("us.aws.cdn.hf.co", cfg.ipv4_only_host_hints))
        self.assertFalse(host_matches_hints("example.org", cfg.ipv4_only_host_hints))

    def test_warp_cli_status_parsing(self) -> None:
        ok, _ = parse_warp_cli_status("Status update: Connected\nSuccess")
        self.assertTrue(ok)
        ok2, _ = parse_warp_cli_status("Status update: Disconnected.\nReason: Manual Disconnection")
        self.assertFalse(ok2)

    def test_check_transport_local_tcp_listener(self) -> None:
        # Spin up a tiny ephemeral TCP server on loopback to verify reachability check
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def _accept() -> None:
            try:
                conn, _ = srv.accept()
                conn.close()
            except OSError:
                pass

        t = threading.Thread(target=_accept, daemon=True)
        t.start()
        try:
            tr_cfg = TransportConfig(
                name="test-proxy",
                kind="http_proxy",
                priority=10,
                proxy_url=f"http://127.0.0.1:{port}",
                host="127.0.0.1",
                port=port,
                warp_cli=False,
            )
            st = check_transport(tr_cfg)
            self.assertTrue(st.reachable)
            self.assertTrue(st.ready)
            self.assertIsNotNone(st.latency_ms)
        finally:
            srv.close()
            t.join(timeout=1.0)

    def test_check_transport_autodetects_socks5_on_http_config(self) -> None:
        # Simulate WARP listening as SOCKS5 while user's config still says http://127.0.0.1:port
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def _socks5_accept() -> None:
            try:
                conn, _ = srv.accept()
                data = conn.recv(16)
                if data.startswith(b"\x05"):
                    conn.sendall(b"\x05\x00")
                conn.close()
            except OSError:
                pass

        t = threading.Thread(target=_socks5_accept, daemon=True)
        t.start()
        try:
            tr_cfg = TransportConfig(
                name="warp",
                kind="http_proxy",
                priority=10,
                proxy_url=f"http://127.0.0.1:{port}",
                host="127.0.0.1",
                port=port,
                warp_cli=False,
            )
            st = check_transport(tr_cfg)
            self.assertTrue(st.ready)
            self.assertEqual(st.kind, "socks5_proxy")
            self.assertEqual(st.proxy_url, f"socks5h://127.0.0.1:{port}")
            self.assertIn("[SOCKS5]", st.detail)
        finally:
            srv.close()
            t.join(timeout=1.0)


class TestProbeAndVerdict(unittest.TestCase):
    def test_parse_curl_metrics(self) -> None:
        res = parse_curl_metrics("28500000 0.012 0.045 4000000 200 104.18.1.1", "warp", "http_proxy", "https://speed.cloudflare.com")
        self.assertTrue(res.ok)
        self.assertAlmostEqual(res.speed_MBps, 28.5, places=1)
        self.assertAlmostEqual(res.speed_mbps, 228.0, places=1)
        self.assertEqual(res.http_code, 200)

    def test_probe_bottleneck_confirmed(self) -> None:
        v4 = PathProbeResult(path_name="direct_ipv4", kind="direct_ipv4", ok=True, speed_MBps=1.2, speed_mbps=9.6)
        v6 = PathProbeResult(path_name="direct_ipv6", kind="direct_ipv6", ok=True, speed_MBps=30.0, speed_mbps=240.0)
        warp = PathProbeResult(path_name="warp", kind="http_proxy", ok=True, speed_MBps=28.5, speed_mbps=228.0)

        rep = evaluate_probe_report(v4, v6, [warp], ipv4_slow_mbps=20.0, speed_ratio_threshold=2.0)
        self.assertEqual(rep.verdict, "BOTTLENECK_CONFIRMED")
        self.assertEqual(rep.best_alternate, "warp")
        self.assertAlmostEqual(rep.alt_vs_ipv4_ratio or 0.0, 23.75, places=2)
        self.assertAlmostEqual(rep.ipv6_vs_ipv4_ratio or 0.0, 25.0, places=2)

    def test_probe_all_fast(self) -> None:
        v4 = PathProbeResult(path_name="direct_ipv4", kind="direct_ipv4", ok=True, speed_MBps=25.0, speed_mbps=200.0)
        v6 = PathProbeResult(path_name="direct_ipv6", kind="direct_ipv6", ok=True, speed_MBps=27.0, speed_mbps=216.0)
        warp = PathProbeResult(path_name="warp", kind="http_proxy", ok=True, speed_MBps=26.0, speed_mbps=208.0)
        rep = evaluate_probe_report(v4, v6, [warp])
        self.assertEqual(rep.verdict, "ALL_FAST")

    def test_probe_ipv4_degraded_no_alt(self) -> None:
        v4 = PathProbeResult(path_name="direct_ipv4", kind="direct_ipv4", ok=True, speed_MBps=1.1, speed_mbps=8.8)
        v6 = PathProbeResult(path_name="direct_ipv6", kind="direct_ipv6", ok=True, speed_MBps=32.0, speed_mbps=256.0)
        rep = evaluate_probe_report(v4, v6, [])
        self.assertEqual(rep.verdict, "IPV4_DEGRADED_NO_ALT")

    def test_probe_rejects_degraded_warp_slower_than_ipv4(self) -> None:
        v4 = PathProbeResult(path_name="direct_ipv4", kind="direct_ipv4", ok=True, speed_MBps=0.94, speed_mbps=7.5)
        v6 = PathProbeResult(path_name="direct_ipv6", kind="direct_ipv6", ok=True, speed_MBps=12.24, speed_mbps=98.0)
        slow_warp = PathProbeResult(path_name="warp", kind="socks5_proxy", ok=True, speed_MBps=0.30, speed_mbps=2.4)
        rep = evaluate_probe_report(v4, v6, [slow_warp])
        self.assertEqual(rep.verdict, "IPV4_DEGRADED_NO_ALT")
        self.assertIn("degraded", rep.summary)

        # select_best_proxy_transport must skip the degraded WARP and pick a faster fallback if available
        warp_tr = TransportStatus(
            name="warp",
            kind="socks5_proxy",
            priority=10,
            proxy_url="socks5h://127.0.0.1:40000",
            interface="",
            enabled=True,
            reachable=True,
            ready=True,
            detail="ready",
            start_hint="",
        )
        self.assertIsNone(select_best_proxy_transport([warp_tr], rep))

        # System & host advice should report degraded (not offline) when proxy is running but slow
        cfg = default_config()
        env = NetworkEnv(has_ipv4=True, has_ipv6=True, is_tmobile_likely=True, xlat_likely=True)
        snap = evaluate_system(cfg, env, [warp_tr], rep, [], 0.0)
        self.assertIn("DEGRADED", snap.banner)
        self.assertIn("degraded", snap.recommendations[0].title.lower())
        xet = HostClassification(host="cas-server.xethub.hf.co", ipv4_addrs=["1.2.3.4"], ip_mode="ipv4_only")
        host_rec = evaluate_host_advice(cfg, xet, env, [warp_tr], rep)
        self.assertIn("degraded", host_rec.title.lower())

        # If a second healthy fast alternate exists, it fails over to it
        fast_alt = PathProbeResult(path_name="mullvad", kind="socks5_proxy", ok=True, speed_MBps=18.0, speed_mbps=144.0)
        rep2 = evaluate_probe_report(v4, v6, [slow_warp, fast_alt])
        self.assertEqual(rep2.verdict, "BOTTLENECK_CONFIRMED")
        self.assertEqual(rep2.best_alternate, "mullvad")
        mullvad_tr = TransportStatus(
            name="mullvad",
            kind="socks5_proxy",
            priority=20,
            proxy_url="socks5h://127.0.0.1:1080",
            interface="",
            enabled=True,
            reachable=True,
            ready=True,
            detail="ready",
            start_hint="",
        )
        chosen = select_best_proxy_transport([warp_tr, mullvad_tr], rep2)
        self.assertIsNotNone(chosen)
        assert chosen is not None
        self.assertEqual(chosen.name, "mullvad")


class TestSocketTrackingAndAdvisor(unittest.TestCase):
    def test_ss_parsing_and_per_pid_aggregation(self) -> None:
        samples1 = parse_ss_output(SAMPLE_SS_OUTPUT)
        self.assertEqual(len(samples1), 5)
        # Verify IPv4-mapped IPv6 normalized to ipv4
        py_sample = [s for s in samples1 if s.pid == 8888][0]
        self.assertEqual(py_sample.family, "ipv4")
        self.assertEqual(py_sample.remote_ip, "52.84.10.99")

        cfg = default_config()
        cfg.thresholds.sustained_seconds = 4.0
        tracker = TransferTracker(cfg, enable_rdns=False)
        # Stub cmdline reading
        with mock.patch("netpath_monitor.sockets.read_pid_cmdline", side_effect=lambda pid: "hf download meta-llama/foo" if pid == 4242 else "curl https://x"):
            # T=0 baseline
            tracker.update_from_samples(samples1, now=100.0)

            # T=2s: hf received +1.25 MB across its 2 IPv4 sockets (~5 Mbps each = 10 Mbps total -> IN CLAT BAND!)
            # curl via WARP (:40000) received +56 MB in 2s (~28 MB/s = 224 Mbps -> BYPASSED!)
            # wget over IPv6 received +50 MB in 2s (~25 MB/s = 200 Mbps -> IPv6 OK!)
            samples2 = parse_ss_output(SAMPLE_SS_OUTPUT)
            for s in samples2:
                if s.pid == 4242:
                    s.bytes_received += 1_250_000  # 2 sockets * 1.25MB / 2s = 1.25 MB/s = 10 Mbps total
                elif s.pid == 9001:
                    s.bytes_received += 56_000_000
                elif s.pid == 7777:
                    s.bytes_received += 50_000_000

            xf1, total1 = tracker.update_from_samples(samples2, now=102.0)
            hf_t1 = [x for x in xf1 if x.pid == 4242][0]
            curl_t1 = [x for x in xf1 if x.pid == 9001][0]
            wget_t1 = [x for x in xf1 if x.pid == 7777][0]

            self.assertEqual(hf_t1.connection_count, 2)
            self.assertAlmostEqual(hf_t1.rx_mbps, 10.0, places=1)
            self.assertEqual(hf_t1.via, "direct")
            self.assertFalse(hf_t1.is_clat_suspect)  # only 0s elapsed since first detection
            self.assertEqual(curl_t1.via, "proxy:warp")
            self.assertFalse(curl_t1.is_clat_suspect)
            self.assertEqual(wget_t1.family, "ipv6")
            self.assertFalse(wget_t1.is_clat_suspect)
            self.assertGreater(total1, 400.0)

            # T=7s (+5s later): hf still capped at 10 Mbps total -> sustained >= 4s -> is_clat_suspect=True!
            samples3 = [
                type(s)(
                    **{
                        **s.__dict__,
                        "bytes_received": s.bytes_received + (3_125_000 if s.pid == 4242 else 0),
                    }
                )
                for s in samples2
            ]
            xf2, _ = tracker.update_from_samples(samples3, now=107.0)
            hf_t2 = [x for x in xf2 if x.pid == 4242][0]
            self.assertTrue(hf_t2.is_clat_suspect)
            self.assertGreaterEqual(hf_t2.throttled_duration_s, 4.0)

            # Evaluate system recommendation
            env = NetworkEnv(has_ipv4=True, has_ipv6=True, is_tmobile_likely=True, xlat_likely=True)
            warp_ready = TransportStatus(
                name="warp",
                kind="http_proxy",
                priority=10,
                proxy_url="http://127.0.0.1:40000",
                interface="",
                enabled=True,
                reachable=True,
                ready=True,
                detail="listening on 127.0.0.1:40000",
                start_hint="warp-cli connect",
                env_vars=["HTTPS_PROXY", "HTTP_PROXY"],
            )
            probe = evaluate_probe_report(
                PathProbeResult("direct_ipv4", "direct_ipv4", ok=True, speed_MBps=1.2, speed_mbps=9.6),
                PathProbeResult("direct_ipv6", "direct_ipv6", ok=True, speed_MBps=30.0, speed_mbps=240.0),
                [PathProbeResult("warp", "http_proxy", ok=True, speed_MBps=28.5, speed_mbps=228.0)],
            )
            snap = evaluate_system(cfg, env, [warp_ready], probe, xf2, total1)
            self.assertEqual(snap.overall_status, "ACTION_NEEDED")
            self.assertEqual(snap.recommendations[0].severity, "ACTION_RECOMMENDED")
            self.assertIn("HTTPS_PROXY=http://127.0.0.1:40000 hf download meta-llama/foo", snap.recommendations[0].surgical_command)

            # Ensure both plain and rich renderers succeed without raising
            plain = render_plain_snapshot(snap)
            self.assertIn("ACTION_NEEDED", plain)
            self.assertIn("HTTPS_PROXY=http://127.0.0.1:40000", plain)
            renderable = build_rich_renderable(snap)
            self.assertIsNotNone(renderable)

            # Hysteresis check: a brief 1-tick pause (0 bytes delta for 2s) must NOT flicker row or drop CLAT suspect
            xf3, _ = tracker.update_from_samples(samples3, now=109.0)
            hf_t3 = [x for x in xf3 if x.pid == 4242]
            self.assertEqual(len(hf_t3), 1)
            self.assertTrue(hf_t3[0].is_clat_suspect)
            self.assertGreater(hf_t3[0].rx_mbps, 0.25)

            # After the grace window expires with 0 bytes, the idle flow must drop cleanly (never show "0.0 Mbps")
            xf4, _ = tracker.update_from_samples(samples3, now=120.0)
            self.assertEqual([x for x in xf4 if x.pid == 4242], [])

    def test_host_advice_and_surgical_run_decision(self) -> None:
        cfg = default_config()
        env_tmo = NetworkEnv(has_ipv4=True, has_ipv6=True, is_tmobile_likely=True, xlat_likely=True)
        warp_ready = TransportStatus(
            name="warp",
            kind="http_proxy",
            priority=10,
            proxy_url="http://127.0.0.1:40000",
            interface="",
            enabled=True,
            reachable=True,
            ready=True,
            detail="ready",
            start_hint="warp-cli connect",
            env_vars=["HTTPS_PROXY", "HTTP_PROXY"],
        )

        # IPv4-only host -> USE WARP
        xet_host = HostClassification(
            host="cas-server.xethub.hf.co",
            ipv4_addrs=["18.160.10.22"],
            ipv6_addrs=[],
            ip_mode="ipv4_only",
            matches_known_hint=True,
        )
        rec_xet = evaluate_host_advice(cfg, xet_host, env_tmo, [warp_ready])
        self.assertEqual(rec_xet.severity, "ACTION_RECOMMENDED")
        self.assertIn("HTTPS_PROXY=http://127.0.0.1:40000", rec_xet.surgical_command)

        # Dual-stack host -> DIRECT OK
        dual_host = HostClassification(
            host="huggingface.co",
            ipv4_addrs=["18.160.10.5"],
            ipv6_addrs=["2600:9000:21f2::1"],
            ip_mode="dual_stack",
        )
        rec_dual = evaluate_host_advice(cfg, dual_host, env_tmo, [warp_ready])
        self.assertEqual(rec_dual.severity, "OK")

        # decide_for_command on `hf download` with T-Mobile 464XLAT -> injects proxy!
        dec_hf = decide_for_command(["hf", "download", "meta-llama/Llama-3.1-8B"], cfg, env_tmo, [warp_ready])
        self.assertTrue(dec_hf.use_proxy)
        self.assertEqual(dec_hf.injected_env["HTTPS_PROXY"], "http://127.0.0.1:40000")

        # decide_for_command on dual-stack URL -> stays direct!
        with mock.patch("netpath_monitor.advisor.classify_host", return_value=dual_host):
            dec_direct = decide_for_command(["curl", "-LO", "https://huggingface.co/README.md"], cfg, env_tmo, [warp_ready])
            self.assertFalse(dec_direct.use_proxy)

        # Multi-transport priority & fallback when WARP is down
        warp_down = TransportStatus(**{**warp_ready.__dict__, "ready": False, "reachable": False})
        mullvad_ready = TransportStatus(
            name="mullvad-socks",
            kind="socks5_proxy",
            priority=20,
            proxy_url="socks5h://127.0.0.1:1080",
            interface="",
            enabled=True,
            reachable=True,
            ready=True,
            detail="ready",
            start_hint="mullvad connect",
            env_vars=["ALL_PROXY", "HTTPS_PROXY"],
        )
        best = select_best_proxy_transport([warp_down, mullvad_ready])
        self.assertIsNotNone(best)
        assert best is not None
        self.assertEqual(best.name, "mullvad-socks")


class TestStateAndCLI(unittest.TestCase):
    def test_cache_and_notifier_cooldown(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cache_dir = Path(td)
            rep = evaluate_probe_report(
                PathProbeResult("direct_ipv4", "direct_ipv4", ok=True, speed_MBps=1.2, speed_mbps=9.6),
                PathProbeResult("direct_ipv6", "direct_ipv6", ok=True, speed_MBps=30.0, speed_mbps=240.0),
                [],
            )
            save_probe_cache(cache_dir, rep)
            loaded = load_probe_cache(cache_dir, max_age_seconds=60.0)
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertEqual(loaded.verdict, "IPV4_DEGRADED_NO_ALT")

            cfg = default_config()
            snap = evaluate_system(cfg, NetworkEnv(), [], loaded, [], 0.0)
            save_status_snapshot(cache_dir, snap)
            st_dict = load_status_snapshot(cache_dir)
            self.assertIsNotNone(st_dict)
            assert st_dict is not None
            self.assertEqual(st_dict["overall_status"], "PROXY_DOWN")

        notifier = DesktopNotifier(enabled=True, cooldown_seconds=120.0)
        self.assertTrue(notifier.should_notify("k1", now=100.0))
        self.assertFalse(notifier.should_notify("k1", now=150.0))
        self.assertTrue(notifier.should_notify("k1", now=221.0))

    def test_cli_subcommands_smoke(self) -> None:
        from netpath_monitor.cli import warp_auto_main
        from netpath_monitor.tui import run_daemon_loop

        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "config.toml"
            cache_dir = Path(td) / "cache"
            self.assertEqual(cli_main(["--config", str(cfg_path), "init-config"]), 0)
            self.assertTrue(cfg_path.exists())
            # Point cache_dir into temp directory for isolated test run
            cfg_text = cfg_path.read_text(encoding="utf-8").replace(
                "[general]",
                f'[general]\ncache_dir = "{cache_dir}"',
            )
            cfg_path.write_text(cfg_text, encoding="utf-8")

            self.assertEqual(cli_main(["--config", str(cfg_path), "doctor"]), 0)
            self.assertEqual(cli_main(["--config", str(cfg_path), "status", "--no-isp", "--sample-seconds", "0", "--plain"]), 0)
            self.assertEqual(cli_main(["--config", str(cfg_path), "status", "--no-isp", "--sample-seconds", "0", "--json"]), 0)
            self.assertEqual(cli_main(["--config", str(cfg_path), "prompt"]), 0)
            self.assertEqual(cli_main(["--config", str(cfg_path), "run", "--dry-run", "--", "echo", "hello"]), 0)
            self.assertEqual(warp_auto_main(["--dry-run", "hf", "download", "--revision", "main", "foo/bar"]), 0)

            cfg = load_config(cfg_path)
            ticks_seen: list[str] = []
            rc = run_daemon_loop(
                cfg,
                interval=0.05,
                probe_interval=0,
                notify=False,
                max_ticks=1,
                on_tick=lambda snap: ticks_seen.append(snap.overall_status),
            )
            self.assertEqual(rc, 0)
            self.assertEqual(len(ticks_seen), 1)
            self.assertTrue((cache_dir / "status.json").exists())
            self.assertEqual(cli_main(["--config", str(cfg_path), "history"]), 0)
            self.assertEqual(cli_main(["--config", str(cfg_path), "history", "--by-hour"]), 0)
            self.assertEqual(cli_main(["--config", str(cfg_path), "history", "--csv"]), 0)


class TestSmartProxyAndHistory(unittest.TestCase):
    def test_probe_history_append_hourly_and_csv(self) -> None:
        from netpath_monitor.history import (
            aggregate_by_hour,
            append_probe_history,
            format_history_csv,
            format_history_table,
            format_hourly_table,
            load_probe_history,
        )

        with tempfile.TemporaryDirectory() as td:
            cache_dir = Path(td)
            r1 = evaluate_probe_report(
                PathProbeResult("direct_ipv4", "direct_ipv4", ok=True, speed_MBps=1.0, speed_mbps=8.0),
                PathProbeResult("direct_ipv6", "direct_ipv6", ok=True, speed_MBps=12.0, speed_mbps=96.0),
                [PathProbeResult("warp", "socks5_proxy", ok=True, speed_MBps=14.0, speed_mbps=112.0)],
                probe_url="https://speed.cloudflare.com/__down?bytes=4000000",
            )
            r1.timestamp = 1797890400.0  # fixed timestamp
            r2 = evaluate_probe_report(
                PathProbeResult("direct_ipv4", "direct_ipv4", ok=True, speed_MBps=25.0, speed_mbps=200.0),
                PathProbeResult("direct_ipv6", "direct_ipv6", ok=True, speed_MBps=28.0, speed_mbps=224.0),
                [PathProbeResult("warp", "socks5_proxy", ok=True, speed_MBps=26.0, speed_mbps=208.0)],
                probe_url="https://speed.cloudflare.com/__down?bytes=4000000",
            )
            r2.timestamp = r1.timestamp + 3600.0  # +1 hour

            append_probe_history(cache_dir, r1)
            append_probe_history(cache_dir, r2)

            entries = load_probe_history(cache_dir)
            self.assertEqual(len(entries), 2)
            self.assertEqual(entries[0].verdict, "BOTTLENECK_CONFIRMED")
            self.assertEqual(entries[1].verdict, "ALL_FAST")

            buckets = aggregate_by_hour(entries)
            self.assertEqual(len(buckets), 2)
            self.assertIn("112.0", format_history_table(entries))
            self.assertIn("100%", format_hourly_table(buckets))
            csv_out = format_history_csv(entries)
            self.assertIn("iso_time,local_hour,verdict", csv_out)
            self.assertIn("BOTTLENECK_CONFIRMED", csv_out)

    def test_smart_proxy_end_to_end_connect_socks5_and_routing(self) -> None:
        import asyncio
        import struct
        from netpath_monitor.proxy import SmartProxyServer, is_local_or_private_host

        # Verify private / Tailscale / LAN detection
        self.assertTrue(is_local_or_private_host("127.0.0.1"))
        self.assertTrue(is_local_or_private_host("localhost"))
        self.assertTrue(is_local_or_private_host("100.103.48.44"))  # Tailscale CGNAT
        self.assertTrue(is_local_or_private_host("192.168.1.5"))
        self.assertFalse(is_local_or_private_host("cas-server.xethub.hf.co"))
        self.assertFalse(is_local_or_private_host("98.85.11.133"))

        async def _run_e2e() -> None:
            # 1. Start a local TCP echo target server (pretends to be our remote HTTPS origin)
            async def _echo_handler(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
                try:
                    data = await r.read(1024)
                    if data:
                        w.write(b"ECHO:" + data)
                        await w.drain()
                finally:
                    w.close()
                    await w.wait_closed()

            echo_srv = await asyncio.start_server(_echo_handler, "127.0.0.1", 0)
            echo_port = echo_srv.sockets[0].getsockname()[1]

            # 2. Start a real RFC 1928 mock SOCKS5 server that redirects domain targets to our local echo server
            socks_seen_targets: list[tuple[str, int]] = []

            async def _socks5_handler(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
                up_w: asyncio.StreamWriter | None = None
                try:
                    ver_n = await r.readexactly(2)
                    assert ver_n[0] == 5
                    await r.readexactly(ver_n[1])
                    w.write(b"\x05\x00")
                    await w.drain()

                    head = await r.readexactly(4)
                    assert head[0] == 5 and head[1] == 1  # CONNECT
                    atyp = head[3]
                    if atyp == 3:
                        dlen = (await r.readexactly(1))[0]
                        host = (await r.readexactly(dlen)).decode("ascii")
                    elif atyp == 1:
                        host = socket.inet_ntoa(await r.readexactly(4))
                    else:
                        raise AssertionError(f"unexpected atyp {atyp}")
                    port = struct.unpack("!H", await r.readexactly(2))[0]
                    socks_seen_targets.append((host, port))

                    up_r, up_w = await asyncio.open_connection("127.0.0.1", echo_port)
                    w.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", echo_port))
                    await w.drain()

                    async def _pipe(a: asyncio.StreamReader, b: asyncio.StreamWriter) -> None:
                        while True:
                            chunk = await a.read(4096)
                            if not chunk:
                                break
                            b.write(chunk)
                            await b.drain()
                        try:
                            if b.can_write_eof():
                                b.write_eof()
                        except OSError:
                            pass

                    await asyncio.gather(_pipe(r, up_w), _pipe(up_r, w), return_exceptions=True)
                finally:
                    if up_w:
                        up_w.close()
                    w.close()

            socks_srv = await asyncio.start_server(_socks5_handler, "127.0.0.1", 0)
            socks_port = socks_srv.sockets[0].getsockname()[1]

            with tempfile.TemporaryDirectory() as td:
                cfg = default_config()
                cfg.cache_dir = Path(td)
                warp_up = TransportStatus(
                    name="warp",
                    kind="socks5_proxy",
                    priority=10,
                    proxy_url=f"socks5h://127.0.0.1:{socks_port}",
                    interface="",
                    enabled=True,
                    reachable=True,
                    ready=True,
                    detail="mock socks5",
                    start_hint="",
                )
                proxy = SmartProxyServer(
                    cfg=cfg,
                    host="127.0.0.1",
                    port=0,
                    mode="smart",
                    upstream_override=[warp_up],
                )
                await proxy.start()
                proxy_port = proxy.bound_port

                try:
                    # 3a. Verify smart routing decisions (IPv4-only -> proxy, dual-stack -> direct_ipv6, local -> direct_local)
                    xet_info = HostClassification(
                        host="cas-server.xethub.hf.co",
                        ipv4_addrs=["98.85.11.133"],
                        ipv6_addrs=[],
                        ip_mode="ipv4_only",
                        matches_known_hint=True,
                    )
                    dual_info = HostClassification(
                        host="huggingface.co",
                        ipv4_addrs=["18.160.10.5"],
                        ipv6_addrs=["2600:9000::1"],
                        ip_mode="dual_stack",
                    )

                    def _fake_classify(h: str, _hints: list[str] | None = None) -> HostClassification:
                        return dual_info if h == "huggingface.co" else xet_info

                    with mock.patch("netpath_monitor.proxy.classify_host", side_effect=_fake_classify):
                        r_local, _, _ = await proxy.decide_route("127.0.0.1")
                        self.assertEqual(r_local, "direct_local")
                        r_dual, _, _ = await proxy.decide_route("huggingface.co")
                        self.assertEqual(r_dual, "direct_ipv6")
                        r_v4, ups, _ = await proxy.decide_route("cas-server.xethub.hf.co")
                        self.assertEqual(r_v4, "proxy")
                        self.assertEqual(ups[0].name, "warp")

                        # 3b. End-to-end HTTP CONNECT for IPv4-only host -> tunnels through SOCKS5 to echo server!
                        cr, cw = await asyncio.open_connection("127.0.0.1", proxy_port)
                        cw.write(b"CONNECT cas-server.xethub.hf.co:443 HTTP/1.1\r\nHost: cas-server.xethub.hf.co:443\r\n\r\n")
                        await cw.drain()
                        resp_head = await cr.readuntil(b"\r\n\r\n")
                        self.assertIn(b"200 Connection Established", resp_head)

                        cw.write(b"hello-via-warp-socks5")
                        await cw.drain()
                        cw.write_eof()
                        payload = await cr.read()
                        self.assertEqual(payload, b"ECHO:hello-via-warp-socks5")
                        cw.close()
                        await cw.wait_closed()

                        self.assertEqual(socks_seen_targets, [("cas-server.xethub.hf.co", 443)])
                        self.assertEqual(proxy.stats.proxied_conns, 1)
                        self.assertGreater(proxy.stats.bytes_proxied, 0)

                        # 3c. Local HTTP CONNECT to 127.0.0.1:echo_port -> bypasses SOCKS5 and goes direct_local!
                        cr2, cw2 = await asyncio.open_connection("127.0.0.1", proxy_port)
                        cw2.write(f"CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n".encode())
                        await cw2.drain()
                        resp2 = await cr2.readuntil(b"\r\n\r\n")
                        self.assertIn(b"200 Connection Established", resp2)
                        cw2.write(b"direct-local-ping")
                        await cw2.drain()
                        cw2.write_eof()
                        payload2 = await cr2.read()
                        self.assertEqual(payload2, b"ECHO:direct-local-ping")
                        cw2.close()
                        await cw2.wait_closed()

                        self.assertEqual(len(socks_seen_targets), 1)  # did NOT hit SOCKS5!
                        self.assertEqual(proxy.stats.direct_local_conns, 1)
                finally:
                    await proxy.stop()
                    socks_srv.close()
                    await socks_srv.wait_closed()
                    echo_srv.close()
                    await echo_srv.wait_closed()

        asyncio.run(_run_e2e())


class TestSecurityHardening(unittest.TestCase):
    def test_cmdline_secret_redaction_and_safe_shell_quoting(self) -> None:
        from netpath_monitor.security import redact_url_credentials, sanitize_argv_for_display

        self.assertEqual(
            redact_url_credentials("socks5h://alice:s3cr3t@127.0.0.1:1080"),
            "socks5h://***@127.0.0.1:1080",
        )
        self.assertEqual(
            redact_url_credentials("socks5h://127.0.0.1:40000"),
            "socks5h://127.0.0.1:40000",
        )

        # Hostile argv with secrets + shell injection metacharacters
        argv = [
            "curl",
            "-H",
            "Authorization: Bearer hf_SuperSecretToken123456",
            "--token=sk-secretkey9999999999",
            "-u",
            "admin:hunter2",
            "https://bob:pw123@cas-server.xethub.hf.co/model$(id);rm -rf /.bin",
        ]
        safe = sanitize_argv_for_display(argv)
        self.assertNotIn("hf_SuperSecretToken123456", safe)
        self.assertNotIn("sk-secretkey9999999999", safe)
        self.assertNotIn("hunter2", safe)
        self.assertNotIn("pw123", safe)
        self.assertIn("<REDACTED>", safe)
        # Ensure shell metacharacters are safely single-quoted
        self.assertIn("'https://***@cas-server.xethub.hf.co/model$(id);rm -rf /.bin'", safe)

    def test_probe_rejects_non_http_and_flag_injection_urls(self) -> None:
        from netpath_monitor.probe import _curl_probe
        from netpath_monitor.security import is_valid_http_url

        self.assertFalse(is_valid_http_url("file:///etc/passwd"))
        self.assertFalse(is_valid_http_url("gopher://127.0.0.1:6379/"))
        self.assertFalse(is_valid_http_url("-K/tmp/evil.cfg"))
        self.assertFalse(is_valid_http_url("https://example.com/\r\nX-Inject: 1"))
        self.assertTrue(is_valid_http_url("https://speed.cloudflare.com/__down?bytes=1000"))

        res = _curl_probe("file:///etc/passwd", "direct_ipv4", "direct_ipv4", 2.0, ["-4"])
        self.assertFalse(res.ok)
        self.assertIn("invalid", res.error.lower())

    def test_proxy_refuses_non_loopback_and_rejects_malformed_requests(self) -> None:
        import asyncio
        from netpath_monitor.proxy import SmartProxyServer, is_valid_proxy_target

        self.assertFalse(is_valid_proxy_target("example.com\r\nX-Evil: 1", 443))
        self.assertFalse(is_valid_proxy_target("example.com", 0))
        self.assertFalse(is_valid_proxy_target("example.com", 70000))
        self.assertFalse(is_valid_proxy_target("user@example.com", 443))
        self.assertTrue(is_valid_proxy_target("cas-server.xethub.hf.co", 443))

        async def _check() -> None:
            with tempfile.TemporaryDirectory() as td:
                cfg = default_config()
                cfg.cache_dir = Path(td)
                # Non-loopback bind must raise PermissionError by default
                bad_srv = SmartProxyServer(cfg=cfg, host="0.0.0.0", port=0, allow_non_loopback=False)
                with self.assertRaises(PermissionError):
                    await bad_srv.start()

                # Loopback server must reject invalid port and excessive header count (431)
                srv = SmartProxyServer(cfg=cfg, host="127.0.0.1", port=0, upstream_override=[])
                await srv.start()
                port = srv.bound_port
                try:
                    # Invalid port 99999 -> 400
                    r, w = await asyncio.open_connection("127.0.0.1", port)
                    w.write(b"CONNECT example.com:99999 HTTP/1.1\r\nHost: example.com:99999\r\n\r\n")
                    await w.drain()
                    resp = await r.readline()
                    self.assertIn(b"400", resp)
                    w.close()
                    await w.wait_closed()

                    # Header flood (>100 headers) -> 431
                    r2, w2 = await asyncio.open_connection("127.0.0.1", port)
                    flood = b"CONNECT example.com:443 HTTP/1.1\r\n" + (b"X-Pad: a\r\n" * 105) + b"\r\n"
                    w2.write(flood)
                    await w2.drain()
                    resp2 = await r2.readline()
                    self.assertIn(b"431", resp2)
                    w2.close()
                    await w2.wait_closed()
                finally:
                    await srv.stop()

        asyncio.run(_check())

    def test_private_file_permissions_0600_and_rich_markup_escape(self) -> None:
        import stat
        from rich.console import Console

        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "sec_dir"
            cfg_path = base / "config.toml"
            write_default_config(cfg_path)
            self.assertEqual(stat.S_IMODE(base.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(cfg_path.stat().st_mode), 0o600)

            cache_dir = Path(td) / "sec_cache"
            cfg = default_config()
            cfg.cache_dir = cache_dir
            rep = evaluate_probe_report(
                PathProbeResult("direct_ipv4", "direct_ipv4", ok=True, speed_MBps=1.0, speed_mbps=8.0),
                PathProbeResult("direct_ipv6", "direct_ipv6", ok=True, speed_MBps=20.0, speed_mbps=160.0),
                [],
            )
            p_path = save_probe_cache(cache_dir, rep)
            self.assertEqual(stat.S_IMODE(p_path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE((cache_dir / "probe_history.jsonl").stat().st_mode), 0o600)

            # Hostile Rich markup brackets must never crash rendering
            env = NetworkEnv(isp_hint="ISP [bold red]INJECTED[/bold red] [unclosed", is_tmobile_likely=True, xlat_likely=True)
            tr = TransportStatus(
                name="warp",
                kind="socks5_proxy",
                priority=10,
                proxy_url="socks5h://user:topsecret@127.0.0.1:40000",
                interface="",
                enabled=True,
                reachable=True,
                ready=True,
                detail="error [/dim][bad",
                start_hint="",
            )
            snap = evaluate_system(cfg, env, [tr], rep, [], 0.0)
            self.assertNotIn("topsecret", json.dumps(snap.to_dict()))
            buf = Console(width=120, file=__import__("io").StringIO(), record=True, no_color=True)
            buf.print(build_rich_renderable(snap))
            rendered = buf.export_text()
            self.assertNotIn("topsecret", rendered)
            self.assertIn("socks5h://***@127.0.0.1:40000", rendered)
            self.assertIn("[bold red]INJECTED[/bold red]", rendered)
            self.assertIn("error [/dim][bad", rendered)


if __name__ == "__main__":
    unittest.main()
