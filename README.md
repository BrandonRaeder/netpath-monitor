# netpath-monitor

[![CI](https://github.com/BrandonRaeder/netpath-monitor/actions/workflows/ci.yml/badge.svg)](https://github.com/BrandonRaeder/netpath-monitor/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Sponsor](https://img.shields.io/badge/Sponsor-GitHub%20Sponsors-ea4aaa?logo=githubsponsors)](https://github.com/sponsors/BrandonRaeder)

A lightweight, zero-dependency Linux system monitor that detects when **T-Mobile's 464XLAT / CLAT backend** (or carrier IPv4 degradation) is throttling your downloads and recommends — or surgically applies — **Cloudflare WARP** or any configured **alternate VPN/proxy** *only where it actually helps*, with zero system-wide routing side effects.

## The Problem

On T-Mobile (Home Internet, cellular tethering, and other IPv6 + 464XLAT networks):
- **Dual-stack / IPv6 hosts** bypass CLAT natively and run at full speed (often 50–250+ Mbps).
- **IPv4-only endpoints** — such as HuggingFace Xet (`cas-server.xethub.hf.co`), `us.aws.cdn.hf.co`, and IPv4-only AWS S3 / CDN origins — traverse the carrier's 464XLAT translation layer and frequently get capped at **~6–12 Mbps (~0.75–1.5 MB/s)**.
- Routing *only* those IPv4-only downloads through a local WARP proxy or alternate VPN restores full throughput without tunneling the rest of your machine.
- Conversely, if WARP itself is degraded or slower than Direct IPv4, you want to **avoid** it and fail over to a healthy alternate VPN/proxy (or stay direct).

## Features

| Command | What it does |
| --- | --- |
| `netpath-monitor watch` | Interactive live terminal dashboard (`rich` TUI with plain-text fallback). Tracks T-Mobile/464XLAT signals, alternate transport health, active downloads aggregated per PID via `ss -tinpH`, and exact copy-pasteable `HTTPS_PROXY=...` fixes. Press `p` to benchmark live, `q` to quit. |
| `netpath-monitor probe` | Benchmarks **Direct IPv4** vs **Direct IPv6** vs every ready alternate proxy/VPN (`curl`), computes speedup ratios, rejects degraded alternates that test slower than Direct IPv4, and caches the verdict. |
| `netpath-monitor check <host>` | Checks DNS `A` and `AAAA` records to classify a host as `ipv4_only` (464XLAT risk → **USE WARP/ALT**) vs `dual_stack` / `ipv6_only` (**DIRECT OK**). Add `--bench` to benchmark that exact URL. |
| `warp-auto <cmd...>` | Surgical per-command wrapper (`netpath-monitor run -- <cmd...>`). Injects `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY` **only** when a 464XLAT bottleneck is active, the target is IPv4-only (or a HuggingFace/Xet tool), and a healthy fast proxy is ready. |
| `netpath-monitor proxy` | **Smart auto-routing local HTTP proxy (`http://127.0.0.1:40001`)** & HTTP→SOCKS5 bridge. Point *any* app (including Python `httpx`/`requests` without `socksio`) at `HTTPS_PROXY=http://127.0.0.1:40001`: dual-stack IPv6 & LAN/Tailscale hosts go **direct**, while IPv4-only hosts automatically tunnel through the fastest healthy WARP/alt SOCKS5 proxy with failover. |
| `netpath-monitor history` | Time-of-day speed & 464XLAT congestion logger (`probe_history.jsonl`). View recent benchmarks, `--by-hour` hourly congestion charts, or export `--csv` / `--json`. |
| `netpath-monitor daemon` | Low-overhead background watcher for `systemd --user`. Updates `~/.cache/netpath-monitor/status.json` and sends rate-limited desktop notifications via `notify-send` when a sustained throttled IPv4 download is detected. |
| `netpath-monitor prompt` | Prints a tiny badge (`[NET:OK]`, `[464XLAT:WARP]`, `[CLAT-CAP! USE WARP]`, `[464XLAT:PROXY-DOWN]`) for bash/zsh prompts or `tmux`. |
| `netpath-monitor doctor` | Inspects system tools (`ss`, `ip`, `curl`, `warp-cli`, `notify-send`, `wg-quick`), network stack, 464XLAT heuristics, and configured transports. |

## Requirements

- Linux with `ip`, `ss` (`iproute2`), and `curl`
- Python 3.11+ (uses only the Python standard library; `rich` is optional for the full-screen TUI)
- Optional: `warp-cli` (Cloudflare WARP), `notify-send` (`libnotify-bin`) for desktop alerts, or any SOCKS5/HTTP/WireGuard VPN

## Installation

### Option 1: Direct symlink install (no virtualenv needed)

```bash
git clone https://github.com/BrandonRaeder/netpath-monitor.git
cd netpath-monitor
./install.sh
```

To also install and enable the background monitor daemon and/or the smart local HTTP proxy (`systemd --user`):

```bash
./install.sh --with-service   # background desktop-notification daemon
./install.sh --with-proxy     # smart HTTP proxy on http://127.0.0.1:40001
./install.sh --all            # both services
```

### Option 2: `pip` / `pipx` / `uv`

```bash
pip install .            # stdlib only (plain-text TUI fallback)
pip install ".[tui]"     # includes rich for the full interactive TUI
```

## Quick Start

```bash
# 1. Inspect network stack, 464XLAT detection, and WARP/VPN readiness
netpath-monitor doctor

# 2. Benchmark Direct IPv4 vs Direct IPv6 vs ready alternate proxies
netpath-monitor probe

# 3. Check if an endpoint is IPv4-only before downloading
netpath-monitor check cas-server.xethub.hf.co
netpath-monitor check us.aws.cdn.hf.co
netpath-monitor check huggingface.co

# 4. Launch the live monitor dashboard (press 'p' to probe, 'q' to quit)
netpath-monitor watch

# 5. Surgically route a download through WARP/alt ONLY when 464XLAT hurts
warp-auto hf download meta-llama/Llama-3.1-8B-Instruct
warp-auto --dry-run curl -LO https://cas-server.xethub.hf.co/example

# 6. Run the smart HTTP proxy (auto-routes IPv4-only -> WARP, IPv6/LAN -> direct; no socksio needed!)
netpath-monitor proxy --verbose
# In another shell:
HTTPS_PROXY=http://127.0.0.1:40001 hf download meta-llama/Llama-3.1-8B-Instruct

# 7. View time-of-day T-Mobile tower & 464XLAT congestion history
netpath-monitor history
netpath-monitor history --by-hour
netpath-monitor history --csv > isp_log.csv
```

### Example Output

```text
$ netpath-monitor probe
Direct IPv4 :   0.94 MB/s (   7.5 Mbps) connect=36ms ttfb=198ms OK
Direct IPv6 :  12.24 MB/s (  98.0 Mbps) connect=44ms ttfb=122ms OK
Alt warp    :  11.80 MB/s (  94.4 Mbps) connect=18ms ttfb=140ms OK

Verdict     : BOTTLENECK_CONFIRMED
Summary     : T-Mobile 464XLAT/IPv4 bottleneck active: Direct IPv4=7.5 Mbps (0.94 MB/s) vs warp=94.4 Mbps (12.6x faster).
```

```text
$ netpath-monitor check cas-server.xethub.hf.co
Host        : cas-server.xethub.hf.co
DNS Mode    : ipv4_only
A  (IPv4)   : 98.85.11.133, 32.192.164.236, ...
AAAA (IPv6) : none
Hint Match  : matches known IPv4-only / 464XLAT-sensitive host list

Advice      : [ACTION_RECOMMENDED] USE WARP for cas-server.xethub.hf.co
Reason      : cas-server.xethub.hf.co has A records only (no AAAA) and T-Mobile/464XLAT bottleneck active.
Surgical    : HTTPS_PROXY=socks5h://127.0.0.1:40000 <download-command>
```

## Configuring Alternate VPNs & Proxies

Edit `~/.config/netpath-monitor/config.toml` (created by `netpath-monitor init-config`). Transports are tried in `priority` order, ranked by actual probed download speed, and automatically skipped if degraded:

```toml
[[transports]]
name = "warp"
kind = "socks5_proxy"
priority = 10
proxy_url = "socks5h://127.0.0.1:40000"
warp_cli = true
env_vars = ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"]
start_hint = "warp-cli mode proxy && warp-cli proxy port 40000 && warp-cli connect"
enabled = true

# Optional fallback SOCKS5 / HTTP proxy (e.g. Mullvad, wireproxy, SSH -D tunnel)
# [[transports]]
# name = "mullvad-socks"
# kind = "socks5_proxy"
# priority = 20
# proxy_url = "socks5h://127.0.0.1:1080"
# env_vars = ["ALL_PROXY", "HTTPS_PROXY", "HTTP_PROXY"]
# start_hint = "mullvad connect"
# enabled = true

# Optional WireGuard interface to benchmark alongside proxies
# [[transports]]
# name = "wg0"
# kind = "vpn_interface"
# priority = 30
# interface = "wg0"
# start_hint = "sudo wg-quick up wg0"
# enabled = true
```

## Real-World Cloudflare WARP Notes on Linux

1. **SOCKS5 vs HTTP auto-detection:** Modern `warp-cli` builds listen as a **SOCKS5** proxy on `127.0.0.1:40000` (`socks5h://127.0.0.1:40000`), while some custom bridges/older builds speak HTTP `CONNECT`. `netpath-monitor` sends a <1 ms handshake check and automatically picks the right scheme.
2. **GNOME tray app (`warp-taskbar`) fighting proxy mode:** If `warp-taskbar` is running, it can silently overwrite `Mode: WarpProxy` back to full-tunnel `Mode: Warp` on connect. `netpath-monitor` detects and flags `[Warp mode — not Proxy]`. To keep headless `WarpProxy` mode stable:
   ```bash
   pkill warp-taskbar
   mkdir -p ~/.config/autostart
   printf '[Desktop Entry]\nHidden=true\n' > ~/.config/autostart/com.cloudflare.WarpTaskbar.desktop
   ```
3. **`WarpProxy` + `MASQUE` vs `WireGuard`:** On `warp-cli 2026+`, `WarpProxy` mode uses the default `MASQUE` protocol; forcing `warp-cli tunnel protocol set WireGuard` causes `warp-svc` to revert `WarpProxy` → `Warp` on connect. If `MASQUE` proxy mode is slow on your tower, `netpath-monitor` detects the degradation and recommends failing over to an alternate WireGuard/SOCKS5 proxy (such as `wireproxy` or a secondary VPN).
4. **Python `httpx` / `hf` with SOCKS5:** `curl`, `git`, `uv`, and Rust Xet support `socks5h://` natively. For Python `httpx`/`requests` without `socksio`, either install `pip install --user socksio` **or** run `netpath-monitor proxy` and use `HTTPS_PROXY=http://127.0.0.1:40001` — the built-in proxy speaks standard HTTP `CONNECT` on the front and bridges to WARP's SOCKS5 `:40000` on the back while keeping IPv6 and LAN traffic direct!

## Shell Prompt & `tmux` Integration

```bash
# ~/.bashrc
PS1='$(netpath-monitor prompt 2>/dev/null) '"$PS1"
```

```tmux
# ~/.tmux.conf
set -g status-right '#(netpath-monitor prompt) %H:%M'
```

## Development & Tests

```bash
python3 -m unittest discover -s tests -v
```

## Support

If `netpath-monitor` saved you hours waiting on throttled downloads, consider supporting development via [GitHub Sponsors](https://github.com/sponsors/BrandonRaeder).

## License

[MIT](LICENSE)
