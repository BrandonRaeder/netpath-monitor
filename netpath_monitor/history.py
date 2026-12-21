"""Time-of-day probe history logger (JSONL) and hourly congestion analyzer."""

from __future__ import annotations

import csv
import io
import json
import time
from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from .probe import ProbeReport
from .security import write_private_text

HISTORY_FILENAME = "probe_history.jsonl"


@dataclass
class HistoryEntry:
    timestamp: float
    iso_time: str
    local_hour: int
    verdict: str
    ipv4_mbps: float | None
    ipv6_mbps: float | None
    best_alt: str
    best_alt_mbps: float | None
    alt_vs_ipv4_ratio: float | None
    ipv6_vs_ipv4_ratio: float | None
    probe_url: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> HistoryEntry:
        return cls(
            timestamp=float(d.get("timestamp", 0.0)),
            iso_time=str(d.get("iso_time", "")),
            local_hour=int(d.get("local_hour", 0)),
            verdict=str(d.get("verdict", "UNAVAILABLE")),
            ipv4_mbps=d.get("ipv4_mbps"),
            ipv6_mbps=d.get("ipv6_mbps"),
            best_alt=str(d.get("best_alt", "")),
            best_alt_mbps=d.get("best_alt_mbps"),
            alt_vs_ipv4_ratio=d.get("alt_vs_ipv4_ratio"),
            ipv6_vs_ipv4_ratio=d.get("ipv6_vs_ipv4_ratio"),
            probe_url=str(d.get("probe_url", "")),
        )


def append_probe_history(cache_dir: Path, report: ProbeReport) -> Path:
    """Append a ProbeReport summary line to probe_history.jsonl."""
    ts = report.timestamp or time.time()
    dt = datetime.fromtimestamp(ts)
    entry = HistoryEntry(
        timestamp=ts,
        iso_time=dt.strftime("%Y-%m-%d %H:%M:%S"),
        local_hour=dt.hour,
        verdict=report.verdict,
        ipv4_mbps=report.direct_ipv4.speed_mbps if (report.direct_ipv4 and report.direct_ipv4.ok) else None,
        ipv6_mbps=report.direct_ipv6.speed_mbps if (report.direct_ipv6 and report.direct_ipv6.ok) else None,
        best_alt=report.best_alternate,
        best_alt_mbps=report.best_alternate_mbps if report.best_alternate else None,
        alt_vs_ipv4_ratio=report.alt_vs_ipv4_ratio,
        ipv6_vs_ipv4_ratio=report.ipv6_vs_ipv4_ratio,
        probe_url=report.probe_url,
    )
    path = cache_dir / HISTORY_FILENAME
    write_private_text(path, json.dumps(entry.to_dict()) + "\n", append=True)
    return path


def load_probe_history(cache_dir: Path, limit: int | None = None) -> list[HistoryEntry]:
    """Read probe history entries from probe_history.jsonl."""
    path = cache_dir / HISTORY_FILENAME
    if not path.exists():
        return []
    entries: list[HistoryEntry] = []
    try:
        with path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    entries.append(HistoryEntry.from_dict(json.loads(line)))
                except (json.JSONDecodeError, TypeError, ValueError):
                    continue
    except OSError:
        return []
    if limit is not None and limit > 0:
        return entries[-limit:]
    return entries


@dataclass
class HourlyBucket:
    hour: int
    samples: int
    avg_ipv4_mbps: float | None
    avg_ipv6_mbps: float | None
    avg_alt_mbps: float | None
    bottleneck_pct: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def aggregate_by_hour(entries: list[HistoryEntry]) -> list[HourlyBucket]:
    """Aggregate probe speeds and bottleneck frequency by local hour (0-23)."""
    by_h: dict[int, list[HistoryEntry]] = defaultdict(list)
    for e in entries:
        by_h[e.local_hour].append(e)

    buckets: list[HourlyBucket] = []
    for h in sorted(by_h.keys()):
        group = by_h[h]
        v4s = [e.ipv4_mbps for e in group if e.ipv4_mbps is not None]
        v6s = [e.ipv6_mbps for e in group if e.ipv6_mbps is not None]
        alts = [e.best_alt_mbps for e in group if e.best_alt_mbps is not None]
        b_cnt = sum(1 for e in group if e.verdict in ("BOTTLENECK_CONFIRMED", "IPV4_DEGRADED_NO_ALT"))
        buckets.append(
            HourlyBucket(
                hour=h,
                samples=len(group),
                avg_ipv4_mbps=round(sum(v4s) / len(v4s), 1) if v4s else None,
                avg_ipv6_mbps=round(sum(v6s) / len(v6s), 1) if v6s else None,
                avg_alt_mbps=round(sum(alts) / len(alts), 1) if alts else None,
                bottleneck_pct=round((b_cnt / len(group)) * 100.0, 1),
            )
        )
    return buckets


def format_history_csv(entries: list[HistoryEntry]) -> str:
    buf = io.StringIO()
    fields = [
        "timestamp",
        "iso_time",
        "local_hour",
        "verdict",
        "ipv4_mbps",
        "ipv6_mbps",
        "best_alt",
        "best_alt_mbps",
        "alt_vs_ipv4_ratio",
        "ipv6_vs_ipv4_ratio",
        "probe_url",
    ]
    writer = csv.DictWriter(buf, fieldnames=fields)
    writer.writeheader()
    for e in entries:
        writer.writerow(e.to_dict())
    return buf.getvalue()


def _bar(val: float | None, scale_max: float = 150.0, width: int = 16) -> str:
    if val is None or val <= 0:
        return "·" * 2
    n = max(1, min(width, int(round((val / scale_max) * width))))
    return "█" * n


def format_history_table(entries: list[HistoryEntry]) -> str:
    if not entries:
        return "No probe history recorded yet. Run `netpath-monitor probe` or `netpath-monitor daemon`."
    lines = [
        f"{'Time':<19}  {'IPv4 Mbps':>9}  {'IPv6 Mbps':>9}  {'Alt Mbps':>14}  {'Ratio':>6}  {'Verdict'}",
        "-" * 84,
    ]
    for e in entries:
        v4 = f"{e.ipv4_mbps:6.1f}" if e.ipv4_mbps is not None else "  FAIL"
        v6 = f"{e.ipv6_mbps:6.1f}" if e.ipv6_mbps is not None else "   n/a"
        alt = f"{e.best_alt_mbps:6.1f} ({e.best_alt[:5]})" if (e.best_alt_mbps is not None and e.best_alt) else "           n/a"
        ratio = f"{e.alt_vs_ipv4_ratio:5.1f}x" if e.alt_vs_ipv4_ratio else (f"{e.ipv6_vs_ipv4_ratio:5.1f}x" if e.ipv6_vs_ipv4_ratio else "     -")
        lines.append(f"{e.iso_time:<19}  {v4:>9}  {v6:>9}  {alt:>14}  {ratio:>6}  {e.verdict}")
    return "\n".join(lines)


def format_hourly_table(buckets: list[HourlyBucket]) -> str:
    if not buckets:
        return "No probe history recorded yet. Run `netpath-monitor probe` or `netpath-monitor daemon`."
    max_speed = max(
        [v for b in buckets for v in (b.avg_ipv4_mbps, b.avg_ipv6_mbps, b.avg_alt_mbps) if v is not None] or [100.0]
    )
    lines = [
        f"{'Hour':<5}  {'N':>3}  {'IPv4':>7}  {'IPv6':>7}  {'Alt':>7}  {'464XLAT%':>8}  {'Alt/IPv6 vs IPv4'}",
        "-" * 78,
    ]
    for b in buckets:
        v4 = f"{b.avg_ipv4_mbps:5.1f}M" if b.avg_ipv4_mbps is not None else "  FAIL"
        v6 = f"{b.avg_ipv6_mbps:5.1f}M" if b.avg_ipv6_mbps is not None else "   n/a"
        alt = f"{b.avg_alt_mbps:5.1f}M" if b.avg_alt_mbps is not None else "   n/a"
        best_v = b.avg_alt_mbps if b.avg_alt_mbps is not None else b.avg_ipv6_mbps
        lines.append(
            f"{b.hour:02d}:00  {b.samples:>3}  {v4:>7}  {v6:>7}  {alt:>7}  {b.bottleneck_pct:7.0f}%  "
            f"{_bar(best_v, scale_max=max(max_speed, 20.0))}"
        )
    return "\n".join(lines)
