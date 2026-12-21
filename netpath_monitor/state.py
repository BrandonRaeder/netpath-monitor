"""Cache persistence (status.json / probe_cache.json) and rate-limited desktop notifications."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from .advisor import MonitorSnapshot, Recommendation
from .history import append_probe_history
from .probe import ProbeReport
from .security import write_private_text


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    write_private_text(path, json.dumps(payload, indent=2), append=False)


def save_probe_cache(cache_dir: Path, report: ProbeReport, record_history: bool = True) -> Path:
    path = cache_dir / "probe_cache.json"
    _atomic_write_json(path, report.to_dict())
    if record_history:
        try:
            append_probe_history(cache_dir, report)
        except OSError:
            pass
    return path


def load_probe_cache(cache_dir: Path, max_age_seconds: float | None = None) -> ProbeReport | None:
    path = cache_dir / "probe_cache.json"
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        report = ProbeReport.from_dict(data)
    except (OSError, json.JSONDecodeError, TypeError, ValueError):
        return None
    if max_age_seconds is not None and (time.time() - report.timestamp) > max_age_seconds:
        return None
    return report


def save_status_snapshot(cache_dir: Path, snapshot: MonitorSnapshot) -> Path:
    path = cache_dir / "status.json"
    payload = snapshot.to_dict()
    payload["updated_at"] = time.time()
    _atomic_write_json(path, payload)
    return path


def load_status_snapshot(cache_dir: Path) -> dict[str, Any] | None:
    path = cache_dir / "status.json"
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


class DesktopNotifier:
    """Rate-limited wrapper around `notify-send` so recommendations alert without spamming."""

    def __init__(self, enabled: bool = True, cooldown_seconds: float = 180.0) -> None:
        self.enabled = enabled
        self.cooldown_seconds = cooldown_seconds
        self._last_sent: dict[str, float] = {}

    def _has_display(self) -> bool:
        return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY") or os.environ.get("DBUS_SESSION_BUS_ADDRESS"))

    def should_notify(self, key: str, now: float | None = None) -> bool:
        if not self.enabled:
            return False
        ts = now if now is not None else time.monotonic()
        last = self._last_sent.get(key)
        if last is not None and (ts - last) < self.cooldown_seconds:
            return False
        self._last_sent[key] = ts
        return True

    def notify_recommendation(self, rec: Recommendation) -> bool:
        """Send a desktop notification for actionable recommendations. Returns True if sent."""
        if rec.severity not in ("ACTION_RECOMMENDED", "PROXY_DOWN"):
            return False
        key = f"{rec.severity}:{rec.process_name or 'sys'}:{rec.remote_target or rec.transport_name}"
        if not self.should_notify(key):
            return False
        if not shutil.which("notify-send") or not self._has_display():
            return False

        body_lines = [rec.reason]
        if rec.surgical_command:
            body_lines.append(f"Try: {rec.surgical_command[:200]}")
        elif rec.start_hint:
            body_lines.append(f"Start: {rec.start_hint}")

        urgency = "normal" if rec.severity == "ACTION_RECOMMENDED" else "critical"
        try:
            subprocess.run(
                [
                    "notify-send",
                    "-a",
                    "netpath-monitor",
                    "-u",
                    urgency,
                    "-t",
                    "10000",
                    rec.title,
                    "\n".join(body_lines),
                ],
                check=False,
                timeout=3.0,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return True
        except (OSError, subprocess.TimeoutExpired):
            return False
