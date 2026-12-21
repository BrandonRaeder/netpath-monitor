"""Security utilities: credential redaction, safe shell quoting, URL validation, private file I/O."""

from __future__ import annotations

import os
import re
import shlex
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

# Sensitive CLI flags whose following argument (or =value) must be redacted
_SENSITIVE_FLAGS = frozenset(
    {
        "--token",
        "--api-key",
        "--apikey",
        "--api_key",
        "--password",
        "--passwd",
        "--pass",
        "--secret",
        "--auth",
        "--access-token",
        "--bearer",
        "--proxy-user",
        "-u",
        "--user",
        "-U",
    }
)

_HEADER_FLAGS = frozenset({"-H", "--header"})

_SENSITIVE_HEADER_PREFIXES = (
    "authorization:",
    "proxy-authorization:",
    "cookie:",
    "x-api-key:",
    "x-auth-token:",
)

# Inline secret patterns inside arbitrary strings/args
_URL_USERINFO_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s@:]+(?::[^/\s@]*)?)@")
_BEARER_RE = re.compile(r"(?i)\b(Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{6,}")
_KNOWN_TOKEN_RE = re.compile(
    r"\b("
    r"hf_[A-Za-z0-9]{12,}|"
    r"gh[pousr]_[A-Za-z0-9]{16,}|"
    r"github_pat_[A-Za-z0-9_]{20,}|"
    r"sk-[A-Za-z0-9_-]{16,}|"
    r"AIza[0-9A-Za-z_-]{20,}"
    r")\b"
)


def redact_url_credentials(url: str) -> str:
    """Mask userinfo in URLs (`scheme://user:pass@host` -> `scheme://***@host`)."""
    if not url or "@" not in url:
        return url
    try:
        parsed = urlsplit(url)
        if parsed.username is None and parsed.password is None:
            return url
        host = parsed.hostname or ""
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        netloc = f"***@{host}"
        if parsed.port is not None:
            netloc += f":{parsed.port}"
        return urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, parsed.fragment))
    except ValueError:
        return _URL_USERINFO_RE.sub(r"\1***@", url)


def redact_inline_secrets(text: str) -> str:
    """Redact URL credentials, auth headers, and common API token formats from a string."""
    if not text:
        return text
    out = _URL_USERINFO_RE.sub(r"\1***@", text)
    out = _BEARER_RE.sub(r"\1 <REDACTED>", out)
    out = _KNOWN_TOKEN_RE.sub("<REDACTED>", out)
    return out


def sanitize_argv_for_display(parts: list[str]) -> str:
    """Redact credentials/secrets from argv and shell-quote each token safely for copy-paste."""
    sanitized: list[str] = []
    redact_next = False
    header_next = False

    for raw in parts:
        # Strip ASCII control chars / newlines
        arg = "".join(ch for ch in raw if ch >= " " and ch != "\x7f")
        if redact_next:
            sanitized.append("<REDACTED>")
            redact_next = False
            continue
        if header_next:
            header_next = False
            low = arg.lstrip().lower()
            if any(low.startswith(pref) for pref in _SENSITIVE_HEADER_PREFIXES):
                hdr_name = arg.split(":", 1)[0]
                sanitized.append(f"{hdr_name}: <REDACTED>")
            else:
                sanitized.append(redact_inline_secrets(arg))
            continue

        low_arg = arg.lower()
        if low_arg in _SENSITIVE_FLAGS:
            sanitized.append(arg)
            redact_next = True
            continue
        if arg in _HEADER_FLAGS or low_arg in _HEADER_FLAGS:
            sanitized.append(arg)
            header_next = True
            continue

        # Handle --flag=value forms
        if "=" in arg and arg.startswith("-"):
            flag_part, _val_part = arg.split("=", 1)
            if flag_part.lower() in _SENSITIVE_FLAGS:
                sanitized.append(f"{flag_part}=<REDACTED>")
                continue
            if flag_part.lower() in ("--header",):
                low_v = _val_part.lstrip().lower()
                if any(low_v.startswith(pref) for pref in _SENSITIVE_HEADER_PREFIXES):
                    hdr_name = _val_part.split(":", 1)[0]
                    sanitized.append(f"{flag_part}={hdr_name}: <REDACTED>")
                    continue

        # Handle KEY=VALUE env assignments containing secret names
        if "=" in arg and not arg.startswith("-") and "://" not in arg.split("=", 1)[0]:
            k, _v = arg.split("=", 1)
            if any(tok in k.upper() for tok in ("TOKEN", "SECRET", "PASSWORD", "PASSWD", "API_KEY", "APIKEY")):
                sanitized.append(f"{k}=<REDACTED>")
                continue

        sanitized.append(redact_inline_secrets(arg))

    return " ".join(shlex.quote(a) for a in sanitized if a)


def has_control_chars(text: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in text)


def is_valid_http_url(url: str) -> bool:
    """Validate that `url` is a clean http:// or https:// URL safe to pass to curl."""
    if not url or url.startswith("-") or has_control_chars(url) or any(ch.isspace() for ch in url):
        return False
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    return parsed.scheme.lower() in ("http", "https") and bool(parsed.hostname)


def ensure_private_dir(path: Path) -> None:
    """Create directory if needed and tighten permissions to 0o700."""
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


def write_private_text(path: Path, text: str, append: bool = False) -> None:
    """Write or append UTF-8 text with 0o600 permissions inside a 0o700 parent directory."""
    ensure_private_dir(path.parent)
    encoded = text.encode("utf-8")
    if append:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, encoded)
        finally:
            os.close(fd)
        return

    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, encoded)
    finally:
        os.close(fd)
    tmp.replace(path)
