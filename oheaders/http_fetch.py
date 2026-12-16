from __future__ import annotations

import http.client
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional

from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# HTTP FETCH ENGINE
# ═══════════════════════════════════════════════════════════════

class FetchError(Exception):
    """Raised for clean, user-facing network failures."""

class _RecordingRedirect(urllib.request.HTTPRedirectHandler):
    """Redirect handler that records each hop and enforces a hop limit."""

    def __init__(self, limit: int = 10) -> None:
        super().__init__()
        self.chain: List[Dict[str, Any]] = []
        self.max_redirections = max(0, int(limit))
        self.max_repeats = 4

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        self.chain.append({
            "url": req.full_url, "status": int(code),
            "location": newurl, "reason": str(msg),
            "hsts": headers.get("Strict-Transport-Security", "") if headers else "",
        })
        new_scheme = urllib.parse.urlsplit(newurl).scheme.lower()
        if new_scheme not in ("http", "https"):
            raise FetchError(f"redirect to unsupported scheme '{new_scheme}': {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)

def normalize_url(raw: str) -> str:
    """Turn user input into an absolute http(s) URL or raise ValueError."""
    u = (raw or "").strip().strip("'\"")
    if not u:
        raise ValueError("empty URL")
    if "://" not in u:
        u = "https://" + u
    parts = urllib.parse.urlsplit(u)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"unsupported scheme '{scheme}' (only http/https)")
    if not parts.hostname:
        raise ValueError("URL has no host")
    if parts.port is not None and not (0 < parts.port < 65536):
        raise ValueError("invalid port")
    path = parts.path or "/"
    return urllib.parse.urlunsplit((scheme, parts.netloc, path, parts.query, ""))

def host_of(url: str) -> str:
    try:
        return (urllib.parse.urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""

def _ssl_context(verify: bool) -> ssl.SSLContext:
    if verify:
        ctx = ssl.create_default_context()
    else:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx

def _describe_exc(e: BaseException) -> str:
    """Map low-level exceptions to short readable reasons."""
    if isinstance(e, FetchError):
        return str(e)
    if isinstance(e, urllib.error.URLError):
        r = e.reason
        if isinstance(r, ssl.SSLCertVerificationError):
            return f"TLS certificate verification failed: {getattr(r, 'verify_message', r)}"
        if isinstance(r, ssl.SSLError):
            return f"TLS error: {r.reason or r}"
        if isinstance(r, socket.gaierror):
            return "DNS resolution failed (host not found)"
        if isinstance(r, (socket.timeout, TimeoutError)):
            return "connection timed out"
        if isinstance(r, ConnectionRefusedError):
            return "connection refused"
        if isinstance(r, OSError) and getattr(r, "strerror", None):
            return f"network error: {r.strerror}"
        return f"network error: {r}"
    if isinstance(e, (socket.timeout, TimeoutError)):
        return "read timed out"
    if isinstance(e, ssl.SSLError):
        return f"TLS error: {e.reason or e}"
    if isinstance(e, http.client.HTTPException):
        return f"malformed HTTP response: {e.__class__.__name__}"
    if isinstance(e, ConnectionResetError):
        return "connection reset by peer"
    if isinstance(e, ValueError):
        return f"invalid URL: {e}"
    return f"{e.__class__.__name__}: {e}"

def fetch(url: str, method: str = "GET", extra_headers: Optional[Dict[str, str]] = None,
          follow: bool = True, timeout: Optional[float] = None,
          verify: Optional[bool] = None, body_limit: int = 65536) -> Dict[str, Any]:
    """
    Fetch a URL and return a response dict. Never raises: on failure the
    returned dict has an 'error' key and whatever partial data exists.
    """
    timeout = float(timeout if timeout is not None else CONFIG["timeout"])
    verify  = CONFIG["verify_tls"] if verify is None else verify
    result: Dict[str, Any] = {
        "url": url, "final_url": url, "status": 0, "reason": "",
        "headers": [], "chain": [], "elapsed": 0.0, "body": "",
        "error": "", "method": method, "http_version": "",
    }
    try:
        url = normalize_url(url)
        result["url"] = result["final_url"] = url
    except ValueError as e:
        result["error"] = f"invalid URL: {e}"
        return result

    redir = _RecordingRedirect(CONFIG["max_redirects"] if follow else 0)
    handlers: List[Any] = [urllib.request.HTTPSHandler(context=_ssl_context(verify))]
    if follow:
        handlers.append(redir)
    else:
        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):  # type: ignore[override]
                return None
        handlers.append(_NoRedirect())
    opener = urllib.request.build_opener(*handlers)

    hdrs = {
        "User-Agent": CONFIG["user_agent"],
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.7",
        "Accept-Encoding": "identity",
        "Connection": "close",
    }
    if extra_headers:
        hdrs.update(extra_headers)
    req = urllib.request.Request(url, headers=hdrs, method=method)
    t0 = time.time()
    resp = None
    try:
        try:
            resp = opener.open(req, timeout=timeout)
        except urllib.error.HTTPError as he:
            resp = he                      # 4xx/5xx still carry headers
        result["status"] = int(getattr(resp, "status", None) or resp.getcode() or 0)
        result["reason"] = str(getattr(resp, "reason", "") or "")
        result["final_url"] = resp.geturl() or url
        msg = resp.headers if hasattr(resp, "headers") else resp.info()
        result["headers"] = [(k, v) for k, v in msg.items()] if msg else []
        ver = getattr(getattr(resp, "fp", None), "version", None)
        if ver is None:
            ver = getattr(resp, "version", None)
        result["http_version"] = {10: "HTTP/1.0", 11: "HTTP/1.1"}.get(ver, "") if isinstance(ver, int) else ""
        if method != "HEAD" and body_limit > 0:
            try:
                raw = resp.read(body_limit)
                cs = "utf-8"
                ctype = msg.get("Content-Type", "") if msg else ""
                m = re.search(r"charset=([\w\-]+)", ctype or "", re.I)
                if m:
                    cs = m.group(1)
                try:
                    result["body"] = raw.decode(cs, "replace")
                except LookupError:
                    result["body"] = raw.decode("utf-8", "replace")
            except Exception:
                result["body"] = ""
    except Exception as e:  # noqa: BLE001 — every failure becomes a clean line
        result["error"] = _describe_exc(e)
    finally:
        try:
            if resp is not None:
                resp.close()
        except Exception:
            pass
    result["chain"] = redir.chain if follow else []
    result["elapsed"] = round(time.time() - t0, 3)
    return result

# ── header accessors (case-insensitive, duplicates preserved) ──

def h_all(resp: Dict[str, Any], name: str) -> List[str]:
    n = name.lower()
    return [v for k, v in resp.get("headers", []) if k.lower() == n]

def h_get(resp: Dict[str, Any], name: str) -> str:
    vals = h_all(resp, name)
    if not vals:
        return ""
    if name.lower() == "set-cookie":
        return vals[0]
    return ", ".join(v.strip() for v in vals)

def h_has(resp: Dict[str, Any], name: str) -> bool:
    return bool(h_all(resp, name))

def parse_raw_headers(text: str) -> Dict[str, Any]:
    """Parse pasted raw HTTP headers (status line optional) into a resp dict."""
    resp: Dict[str, Any] = {
        "url": "offline://raw", "final_url": "offline://raw", "status": 0,
        "reason": "", "headers": [], "chain": [], "elapsed": 0.0, "body": "",
        "error": "", "method": "RAW", "http_version": "",
    }
    last: Optional[int] = None
    for ln in text.replace("\r\n", "\n").split("\n"):
        if not ln.strip():
            continue
        m = re.match(r"^(HTTP/\d(?:\.\d)?)\s+(\d{3})\s*(.*)$", ln.strip(), re.I)
        if m:
            resp["http_version"] = m.group(1).upper()
            resp["status"] = int(m.group(2))
            resp["reason"] = m.group(3)
            resp["headers"] = []          # keep only the last response block
            last = None
            continue
        if ln[:1] in (" ", "\t") and last is not None:
            k, v = resp["headers"][last]
            resp["headers"][last] = (k, v + " " + ln.strip())
            continue
        if ":" in ln:
            k, v = ln.split(":", 1)
            k = k.strip()
            if re.match(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$", k):
                resp["headers"].append((k, v.strip()))
                last = len(resp["headers"]) - 1
    if not resp["status"] and resp["headers"]:
        resp["status"] = 200
    return resp
