from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from .finding_model import finding
from .http_fetch import h_all, host_of

# ═══════════════════════════════════════════════════════════════
# MODULE — COOKIE FLAGS AUDITOR
# ═══════════════════════════════════════════════════════════════

_SESSION_NAME_RE = re.compile(
    r"(sess|sid|token|auth|jwt|login|remember|csrf|xsrf|account|user|"
    r"phpsessid|jsessionid|asp\.net_sessionid|connect\.sid|laravel_session|"
    r"_session|access|refresh|identity)", re.I)
_TRACKER_RE = re.compile(r"^(_ga|_gid|_gat|_fbp|_hj|__utm|_gcl|ajs_|mp_|_clck|_clsk)", re.I)

def parse_set_cookie(header: str) -> Dict[str, Any]:
    parts = [p.strip() for p in header.split(";")]
    name, _, value = parts[0].partition("=")
    c: Dict[str, Any] = {
        "name": name.strip(), "value_len": len(value.strip()), "secure": False,
        "httponly": False, "samesite": None, "path": None, "domain": None,
        "expires": None, "max_age": None, "partitioned": False,
        "priority": None, "raw": header,
    }
    for attr in parts[1:]:
        k, _, v = attr.partition("=")
        k = k.strip().lower(); v = v.strip()
        if k == "secure":
            c["secure"] = True
        elif k == "httponly":
            c["httponly"] = True
        elif k == "samesite":
            c["samesite"] = v.capitalize() if v else ""
        elif k == "path":
            c["path"] = v
        elif k == "domain":
            c["domain"] = v.lower()
        elif k == "expires":
            c["expires"] = v
        elif k == "max-age":
            try:
                c["max_age"] = int(v)
            except ValueError:
                c["max_age"] = None
        elif k == "partitioned":
            c["partitioned"] = True
        elif k == "priority":
            c["priority"] = v
    return c

def _cookie_lifetime_days(c: Dict[str, Any]) -> Optional[float]:
    if c["max_age"] is not None:
        return c["max_age"] / 86400.0
    if c["expires"]:
        for fmt in ("%a, %d %b %Y %H:%M:%S GMT", "%a, %d-%b-%Y %H:%M:%S GMT",
                    "%A, %d-%b-%y %H:%M:%S GMT", "%a, %d %b %Y %H:%M:%S %Z"):
            try:
                dt = datetime.strptime(c["expires"], fmt).replace(tzinfo=timezone.utc)
                return (dt - datetime.now(timezone.utc)).total_seconds() / 86400.0
            except ValueError:
                continue
    return None

def analyze_cookies(resp: Dict[str, Any]) -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
    f: List[Dict[str, str]] = []
    raw = h_all(resp, "Set-Cookie")
    is_https = resp.get("final_url", "").lower().startswith("https://")
    host = host_of(resp.get("final_url", ""))
    cookies = [parse_set_cookie(r) for r in raw]
    details: Dict[str, Any] = {"cookies": [], "score": 100}
    if not cookies:
        f.append(finding("cookies", "cookie-none", "pass", "No cookies set on this response"))
        details["score"] = 100
        return f, details
    total_pen = 0
    for c in cookies:
        n = c["name"] or "(unnamed)"
        sensitive = bool(_SESSION_NAME_RE.search(n)) and not _TRACKER_RE.match(n)
        tag = " (session-like)" if sensitive else ""
        pen = 0
        issues: List[str] = []
        ss = c["samesite"]
        if not c["secure"]:
            sev = "high" if sensitive and is_https else ("medium" if is_https else "low")
            f.append(finding("cookies", "cookie-no-secure", sev,
                             f"Cookie '{n}'{tag} missing Secure",
                             "Cookie can be sent over plaintext HTTP and stolen on the wire.",
                             "Add the Secure attribute.", c["raw"][:160]))
            pen += {"high": 30, "medium": 15, "low": 5}[sev]; issues.append("no-Secure")
        if not c["httponly"]:
            if sensitive:
                f.append(finding("cookies", "cookie-no-httponly", "high",
                                 f"Cookie '{n}'{tag} missing HttpOnly",
                                 "JavaScript (and therefore XSS) can read this session cookie.",
                                 "Add the HttpOnly attribute.", c["raw"][:160]))
                pen += 25
            else:
                f.append(finding("cookies", "cookie-no-httponly", "info",
                                 f"Cookie '{n}' readable by JavaScript",
                                 "Acceptable for non-sensitive/UI cookies."))
            issues.append("no-HttpOnly")
        if ss is None:
            f.append(finding("cookies", "cookie-no-samesite", "medium" if sensitive else "low",
                             f"Cookie '{n}'{tag} has no SameSite attribute",
                             "Browsers default to Lax, but explicit values avoid "
                             "cross-browser inconsistencies and CSRF gaps.",
                             "Add SameSite=Lax (or Strict for session cookies)."))
            pen += 10 if sensitive else 3; issues.append("no-SameSite")
        elif ss.lower() == "none":
            if not c["secure"]:
                f.append(finding("cookies", "cookie-samesite-none-insecure", "medium",
                                 f"Cookie '{n}' SameSite=None without Secure",
                                 "Modern browsers reject this cookie entirely.",
                                 "Add Secure, or use SameSite=Lax."))
                pen += 10
            elif sensitive:
                f.append(finding("cookies", "cookie-samesite-none", "medium",
                                 f"Cookie '{n}'{tag} uses SameSite=None",
                                 "Sent on all cross-site requests — CSRF protection relies "
                                 "entirely on tokens.", "Use SameSite=Lax unless cross-site "
                                 "use is required."))
                pen += 8
            issues.append("SameSite=None")
        elif ss.lower() not in ("lax", "strict"):
            f.append(finding("cookies", "cookie-samesite-bad", "low",
                             f"Cookie '{n}' has invalid SameSite='{ss}'",
                             "Invalid values are treated as if absent.", "Use Lax or Strict."))
            pen += 4
        # prefixes
        if n.startswith("__Host-"):
            bad = []
            if not c["secure"]:
                bad.append("Secure")
            if c["domain"]:
                bad.append("no Domain")
            if c["path"] != "/":
                bad.append("Path=/")
            if bad:
                f.append(finding("cookies", "cookie-host-prefix", "medium",
                                 f"Cookie '{n}' violates __Host- prefix rules",
                                 "Requires: " + ", ".join(bad) + " — browsers will reject it."))
                pen += 10
            else:
                f.append(finding("cookies", "cookie-host-ok", "pass",
                                 f"Cookie '{n}' uses the __Host- prefix correctly"))
        elif n.startswith("__Secure-"):
            if not c["secure"]:
                f.append(finding("cookies", "cookie-secure-prefix", "medium",
                                 f"Cookie '{n}' uses __Secure- without Secure",
                                 "Browsers will reject it."))
                pen += 10
        elif sensitive and is_https:
            f.append(finding("cookies", "cookie-prefix-suggest", "info",
                             f"Cookie '{n}' could use the __Host- prefix",
                             "__Host- locks the cookie to this exact host, blocking "
                             "sub-domain cookie tossing."))
        # scope
        if c["domain"]:
            d = c["domain"].lstrip(".")
            if host and d != host and host.endswith("." + d):
                sev = "medium" if sensitive else "low"
                f.append(finding("cookies", "cookie-broad-domain", sev,
                                 f"Cookie '{n}' scoped to parent domain '{c['domain']}'",
                                 "Every sub-domain receives (and can overwrite) this cookie.",
                                 "Drop the Domain attribute to make it host-only."))
                pen += 8 if sensitive else 2; issues.append("broad-domain")
        if c["path"] not in (None, "/", "") and sensitive:
            f.append(finding("cookies", "cookie-path", "info",
                             f"Cookie '{n}' has Path={c['path']}",
                             "Path is not a security boundary; don't rely on it for isolation."))
        life = _cookie_lifetime_days(c)
        if life is not None and sensitive and life > 30:
            f.append(finding("cookies", "cookie-long-life", "low",
                             f"Session-like cookie '{n}' lives {life:.0f} days",
                             "Long-lived auth cookies widen the theft window.",
                             "Shorten Max-Age / Expires for authentication cookies."))
            pen += 4; issues.append("long-lived")
        if c["value_len"] > 0 and c["value_len"] < 16 and sensitive:
            f.append(finding("cookies", "cookie-short-value", "low",
                             f"Session-like cookie '{n}' value is short ({c['value_len']} chars)",
                             "Short session identifiers may be guessable.",
                             "Use ≥128-bit random session IDs."))
            pen += 4
        if not issues and c["secure"] and c["httponly"]:
            f.append(finding("cookies", "cookie-ok", "pass", f"Cookie '{n}' is well-flagged"))
        c["sensitive"] = sensitive
        c["issues"] = issues
        c["lifetime_days"] = round(life, 1) if life is not None else None
        details["cookies"].append({k: v for k, v in c.items() if k != "raw"})
        total_pen = max(total_pen, pen) + (pen // 4)
    details["score"] = max(0, 100 - total_pen)
    return f, details
