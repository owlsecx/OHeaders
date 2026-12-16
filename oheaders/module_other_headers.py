from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

from .finding_model import finding
from .http_fetch import h_get, h_has

# ═══════════════════════════════════════════════════════════════
# MODULE — OTHER SECURITY HEADERS
# ═══════════════════════════════════════════════════════════════

_REFERRER_RANK = {
    "no-referrer": ("pass", 100), "same-origin": ("pass", 100),
    "strict-origin": ("pass", 95), "strict-origin-when-cross-origin": ("pass", 90),
    "origin": ("low", 70), "origin-when-cross-origin": ("low", 65),
    "no-referrer-when-downgrade": ("medium", 40), "unsafe-url": ("high", 10),
}

_POWERFUL_FEATURES = [
    "camera", "microphone", "geolocation", "payment", "usb", "serial", "hid",
    "bluetooth", "display-capture", "midi", "clipboard-read", "screen-wake-lock",
    "xr-spatial-tracking", "publickey-credentials-get", "browsing-topics",
    "interest-cohort", "magnetometer", "gyroscope", "accelerometer",
]

def analyze_content_type(resp: Dict[str, Any]) -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
    f: List[Dict[str, str]] = []
    xcto = h_get(resp, "X-Content-Type-Options").strip().lower()
    ctype = h_get(resp, "Content-Type")
    score = 100
    if xcto == "nosniff":
        f.append(finding("content", "xcto-ok", "pass", "X-Content-Type-Options: nosniff"))
    elif xcto:
        f.append(finding("content", "xcto-bad", "medium", f"Invalid X-Content-Type-Options '{xcto}'",
                         "Only 'nosniff' is valid.", "X-Content-Type-Options: nosniff"))
        score = 40
    else:
        f.append(finding("content", "xcto-missing", "medium", "X-Content-Type-Options missing",
                         "Browsers may MIME-sniff responses into executable script/HTML.",
                         "X-Content-Type-Options: nosniff"))
        score = 30
    if not ctype:
        f.append(finding("content", "ctype-missing", "low", "No Content-Type header",
                         "Forces browsers to guess the type.", "Always send Content-Type."))
        score -= 15
    elif ctype.lower().startswith("text/html") and "charset" not in ctype.lower():
        f.append(finding("content", "ctype-charset", "low", "HTML Content-Type without charset",
                         "Charset sniffing has enabled UTF-7 style XSS historically.",
                         "Content-Type: text/html; charset=utf-8"))
        score -= 10
    return f, {"xcto": xcto, "content_type": ctype, "score": max(0, score)}

def analyze_referrer(resp: Dict[str, Any]) -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
    f: List[Dict[str, str]] = []
    raw = h_get(resp, "Referrer-Policy")
    # Multiple comma-separated tokens: the last one the browser understands wins
    tokens = [t.strip().lower() for t in raw.split(",") if t.strip()]
    effective = ""
    for t in tokens:
        if t in _REFERRER_RANK:
            effective = t
    if not raw:
        f.append(finding("referrer", "ref-missing", "low", "Referrer-Policy missing",
                         "Browser default (strict-origin-when-cross-origin) applies; explicit "
                         "is better and protects older browsers.",
                         "Referrer-Policy: strict-origin-when-cross-origin"))
        return f, {"value": raw, "effective": "", "score": 60}
    if not effective:
        f.append(finding("referrer", "ref-invalid", "medium", f"Invalid Referrer-Policy '{raw}'",
                         "No recognised token — header ignored.",
                         "Referrer-Policy: strict-origin-when-cross-origin"))
        return f, {"value": raw, "effective": "", "score": 40}
    sev, score = _REFERRER_RANK[effective]
    if sev == "pass":
        f.append(finding("referrer", "ref-ok", "pass", f"Referrer-Policy: {effective}"))
    else:
        f.append(finding("referrer", "ref-weak", sev, f"Weak Referrer-Policy '{effective}'",
                         "Full URLs (paths, query tokens) may leak to third parties.",
                         "Referrer-Policy: strict-origin-when-cross-origin"))
    return f, {"value": raw, "effective": effective, "score": score}

def parse_permissions_policy(value: str) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    for m in re.finditer(r"([a-z0-9-]+)\s*=\s*(\([^)]*\)|\*|self|[^,]+)", value, re.I):
        feat = m.group(1).lower()
        al = m.group(2).strip()
        if al.startswith("("):
            out[feat] = [x.strip() for x in al[1:-1].split() if x.strip()]
        else:
            out[feat] = [al]
    return out

def analyze_permissions(resp: Dict[str, Any]) -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
    f: List[Dict[str, str]] = []
    pp = h_get(resp, "Permissions-Policy")
    fp = h_get(resp, "Feature-Policy")
    if fp:
        f.append(finding("permissions", "fp-deprecated", "info", "Feature-Policy is deprecated",
                         "Replaced by Permissions-Policy (different syntax).",
                         "Migrate to Permissions-Policy."))
    if not pp:
        f.append(finding("permissions", "pp-missing", "low", "Permissions-Policy missing",
                         "Embedded third-party content may request camera, mic, geolocation, etc.",
                         "Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()"))
        return f, {"value": "", "features": {}, "score": 50 if not fp else 60}
    feats = parse_permissions_policy(pp)
    score = 100
    if not feats:
        f.append(finding("permissions", "pp-invalid", "low", "Permissions-Policy unparsable",
                         "Use structured-header syntax: feature=(allowlist).", "", pp[:120]))
        return f, {"value": pp, "features": {}, "score": 40}
    wild = [k for k, v in feats.items() if "*" in v and k in _POWERFUL_FEATURES]
    for k in wild:
        f.append(finding("permissions", "pp-wild", "medium", f"Permissions-Policy grants '{k}' to all origins",
                         "Any embedded frame may use this powerful feature.", f"{k}=() or {k}=(self)"))
        score -= 15
    locked = [k for k in _POWERFUL_FEATURES[:8] if feats.get(k) == []]
    if locked:
        f.append(finding("permissions", "pp-ok", "pass",
                         f"Permissions-Policy disables: {', '.join(locked)}"))
    unset = [k for k in ("camera", "microphone", "geolocation") if k not in feats]
    if unset:
        f.append(finding("permissions", "pp-unset", "info",
                         f"Powerful features not restricted: {', '.join(unset)}",
                         "Unlisted features default to 'self'.",
                         ", ".join(f"{k}=()" for k in unset)))
        score -= 5 * len(unset)
    return f, {"value": pp, "features": feats, "score": max(0, score)}

def analyze_isolation(resp: Dict[str, Any]) -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
    f: List[Dict[str, str]] = []
    coop = h_get(resp, "Cross-Origin-Opener-Policy").split(";")[0].strip().lower()
    coep = h_get(resp, "Cross-Origin-Embedder-Policy").split(";")[0].strip().lower()
    corp = h_get(resp, "Cross-Origin-Resource-Policy").strip().lower()
    score = 0
    if coop in ("same-origin",):
        f.append(finding("isolation", "coop-ok", "pass", "COOP: same-origin")); score += 45
    elif coop == "same-origin-allow-popups":
        f.append(finding("isolation", "coop-popups", "pass", "COOP: same-origin-allow-popups")); score += 35
    elif coop == "unsafe-none" or not coop:
        f.append(finding("isolation", "coop-missing", "low",
                         "Cross-Origin-Opener-Policy not set" if not coop else "COOP: unsafe-none",
                         "Cross-origin windows keep a handle to this page (XS-Leaks, tabnabbing).",
                         "Cross-Origin-Opener-Policy: same-origin"))
    else:
        f.append(finding("isolation", "coop-invalid", "low", f"Invalid COOP '{coop}'", "", "same-origin"))
    if coep in ("require-corp", "credentialless"):
        f.append(finding("isolation", "coep-ok", "pass", f"COEP: {coep}")); score += 25
    else:
        f.append(finding("isolation", "coep-missing", "info",
                         "Cross-Origin-Embedder-Policy not set",
                         "Required (with COOP) for crossOriginIsolated features; optional otherwise.",
                         "Cross-Origin-Embedder-Policy: require-corp"))
    if corp in ("same-origin", "same-site"):
        f.append(finding("isolation", "corp-ok", "pass", f"CORP: {corp}")); score += 30
    elif corp == "cross-origin":
        f.append(finding("isolation", "corp-cross", "info", "CORP: cross-origin (public resource)"))
        score += 15
    else:
        f.append(finding("isolation", "corp-missing", "low",
                         "Cross-Origin-Resource-Policy not set",
                         "Other sites can embed this response (Spectre-style side channels).",
                         "Cross-Origin-Resource-Policy: same-origin"))
    if coop == "same-origin" and coep in ("require-corp", "credentialless"):
        f.append(finding("isolation", "xoi", "pass", "Page is cross-origin isolated"))
    return f, {"coop": coop, "coep": coep, "corp": corp, "score": min(100, score + 20)}

def analyze_cache(resp: Dict[str, Any]) -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
    f: List[Dict[str, str]] = []
    cc = h_get(resp, "Cache-Control").lower()
    pragma = h_get(resp, "Pragma").lower()
    url = resp.get("final_url", "").lower()
    has_cookies = h_has(resp, "Set-Cookie")
    sensitive_path = bool(re.search(r"/(login|signin|account|admin|profile|checkout|"
                                     r"dashboard|settings|auth|user|api|cart|billing)", url))
    sensitive = has_cookies or sensitive_path
    directives = {d.strip().split("=")[0] for d in cc.split(",") if d.strip()}
    score = 100
    if "no-store" in directives:
        f.append(finding("cache", "cache-nostore", "pass", "Cache-Control: no-store"))
    elif sensitive:
        why = "sets cookies" if has_cookies else "looks like a sensitive path"
        if "public" in directives:
            f.append(finding("cache", "cache-public", "medium",
                             f"Response {why} but is marked Cache-Control: public",
                             "Shared caches/CDNs may store personalised content.",
                             "Cache-Control: no-store, max-age=0"))
            score = 30
        elif not cc:
            f.append(finding("cache", "cache-missing", "low",
                             f"Response {why} but has no Cache-Control",
                             "Heuristic caching may keep private data in browser/proxy caches.",
                             "Cache-Control: no-store, max-age=0"))
            score = 55
        elif "private" in directives or "no-cache" in directives:
            f.append(finding("cache", "cache-private", "info",
                             f"Cache-Control: {cc}",
                             "Acceptable; consider no-store for authenticated pages."))
            score = 85
        else:
            f.append(finding("cache", "cache-weak", "low",
                             f"Response {why} with permissive Cache-Control '{cc}'",
                             "", "Cache-Control: no-store, max-age=0"))
            score = 60
    else:
        f.append(finding("cache", "cache-public-ok", "info",
                         f"Cache-Control: {cc or '(none)'} — public content, caching is fine"))
        score = 90 if cc else 80
    if pragma and not cc:
        f.append(finding("cache", "cache-pragma-only", "info",
                         "Only legacy Pragma header present", "", "Use Cache-Control."))
    return f, {"cache_control": cc, "sensitive": sensitive, "score": score}

_LEAK_HEADERS = [
    "Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version",
    "X-Generator", "X-Drupal-Cache", "X-Drupal-Dynamic-Cache", "X-Runtime",
    "X-Version", "X-Backend-Server", "X-Served-By", "Via", "X-Debug-Token",
    "X-Debug-Token-Link", "X-Varnish", "X-Cache-Hits", "X-Turbo-Charged-By",
    "X-Mod-Pagespeed", "X-Page-Speed", "X-Litespeed-Cache", "X-Shopify-Stage",
    "X-Wix-Request-Id", "X-Sourcemap", "SourceMap", "X-Envoy-Upstream-Service-Time",
    "X-Kong-Upstream-Latency", "X-Pingback", "X-Redirect-By", "Liferay-Portal",
]
_VERSION_RE = re.compile(r"\d+\.\d+(\.\d+)?")
_INTERNAL_IP_RE = re.compile(r"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|"
                             r"172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b")

def analyze_disclosure(resp: Dict[str, Any]) -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
    f: List[Dict[str, str]] = []
    pen = 0
    leaks: Dict[str, str] = {}
    for name in _LEAK_HEADERS:
        v = h_get(resp, name)
        if not v:
            continue
        leaks[name] = v
        if name in ("X-Debug-Token", "X-Debug-Token-Link", "X-Sourcemap", "SourceMap"):
            f.append(finding("disclosure", "leak-debug", "medium", f"Debug artefact exposed: {name}",
                             "Profiler tokens / source maps reveal internals and source code.",
                             f"Disable debug mode in production and remove {name}.", v[:120]))
            pen += 20
        elif _VERSION_RE.search(v):
            f.append(finding("disclosure", "leak-version", "low", f"{name} reveals version: {v[:60]}",
                             "Exact versions let attackers match known CVEs instantly.",
                             f"Remove or genericise the {name} header.", v[:120]))
            pen += 10
        elif name in ("Server", "Via", "X-Served-By"):
            f.append(finding("disclosure", "leak-product", "info", f"{name}: {v[:60]}",
                             "Product name only (no version)."))
        else:
            f.append(finding("disclosure", "leak-tech", "low", f"{name} discloses technology: {v[:60]}",
                             "", f"Remove the {name} header.", v[:120]))
            pen += 6
    for k, v in resp.get("headers", []):
        m = _INTERNAL_IP_RE.search(v)
        if m and k.lower() not in ("set-cookie",):
            f.append(finding("disclosure", "leak-internal-ip", "low",
                             f"Internal IP {m.group(0)} in header {k}",
                             "Reveals internal network layout.", f"Strip {k} at the edge proxy."))
            pen += 6
            break
    if resp.get("status", 0) >= 500:
        body = resp.get("body", "")
        if re.search(r"(Traceback \(most recent|at [\w.$]+\([\w]+\.java:\d+\)|"
                     r"Fatal error</b>|stack trace|Exception in thread)", body, re.I):
            f.append(finding("disclosure", "leak-stack", "medium", "Error page shows a stack trace",
                             "", "Use generic error pages in production."))
            pen += 15
    if h_get(resp, "X-XSS-Protection"):
        v = h_get(resp, "X-XSS-Protection").strip()
        if v.startswith("1") and "mode=block" not in v.lower():
            f.append(finding("disclosure", "xxss-filter", "low",
                             f"X-XSS-Protection: {v} (deprecated; filter-mode can introduce XS-Leaks)",
                             "The XSS Auditor was removed from all modern browsers.",
                             "X-XSS-Protection: 0  (and rely on CSP)"))
            pen += 3
        else:
            f.append(finding("disclosure", "xxss-info", "info",
                             f"X-XSS-Protection: {v} (deprecated header)",
                             "Harmless; modern guidance is to send '0' or omit it."))
    if h_get(resp, "Expect-CT"):
        f.append(finding("disclosure", "expect-ct", "info", "Expect-CT is deprecated",
                         "Certificate Transparency is enforced by default; remove the header."))
    if h_get(resp, "Public-Key-Pins") or h_get(resp, "Public-Key-Pins-Report-Only"):
        f.append(finding("disclosure", "hpkp", "low", "HPKP header present (obsolete & risky)",
                         "HPKP was removed from browsers; misconfiguration could brick the site historically.",
                         "Remove Public-Key-Pins."))
        pen += 2
    xpcdp = h_get(resp, "X-Permitted-Cross-Domain-Policies").lower()
    if xpcdp in ("all",):
        f.append(finding("disclosure", "xpcdp-all", "low",
                         "X-Permitted-Cross-Domain-Policies: all",
                         "Flash/PDF clients may load any cross-domain policy.",
                         "X-Permitted-Cross-Domain-Policies: none"))
        pen += 3
    if not [x for x in f if x["severity"] in ("low", "medium", "high", "critical")]:
        f.append(finding("disclosure", "leak-none", "pass", "No version/technology leakage detected"))
    return f, {"leaks": leaks, "score": max(0, 100 - pen)}
