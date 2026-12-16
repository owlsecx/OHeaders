from __future__ import annotations

import re
import urllib.parse
from typing import Any, Dict, List, Tuple

from .http_fetch import host_of
from .identity_constants import __version__, __website__
from .ui_primitives import stamp

# ═══════════════════════════════════════════════════════════════
# MODULE — REMEDIATION GENERATOR
# ═══════════════════════════════════════════════════════════════

_RESOURCE_PATTERNS: Dict[str, str] = {
    "script-src":  r"<script\b[^>]*\bsrc\s*=\s*[\"']?([^\"' >]+)",
    "style-src":   r"<link\b[^>]*rel\s*=\s*[\"']?stylesheet[^>]*href\s*=\s*[\"']?([^\"' >]+)",
    "img-src":     r"<img\b[^>]*\bsrc\s*=\s*[\"']?([^\"' >]+)",
    "frame-src":   r"<iframe\b[^>]*\bsrc\s*=\s*[\"']?([^\"' >]+)",
    "font-src":    r"url\(\s*[\"']?([^\"')]+\.(?:woff2?|ttf|otf|eot))",
    "media-src":   r"<(?:video|audio|source)\b[^>]*\bsrc\s*=\s*[\"']?([^\"' >]+)",
    "connect-src": r"fetch\(\s*[\"'](https?://[^\"']+)",
}

def discover_origins(body: str, page_url: str) -> Dict[str, List[str]]:
    """Find third-party origins referenced by the HTML for a CSP allow-list."""
    page_host = host_of(page_url)
    found: Dict[str, List[str]] = {}
    for directive, pat in _RESOURCE_PATTERNS.items():
        origins: List[str] = []
        for m in re.finditer(pat, body or "", re.I):
            ref = m.group(1).strip()
            if ref.startswith("//"):
                ref = "https:" + ref
            if not ref.lower().startswith(("http://", "https://")):
                if ref.lower().startswith("data:") and directive in ("img-src", "font-src"):
                    if "data:" not in origins:
                        origins.append("data:")
                continue
            sp = urllib.parse.urlsplit(ref)
            if not sp.hostname or sp.hostname.lower() == page_host:
                continue
            origin = f"https://{sp.netloc.lower()}"
            if origin not in origins:
                origins.append(origin)
        if origins:
            found[directive] = sorted(origins)
    return found

def _has_inline_scripts(body: str) -> bool:
    return bool(re.search(r"<script\b(?![^>]*\bsrc\s*=)[^>]*>\s*\S", body or "", re.I)) or \
        bool(re.search(r"\son(click|load|error|submit|mouseover|change)\s*=", body or "", re.I))

def recommended_csp(report: Dict[str, Any], body: str = "", strict: bool = True) -> str:
    """
    Build a hardened CSP. Keeps non-script allow-lists from the current policy
    (and from page resources), replaces script controls with nonce + strict-dynamic.
    """
    existing: Dict[str, List[str]] = {}
    for p in report.get("details", {}).get("csp", {}).get("policies", []):
        if not p.get("report_only"):
            existing = p.get("directives", {})
            break
    discovered = discover_origins(body, report.get("final_url", ""))
    pol: Dict[str, List[str]] = {}
    pol["default-src"] = ["'self'"]
    if strict:
        pol["script-src"] = ["'nonce-{RANDOM}'", "'strict-dynamic'", "https:", "'unsafe-inline'"]
    else:
        pol["script-src"] = ["'self'"] + discovered.get("script-src", [])
    def _merge(d: str, base: List[str]) -> List[str]:
        out = list(base)
        for s in existing.get(d, []) + discovered.get(d, []):
            sl = s.lower()
            if sl in ("*", "http:", "https:", "'unsafe-inline'", "'unsafe-eval'") \
                    or sl.startswith("http://") or sl.startswith("'nonce-") or sl.startswith("'sha"):
                continue
            if sl == "data:" and d not in ("img-src", "font-src", "media-src"):
                continue
            if s not in out:
                out.append(s)
        return out
    pol["style-src"]   = _merge("style-src", ["'self'"])
    pol["img-src"]     = _merge("img-src", ["'self'", "data:"])
    pol["font-src"]    = _merge("font-src", ["'self'"])
    pol["connect-src"] = _merge("connect-src", ["'self'"])
    if existing.get("frame-src") or discovered.get("frame-src"):
        pol["frame-src"] = _merge("frame-src", ["'self'"])
    if existing.get("media-src") or discovered.get("media-src"):
        pol["media-src"] = _merge("media-src", ["'self'"])
    pol["object-src"]      = ["'none'"]
    pol["base-uri"]        = ["'none'"]
    pol["form-action"]     = ["'self'"]
    pol["frame-ancestors"] = ["'none'"]
    if report.get("final_url", "").startswith("https://"):
        pol["upgrade-insecure-requests"] = []
    rep = existing.get("report-uri")
    if rep:
        pol["report-uri"] = rep
    return "; ".join((k + (" " + " ".join(v) if v else "")) for k, v in pol.items())

def recommended_headers(report: Dict[str, Any], body: str = "",
                        only_gaps: bool = True) -> "List[Tuple[str, str, str]]":
    """Return (header, value, reason) for each header worth adding/replacing."""
    bad_checks = {x["check"] for x in report.get("findings", [])
                  if x["severity"] in ("critical", "high", "medium", "low")}
    cats_bad = {x["category"] for x in report.get("findings", [])
                if x["severity"] in ("critical", "high", "medium", "low")}
    is_https = report.get("final_url", "").startswith("https://")
    recs: List[Tuple[str, str, str]] = []
    def want(cat: str) -> bool:
        return (not only_gaps) or cat in cats_bad
    if want("csp"):
        recs.append(("Content-Security-Policy", recommended_csp(report, body),
                     "Mitigates XSS and data injection (replace {RANDOM} per response)."))
    if is_https and want("hsts"):
        recs.append(("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload",
                     "Forces HTTPS for 2 years incl. sub-domains; preload-eligible."))
    if want("framing"):
        recs.append(("X-Frame-Options", "DENY", "Legacy clickjacking defence (pairs with frame-ancestors)."))
    if want("content"):
        recs.append(("X-Content-Type-Options", "nosniff", "Disables MIME sniffing."))
    if want("referrer"):
        recs.append(("Referrer-Policy", "strict-origin-when-cross-origin",
                     "Sends only the origin cross-site; never over downgrades."))
    if want("permissions"):
        recs.append(("Permissions-Policy",
                     "camera=(), microphone=(), geolocation=(), payment=(), usb=(), "
                     "serial=(), hid=(), bluetooth=(), browsing-topics=()",
                     "Denies powerful browser features to this page and its frames."))
    if want("isolation"):
        recs.append(("Cross-Origin-Opener-Policy", "same-origin",
                     "Severs window.opener links to cross-origin popups (XS-Leaks)."))
        recs.append(("Cross-Origin-Resource-Policy", "same-origin",
                     "Prevents other origins from embedding this response."))
    if want("cache") and report.get("details", {}).get("cache", {}).get("sensitive"):
        recs.append(("Cache-Control", "no-store, max-age=0",
                     "Keeps personalised responses out of shared/browser caches."))
    if "xxss-filter" in bad_checks or not only_gaps:
        recs.append(("X-XSS-Protection", "0", "Disables the obsolete XSS auditor."))
    if "cors-reflect" in bad_checks or "cors-null" in bad_checks:
        recs.append(("Vary", "Origin", "Required whenever ACAO is computed per request."))
    return recs

def _removals(report: Dict[str, Any]) -> List[str]:
    leaks = report.get("details", {}).get("disclosure", {}).get("leaks", {})
    rm = [h for h in leaks if h not in ("Via",)]
    for x in report.get("findings", []):
        if x["check"] in ("expect-ct",):
            rm.append("Expect-CT")
        if x["check"] == "hpkp":
            rm.append("Public-Key-Pins")
        if x["check"] == "fp-deprecated":
            rm.append("Feature-Policy")
        if x["check"] == "csp-legacy-header":
            rm += ["X-Content-Security-Policy", "X-WebKit-CSP"]
    seen: List[str] = []
    for h in rm:
        if h not in seen:
            seen.append(h)
    return seen

def _q(v: str, ch: str = '"') -> str:
    return v.replace("\\", "\\\\").replace(ch, "\\" + ch)

def render_nginx(recs: List[Tuple[str, str, str]], removals: List[str], https: bool) -> str:
    out = ["# ── OHeaders hardening — Nginx (server {} or location {} block) ──"]
    if not https:
        out += ["server {", "    listen 80;", "    server_name example.com;",
                "    return 301 https://$host$request_uri;", "}", ""]
    for h, v, why in recs:
        out.append(f"# {why}")
        out.append(f"add_header {h} \"{_q(v)}\" always;")
    if removals:
        out.append("")
        out.append("# Information disclosure")
        out.append("server_tokens off;")
        for h in removals:
            if h.lower() != "server":
                out.append(f"proxy_hide_header {h};")
                out.append(f"fastcgi_hide_header {h};")
    out.append("")
    out.append("# Note: add_header in a nested block replaces ALL inherited add_header lines.")
    return "\n".join(out)

def render_apache(recs: List[Tuple[str, str, str]], removals: List[str], https: bool) -> str:
    out = ["# ── OHeaders hardening — Apache httpd (needs mod_headers) ──"]
    if not https:
        out += ["<VirtualHost *:80>", "    RewriteEngine On",
                "    RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]",
                "</VirtualHost>", ""]
    out.append("<IfModule mod_headers.c>")
    for h, v, why in recs:
        out.append(f"    # {why}")
        out.append(f"    Header always set {h} \"{_q(v)}\"")
    for h in removals:
        out.append(f"    Header always unset {h}")
    out.append("</IfModule>")
    if removals:
        out += ["", "ServerTokens Prod", "ServerSignature Off"]
        if "X-Powered-By" in removals:
            out.append("# PHP: set expose_php = Off in php.ini")
    return "\n".join(out)

def render_caddy(recs: List[Tuple[str, str, str]], removals: List[str], https: bool) -> str:
    out = ["# ── OHeaders hardening — Caddyfile (inside site block) ──", "header {"]
    for h, v, _why in recs:
        out.append(f"    {h} \"{_q(v)}\"")
    for h in removals:
        out.append(f"    -{h}")
    out.append("}")
    if not https:
        out.append("# Caddy enables automatic HTTPS when the site address is a public hostname.")
    return "\n".join(out)

def render_iis(recs: List[Tuple[str, str, str]], removals: List[str], https: bool) -> str:
    def x(v: str) -> str:
        return v.replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;")
    out = ["<!-- OHeaders hardening — IIS web.config -->", "<configuration>",
           "  <system.webServer>"]
    if "Server" in removals:
        out.append('    <security><requestFiltering removeServerHeader="true" /></security>')
    out.append("    <httpProtocol>")
    out.append("      <customHeaders>")
    for h in removals:
        if h != "Server":
            out.append(f'        <remove name="{h}" />')
    for h, v, _why in recs:
        out.append(f'        <remove name="{h}" />')
        out.append(f'        <add name="{h}" value="{x(v)}" />')
    out += ["      </customHeaders>", "    </httpProtocol>", "  </system.webServer>"]
    if "X-AspNet-Version" in removals:
        out.append('  <system.web><httpRuntime enableVersionHeader="false" /></system.web>')
    out.append("</configuration>")
    return "\n".join(out)

def render_haproxy(recs: List[Tuple[str, str, str]], removals: List[str], https: bool) -> str:
    out = ["# ── OHeaders hardening — HAProxy (frontend / backend section) ──"]
    if not https:
        out.append("http-request redirect scheme https code 301 unless { ssl_fc }")
    for h, v, _why in recs:
        out.append(f"http-response set-header {h} \"{_q(v)}\"")
    for h in removals:
        out.append(f"http-response del-header {h}")
    return "\n".join(out)

def render_netlify(recs: List[Tuple[str, str, str]], removals: List[str], https: bool) -> str:
    out = ["# ── OHeaders hardening — Netlify / Cloudflare Pages `_headers` file ──", "/*"]
    for h, v, _why in recs:
        out.append(f"  {h}: {v}")
    for h in removals:
        out.append(f"  ! {h}")
    return "\n".join(out)

_RENDERERS = {
    "nginx":   ("Nginx",              render_nginx),
    "apache":  ("Apache httpd",       render_apache),
    "caddy":   ("Caddy",              render_caddy),
    "iis":     ("IIS web.config",     render_iis),
    "haproxy": ("HAProxy",            render_haproxy),
    "netlify": ("Netlify/CF _headers", render_netlify),
}

def build_remediation(report: Dict[str, Any], server: str = "all",
                      only_gaps: bool = True, body: str = "") -> str:
    """Produce a complete text remediation pack for the report."""
    https = report.get("final_url", "").startswith("https://")
    recs = recommended_headers(report, body, only_gaps)
    rm = _removals(report)
    lines: List[str] = []
    lines.append(f"# OHeaders remediation pack — {report.get('final_url', '')}")
    lines.append(f"# Generated {stamp()} by OHeaders v{__version__} ({__website__})")
    lines.append(f"# Current grade: {report.get('grade', {}).get('grade', '?')} "
                 f"({report.get('grade', {}).get('score', 0)}/100)")
    lines.append("")
    if not recs and not rm:
        lines.append("# No header changes required — posture already strong.")
        return "\n".join(lines)
    lines.append("# ── Recommended response headers ──")
    for h, v, why in recs:
        lines.append(f"#   {h}: {v}")
        lines.append(f"#       → {why}")
    if rm:
        lines.append("# ── Headers to remove ──")
        for h in rm:
            lines.append(f"#   {h}")
    keys = list(_RENDERERS) if server == "all" else [server]
    for k in keys:
        if k not in _RENDERERS:
            continue
        lines.append("")
        lines.append(_RENDERERS[k][1](recs, rm, https))
    cookie_fix = [x for x in report.get("findings", []) if x["category"] == "cookies"
                  and x["severity"] in ("high", "medium", "low")]
    if cookie_fix:
        lines.append("")
        lines.append("# ── Cookie hardening (application code) ──")
        lines.append("# Set-Cookie: __Host-session=<value>; Path=/; Secure; HttpOnly; SameSite=Lax")
        names = sorted({re.sub(r"^.*Cookie '([^']+)'.*$", r"\1", x["title"]) for x in cookie_fix})
        lines.append(f"# Affected cookies: {', '.join(names)}")
    if any(x["check"] in ("cors-reflect", "cors-null") for x in report.get("findings", [])):
        lines.append("")
        lines.append("# ── CORS (application code) ──")
        lines.append("# ALLOWED = {'https://app.example.com'}")
        lines.append("# if request.Origin in ALLOWED: send ACAO=<origin>, Vary: Origin")
        lines.append("# never echo arbitrary Origin or 'null' with Allow-Credentials: true")
    return "\n".join(lines)
