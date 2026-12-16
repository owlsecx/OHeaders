from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from .finding_model import finding
from .http_fetch import h_all, h_get
from .module_csp import parse_csp

# ═══════════════════════════════════════════════════════════════
# MODULE — CLICKJACKING (X-Frame-Options × frame-ancestors)
# ═══════════════════════════════════════════════════════════════

def analyze_framing(resp: Dict[str, Any]) -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
    f: List[Dict[str, str]] = []
    xfo_vals = h_all(resp, "X-Frame-Options")
    xfo = xfo_vals[0].strip().upper() if xfo_vals else ""
    fa: Optional[List[str]] = None
    for pol in h_all(resp, "Content-Security-Policy"):
        csp = parse_csp(pol)
        if csp.has("frame-ancestors"):
            fa = csp.directives["frame-ancestors"]
            break
    details: Dict[str, Any] = {"xfo": xfo, "frame_ancestors": fa, "score": 0}
    score = 0
    if len(xfo_vals) > 1 or "," in xfo:
        f.append(finding("framing", "xfo-multi", "medium", "Multiple X-Frame-Options values",
                         "Conflicting XFO values cause browsers to ignore the header.",
                         "Send a single X-Frame-Options: DENY (or SAMEORIGIN)."))
        score -= 20
    xfo_valid = xfo in ("DENY", "SAMEORIGIN")
    if xfo.startswith("ALLOW-FROM"):
        f.append(finding("framing", "xfo-allow-from", "medium", "X-Frame-Options ALLOW-FROM",
                         "ALLOW-FROM is unsupported by modern browsers — page is frameable.",
                         "Use CSP frame-ancestors https://partner.example instead."))
    elif xfo and not xfo_valid and "," not in xfo:
        f.append(finding("framing", "xfo-invalid", "medium", f"Invalid X-Frame-Options '{xfo}'",
                         "Unknown values are ignored.", "Use DENY or SAMEORIGIN."))
    fa_l = [s.lower() for s in fa] if fa is not None else None
    fa_safe = fa_l is not None and fa_l and all(
        s in ("'none'", "'self'") or (s.startswith("https://") and "*" not in s) for s in fa_l)
    fa_wild = fa_l is not None and any(s in ("*", "https:", "http:") for s in fa_l)
    if fa_safe and xfo_valid:
        f.append(finding("framing", "frame-both", "pass",
                         f"Framing blocked by frame-ancestors ({' '.join(fa)}) and XFO {xfo}"))
        score = 100
    elif fa_safe:
        f.append(finding("framing", "frame-fa", "pass",
                         f"frame-ancestors {' '.join(fa)} protects against clickjacking"))
        f.append(finding("framing", "frame-no-xfo", "info", "No X-Frame-Options fallback",
                         "Only very old browsers need it; optional.",
                         "X-Frame-Options: DENY"))
        score = 95
    elif xfo_valid and not fa_wild:
        f.append(finding("framing", "frame-xfo", "pass", f"X-Frame-Options: {xfo}"))
        f.append(finding("framing", "frame-no-fa", "low",
                         "No CSP frame-ancestors",
                         "frame-ancestors is the modern standard and supports allow-lists.",
                         "Add frame-ancestors 'none' (or 'self') to your CSP."))
        score = 85
    elif fa_wild:
        f.append(finding("framing", "frame-fa-wild", "high",
                         f"frame-ancestors allows any site ({' '.join(fa or [])})",
                         "frame-ancestors overrides XFO in modern browsers — the page can "
                         "be framed by attackers.", "Use frame-ancestors 'none' or 'self'."))
        score = 15
    else:
        ctype = h_get(resp, "Content-Type").lower()
        sev = "high" if ("html" in ctype or not ctype) else "low"
        f.append(finding("framing", "frame-missing", sev, "No clickjacking protection",
                         "The page can be embedded in a hostile iframe and users tricked "
                         "into clicking hidden UI.",
                         "Add CSP frame-ancestors 'none' and X-Frame-Options: DENY."))
        score = 0 if sev == "high" else 60
    if xfo_valid and fa_l is not None and not fa_wild:
        if xfo == "DENY" and "'self'" in fa_l:
            f.append(finding("framing", "frame-mismatch", "info",
                             "XFO DENY vs frame-ancestors 'self' disagree",
                             "Modern browsers honour frame-ancestors ('self'); legacy ones DENY."))
    details["score"] = max(0, min(100, score))
    return f, details
