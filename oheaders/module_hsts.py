from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

from .finding_model import finding
from .http_fetch import h_all

# ═══════════════════════════════════════════════════════════════
# MODULE — HSTS ANALYZER
# ═══════════════════════════════════════════════════════════════

_HSTS_PRELOAD_MIN = 31536000          # 1 year — hstspreload.org requirement
_HSTS_GOOD        = 15768000          # 6 months — commonly accepted minimum

def parse_hsts(value: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {"max_age": None, "include_subdomains": False,
                           "preload": False, "errors": [], "raw": value}
    seen: List[str] = []
    for part in value.split(";"):
        p = part.strip()
        if not p:
            continue
        k, _, v = p.partition("=")
        k = k.strip().lower()
        v = v.strip().strip('"')
        if k in seen:
            out["errors"].append(f"duplicate directive '{k}' (header invalid per RFC 6797)")
        seen.append(k)
        if k == "max-age":
            if re.fullmatch(r"\d+", v):
                out["max_age"] = int(v)
            else:
                out["errors"].append(f"non-numeric max-age '{v}'")
        elif k == "includesubdomains":
            out["include_subdomains"] = True
        elif k == "preload":
            out["preload"] = True
        else:
            out["errors"].append(f"unknown directive '{k}'")
    return out

def _human_secs(n: int) -> str:
    if n >= 31536000:
        return f"{n/31536000:.1f} year(s)"
    if n >= 86400:
        return f"{n/86400:.0f} day(s)"
    if n >= 3600:
        return f"{n/3600:.0f} hour(s)"
    return f"{n} second(s)"

def analyze_hsts(resp: Dict[str, Any]) -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
    f: List[Dict[str, str]] = []
    final = resp.get("final_url", "")
    is_https = final.lower().startswith("https://")
    vals = h_all(resp, "Strict-Transport-Security")
    details: Dict[str, Any] = {"present": bool(vals), "score": 0}
    fix = "Strict-Transport-Security: max-age=63072000; includeSubDomains; preload"
    if not is_https:
        if vals:
            f.append(finding("hsts", "hsts-over-http", "low", "HSTS sent over plain HTTP",
                             "Browsers ignore HSTS received over http://.",
                             "Redirect to HTTPS first and send HSTS there."))
        else:
            f.append(finding("hsts", "hsts-no-https", "high",
                             "Final page is not HTTPS — HSTS cannot apply",
                             "Users remain exposed to SSL-stripping attacks.", fix))
        details["score"] = 0
        return f, details
    if not vals:
        f.append(finding("hsts", "hsts-missing", "high", "Strict-Transport-Security missing",
                         "First and subsequent visits can be downgraded to HTTP by a "
                         "network attacker (SSL stripping).", fix))
        return f, details
    if len(vals) > 1:
        f.append(finding("hsts", "hsts-multiple", "medium", "Multiple HSTS headers",
                         "Browsers process only the first header; conflicting values "
                         "indicate a proxy/app misconfiguration.", "Emit exactly one header."))
    p = parse_hsts(vals[0])
    details.update(p)
    score = 100
    for e in p["errors"]:
        f.append(finding("hsts", "hsts-syntax", "medium", f"HSTS syntax problem: {e}",
                         "", fix, vals[0]))
        score -= 15
    ma = p["max_age"]
    if ma is None:
        f.append(finding("hsts", "hsts-no-maxage", "high", "HSTS has no valid max-age",
                         "Without max-age the header is ignored.", fix, vals[0]))
        score = 10
    elif ma == 0:
        f.append(finding("hsts", "hsts-zero", "high", "HSTS max-age=0 (policy disabled)",
                         "max-age=0 instructs browsers to forget HSTS for this host.", fix))
        score = 5
    elif ma < 86400:
        f.append(finding("hsts", "hsts-tiny", "medium",
                         f"HSTS max-age very short ({_human_secs(ma)})",
                         "Protection lapses almost immediately.", fix))
        score -= 45
    elif ma < _HSTS_GOOD:
        f.append(finding("hsts", "hsts-short", "low",
                         f"HSTS max-age below 6 months ({_human_secs(ma)})",
                         "Recommended minimum is 6 months; 1-2 years is best practice.", fix))
        score -= 20
    else:
        f.append(finding("hsts", "hsts-ok", "pass",
                         f"HSTS max-age = {_human_secs(ma)}"))
    if not p["include_subdomains"]:
        f.append(finding("hsts", "hsts-no-sub", "low", "HSTS lacks includeSubDomains",
                         "Sub-domains can still be reached over HTTP and used for cookie "
                         "injection.", fix))
        score -= 10
    if p["preload"]:
        missing = []
        if not ma or ma < _HSTS_PRELOAD_MIN:
            missing.append("max-age ≥ 31536000")
        if not p["include_subdomains"]:
            missing.append("includeSubDomains")
        if missing:
            f.append(finding("hsts", "hsts-preload-inelig", "low",
                             "preload set but not preload-list eligible",
                             "Missing: " + ", ".join(missing), fix))
            score -= 5
        else:
            f.append(finding("hsts", "hsts-preload", "pass", "HSTS preload-ready",
                             "Submit at hstspreload.org if not already listed."))
    else:
        f.append(finding("hsts", "hsts-no-preload", "info", "HSTS without preload",
                         "Consider preloading to protect the very first visit."))
    details["score"] = max(0, min(100, score))
    return f, details
