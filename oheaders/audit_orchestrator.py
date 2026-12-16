from __future__ import annotations

import hashlib
import time
from typing import Any, Dict, List, Optional

from .colour_design_system import C, color
from .config import CONFIG
from .finding_model import CATEGORIES, SEVERITIES, finding
from .http_fetch import fetch
from .identity_constants import __version__
from .module_clickjacking import analyze_framing
from .module_cookies import analyze_cookies
from .module_cors import analyze_cors
from .module_csp import analyze_csp
from .module_hsts import analyze_hsts
from .module_other_headers import analyze_cache, analyze_content_type, analyze_disclosure, analyze_isolation, analyze_permissions, analyze_referrer
from .module_transport import analyze_transport
from .ui_primitives import stamp

# ═══════════════════════════════════════════════════════════════
# AUDIT ORCHESTRATOR & GRADING MODEL
# ═══════════════════════════════════════════════════════════════

def _letter(score: float) -> str:
    if score >= 95: return "A+"
    if score >= 85: return "A"
    if score >= 72: return "B"
    if score >= 58: return "C"
    if score >= 45: return "D"
    if score >= 30: return "E"
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return color(g, _GRADE_COLOR.get(g, C.WHITE))

def compute_grade(subscores: Dict[str, int], findings: List[Dict[str, str]],
                  skipped: Optional[List[str]] = None) -> Dict[str, Any]:
    """Weighted average of category subscores, with hard caps for critical issues."""
    skipped = skipped or []
    total_w = 0
    acc = 0.0
    for cat, (_name, w) in CATEGORIES.items():
        if cat in skipped or cat not in subscores:
            continue
        acc += subscores[cat] * w
        total_w += w
    score = acc / total_w if total_w else 0.0
    caps: List[str] = []
    crit = [x for x in findings if x["severity"] == "critical"]
    if crit:
        score = min(score, 44.0)
        caps.append(f"{len(crit)} critical finding(s) cap the grade at E")
    highs = sum(1 for x in findings if x["severity"] == "high")
    if highs >= 4:
        score = min(score, 57.0)
        caps.append(f"{highs} high-severity findings cap the grade at D")
    counts = {s: sum(1 for x in findings if x["severity"] == s) for s in SEVERITIES}
    return {"score": round(score, 1), "grade": _letter(score), "caps": caps, "counts": counts}

def audit(url: str, probe_cors: Optional[bool] = None, do_tls: Optional[bool] = None,
          do_http: Optional[bool] = None, resp: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Run the full audit pipeline. If 'resp' is given (offline mode) no fetch is made."""
    probe_cors = CONFIG["probe_cors"] if probe_cors is None else probe_cors
    do_tls     = CONFIG["check_tls"]  if do_tls  is None else do_tls
    do_http    = CONFIG["check_http"] if do_http is None else do_http
    offline = resp is not None
    t0 = time.time()
    if resp is None:
        resp = fetch(url)
    report: Dict[str, Any] = {
        "tool": "OHeaders", "version": __version__, "timestamp": stamp(),
        "timestamp_utc": stamp(utc=True), "url": url,
        "final_url": resp.get("final_url", url), "status": resp.get("status", 0),
        "reason": resp.get("reason", ""), "http_version": resp.get("http_version", ""),
        "elapsed": resp.get("elapsed", 0.0), "chain": resp.get("chain", []),
        "headers": resp.get("headers", []), "error": resp.get("error", ""),
        "offline": offline, "findings": [], "subscores": {}, "details": {},
    }
    if resp.get("error"):
        report["grade"] = {"score": 0, "grade": "?", "caps": [], "counts": {}}
        return report
    analyzers = [
        ("csp",         lambda: analyze_csp(resp)),
        ("hsts",        lambda: analyze_hsts(resp)),
        ("cookies",     lambda: analyze_cookies(resp)),
        ("cors",        lambda: analyze_cors(resp, probe=probe_cors and not offline)),
        ("framing",     lambda: analyze_framing(resp)),
        ("content",     lambda: analyze_content_type(resp)),
        ("referrer",    lambda: analyze_referrer(resp)),
        ("permissions", lambda: analyze_permissions(resp)),
        ("isolation",   lambda: analyze_isolation(resp)),
        ("cache",       lambda: analyze_cache(resp)),
        ("disclosure",  lambda: analyze_disclosure(resp)),
    ]
    if not offline:
        analyzers.insert(0, ("transport", lambda: analyze_transport(resp, do_tls, do_http)))
    for cat, fn in analyzers:
        try:
            ff, det = fn()
        except Exception as e:  # noqa: BLE001 — one analyzer must never kill the audit
            ff, det = [finding(cat, "analyzer-error", "info", f"Analyzer error: {e}")], {"score": 50}
        report["findings"].extend(ff)
        report["details"][cat] = det
        report["subscores"][cat] = int(det.get("score", 0))
    skipped = ["transport"] if offline else []
    report["grade"] = compute_grade(report["subscores"], report["findings"], skipped)
    report["fingerprint"] = audit_fingerprint(report)
    report["audit_time"] = round(time.time() - t0, 2)
    return report

def audit_fingerprint(report: Dict[str, Any]) -> str:
    """Stable hash of security-relevant headers — changes when posture changes."""
    keys = ("content-security-policy", "strict-transport-security", "x-frame-options",
            "x-content-type-options", "referrer-policy", "permissions-policy",
            "cross-origin-opener-policy", "cross-origin-embedder-policy",
            "cross-origin-resource-policy", "access-control-allow-origin")
    parts = sorted(f"{k.lower()}={v}" for k, v in report.get("headers", []) if k.lower() in keys)
    return hashlib.sha256("\n".join(parts).encode()).hexdigest()[:16]
