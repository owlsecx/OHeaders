from __future__ import annotations

from typing import Dict, List, Tuple

from .colour_design_system import C, color

# ═══════════════════════════════════════════════════════════════
# FINDING MODEL
# ═══════════════════════════════════════════════════════════════

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]

_SEV_PENALTY: Dict[str, int] = {
    "critical": 45, "high": 25, "medium": 12, "low": 5, "info": 0, "pass": 0,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}

# Category key → (display name, weight in overall score)
CATEGORIES: Dict[str, Tuple[str, int]] = {
    "transport":   ("Transport / TLS",        18),
    "csp":         ("Content-Security-Policy", 20),
    "hsts":        ("Strict-Transport-Sec.",   10),
    "framing":     ("Clickjacking",             8),
    "cookies":     ("Cookies",                 10),
    "cors":        ("CORS",                     8),
    "content":     ("Content-Type Options",     5),
    "referrer":    ("Referrer-Policy",          4),
    "permissions": ("Permissions-Policy",       4),
    "isolation":   ("Cross-Origin Isolation",   4),
    "cache":       ("Cache-Control",            3),
    "disclosure":  ("Information Disclosure",   6),
}

def finding(category: str, check: str, severity: str, title: str,
            detail: str = "", fix: str = "", evidence: str = "") -> Dict[str, str]:
    if severity not in _SEV_PENALTY:
        severity = "info"
    return {
        "category": category, "check": check, "severity": severity,
        "title": title, "detail": detail, "fix": fix, "evidence": evidence,
    }

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))
