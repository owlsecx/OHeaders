from __future__ import annotations

import textwrap
from typing import Any, Dict, List, Optional

from .audit_orchestrator import grade_color
from .colour_design_system import C, color, terminal_width
from .finding_model import CATEGORIES, SEVERITIES, _SEV_COLOR, sev_label
from .ui_primitives import err, info, print_header, section, warn, wrap_print

# ═══════════════════════════════════════════════════════════════
# RESULT RENDERING
# ═══════════════════════════════════════════════════════════════

_SECURITY_HEADER_NAMES = {
    "content-security-policy", "content-security-policy-report-only",
    "strict-transport-security", "x-frame-options", "x-content-type-options",
    "referrer-policy", "permissions-policy", "feature-policy", "x-xss-protection",
    "cross-origin-opener-policy", "cross-origin-embedder-policy",
    "cross-origin-resource-policy", "access-control-allow-origin",
    "access-control-allow-credentials", "set-cookie", "cache-control",
    "x-permitted-cross-domain-policies", "expect-ct", "reporting-endpoints",
    "report-to", "nel", "clear-site-data",
}

def score_bar(score: float, width: int = 20) -> str:
    filled = int(round(width * max(0, min(100, score)) / 100))
    clr = C.GREEN if score >= 80 else C.YELLOW if score >= 55 else C.RED
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)

def render_headers(report: Dict[str, Any]) -> None:
    section(f"Response Headers  ({len(report['headers'])})")
    for k, v in report["headers"]:
        sec = k.lower() in _SECURITY_HEADER_NAMES
        kc = color(f"{k}:", C.CYAN + C.BOLD if sec else C.DIM)
        val = v if len(v) <= 140 else v[:137] + "..."
        print(f"  │ {kc} {color(val, C.WHITE if sec else C.DIM)}")

def render_chain(report: Dict[str, Any]) -> None:
    if not report.get("chain"):
        return
    section("Redirect Chain")
    for hop in report["chain"]:
        print(f"  │ {color(str(hop['status']), C.YELLOW)} {color(hop['url'], C.DIM)}")
        print(f"  │   └→ {color(hop['location'], C.WHITE)}")

def render_findings(report: Dict[str, Any], categories: Optional[List[str]] = None,
                    show_pass: bool = True, verbose: bool = True) -> None:
    order = {s: i for i, s in enumerate(SEVERITIES)}
    for cat, (name, _w) in CATEGORIES.items():
        if categories and cat not in categories:
            continue
        items = [x for x in report["findings"] if x["category"] == cat]
        if not show_pass:
            items = [x for x in items if x["severity"] != "pass"]
        if not items:
            continue
        sc = report["subscores"].get(cat)
        sc_s = f"  {score_bar(sc, 12)} {sc:>3}/100" if sc is not None else ""
        section(f"{name}{sc_s}")
        for x in sorted(items, key=lambda i: order.get(i["severity"], 9)):
            print(f"  │ {sev_label(x['severity'])} {color(x['title'], C.WHITE)}")
            if verbose and x["detail"] and x["severity"] not in ("pass",):
                wrap_print(x["detail"], indent=17)
            if verbose and x["fix"] and x["severity"] in ("critical", "high", "medium", "low"):
                for j, ln in enumerate(textwrap.wrap(x["fix"], width=max(40, min(terminal_width(), 100) - 22))):
                    lead = color("fix → ", C.BLUE) if j == 0 else "      "
                    print(" " * 17 + lead + color(ln, C.CYAN))

def render_tls(report: Dict[str, Any]) -> None:
    t = (report.get("details", {}).get("transport") or {}).get("tls")
    if not t or not t.get("ok"):
        return
    section("TLS Certificate")
    rows = [("Protocol", t["protocol"]), ("Cipher", f"{t['cipher']} ({t['bits']} bits)"),
            ("Subject", t["subject"] or "(unverified)"), ("Issuer", t["issuer"] or "(unverified)"),
            ("Valid to", t["not_after"] or "?"),
            ("Days left", "?" if t["days_left"] is None else str(t["days_left"])),
            ("SAN", ", ".join(t["san"][:5]) + (" …" if len(t["san"]) > 5 else ""))]
    for k, v in rows:
        print(f"  │ {color(f'{k:<10}', C.DIM)} {color(v, C.WHITE)}")

def render_grade(report: Dict[str, Any]) -> None:
    g = report["grade"]
    print_header(f"Security Grade — {report['final_url']}")
    print()
    big = grade_color(f"  ╔═══════╗\n  ║  {g['grade']:<3}  ║\n  ╚═══════╝")
    print(big)
    print(f"  {color('Score', C.DIM)} {score_bar(g['score'], 30)} {color(str(g['score']), C.BOLD)}/100")
    cnt = g.get("counts", {})
    print("  " + "  ".join(color(f"{s}:{cnt.get(s, 0)}", _SEV_COLOR[s]) for s in SEVERITIES))
    for cap in g.get("caps", []):
        warn(cap)
    section("Category Subscores")
    for cat, (name, w) in CATEGORIES.items():
        if cat not in report["subscores"]:
            continue
        sc = report["subscores"][cat]
        print(f"  │ {name:<26}{score_bar(sc, 20)} {sc:>3}  {color(f'(w{w})', C.DIM)}")

def render_report(report: Dict[str, Any], show_headers: bool = True, verbose: bool = True) -> None:
    if report.get("error"):
        err(f"{report['url']}: {report['error']}")
        return
    print_header(f"Audit — {report['url']}")
    info(f"Final URL : {report['final_url']}")
    info(f"Status    : {report['status']} {report['reason']}   "
         f"({report['elapsed']}s, {report.get('http_version') or 'HTTP/1.x'})")
    render_chain(report)
    if show_headers:
        render_headers(report)
    render_tls(report)
    render_findings(report, verbose=verbose)
    render_grade(report)
    top = top_actions(report, 5)
    if top:
        section("Top Priority Fixes")
        for i, x in enumerate(top, 1):
            print(f"  │ {color(str(i)+'.', C.BOLD)} {sev_label(x['severity'])} {x['title']}")

def top_actions(report: Dict[str, Any], n: int = 5) -> List[Dict[str, str]]:
    order = {s: i for i, s in enumerate(SEVERITIES)}
    actionable = [x for x in report.get("findings", []) if x["severity"] in ("critical", "high", "medium")]
    actionable.sort(key=lambda x: (order[x["severity"]], -CATEGORIES.get(x["category"], ("", 0))[1]))
    return actionable[:n]
