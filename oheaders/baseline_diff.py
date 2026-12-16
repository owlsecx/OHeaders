from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from .audit_orchestrator import grade_color
from .colour_design_system import C, color
from .config import _BASELINE_DIR
from .finding_model import CATEGORIES, SEVERITIES, sev_label
from .identity_constants import __version__
from .module_other_headers import _LEAK_HEADERS
from .rendering import _SECURITY_HEADER_NAMES
from .save_export import _safe_name
from .ui_primitives import err, info, ok, print_header, section, stamp

# ═══════════════════════════════════════════════════════════════
# MODULE — BASELINE SNAPSHOT & REGRESSION DIFF
# ═══════════════════════════════════════════════════════════════

def snapshot(report: Dict[str, Any]) -> Dict[str, Any]:
    sec_headers: Dict[str, List[str]] = {}
    for k, v in report.get("headers", []):
        if k.lower() in _SECURITY_HEADER_NAMES or k in _LEAK_HEADERS:
            sec_headers.setdefault(k.lower(), []).append(v)
    return {
        "tool": "OHeaders-baseline", "version": __version__,
        "taken": stamp(), "taken_utc": stamp(utc=True),
        "url": report["url"], "final_url": report.get("final_url"),
        "grade": report.get("grade"), "subscores": report.get("subscores"),
        "headers": sec_headers, "fingerprint": report.get("fingerprint", ""),
        "findings": [{"check": x["check"], "category": x["category"],
                      "severity": x["severity"], "title": x["title"]}
                     for x in report.get("findings", [])],
    }

def default_baseline_path(url: str) -> Path:
    return _BASELINE_DIR / f"{_safe_name(url)}-{hashlib.sha1(url.encode()).hexdigest()[:8]}.json"

def save_baseline(report: Dict[str, Any], path: Optional[str] = None) -> Optional[Path]:
    p = Path(path).expanduser() if path else default_baseline_path(report["url"])
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(snapshot(report), indent=2), encoding="utf-8")
        return p
    except OSError as e:
        err(f"Could not write baseline: {e}")
        return None

def load_baseline(path: str) -> Optional[Dict[str, Any]]:
    try:
        data = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data.get("tool") != "OHeaders-baseline":
            err("File is not an OHeaders baseline snapshot.")
            return None
        return data
    except (OSError, ValueError) as e:
        err(f"Could not read baseline: {e}")
        return None

_SEV_RANK = {s: i for i, s in enumerate(reversed(SEVERITIES))}   # pass=0 … critical=5

def diff_baseline(base: Dict[str, Any], report: Dict[str, Any]) -> Dict[str, Any]:
    now = snapshot(report)
    d: Dict[str, Any] = {"url": report["url"], "baseline_taken": base.get("taken"),
                         "grade_before": (base.get("grade") or {}).get("grade"),
                         "grade_after": now["grade"]["grade"],
                         "score_before": (base.get("grade") or {}).get("score", 0),
                         "score_after": now["grade"]["score"],
                         "headers_added": {}, "headers_removed": {}, "headers_changed": {},
                         "new_issues": [], "resolved": [], "worsened": [], "improved": [],
                         "subscore_delta": {}, "regression": False}
    bh, nh = base.get("headers", {}), now["headers"]
    for k in sorted(set(bh) | set(nh)):
        if k in nh and k not in bh:
            d["headers_added"][k] = nh[k]
        elif k in bh and k not in nh:
            d["headers_removed"][k] = bh[k]
        elif bh[k] != nh[k]:
            d["headers_changed"][k] = {"before": bh[k], "after": nh[k]}
    def keyed(lst: List[Dict[str, str]]) -> Dict[str, Dict[str, str]]:
        return {f"{x['check']}|{x['title']}": x for x in lst}
    bf, nf = keyed(base.get("findings", [])), keyed(now["findings"])
    for k, x in nf.items():
        if k not in bf and x["severity"] in ("critical", "high", "medium", "low"):
            d["new_issues"].append(x)
    for k, x in bf.items():
        if k not in nf and x["severity"] in ("critical", "high", "medium", "low"):
            d["resolved"].append(x)
    for cat, sc in (now.get("subscores") or {}).items():
        before = (base.get("subscores") or {}).get(cat)
        if before is None:
            continue
        delta = sc - before
        if delta:
            d["subscore_delta"][cat] = delta
            (d["improved"] if delta > 0 else d["worsened"]).append(cat)
    d["regression"] = bool(d["score_after"] < d["score_before"] or
                           any(x["severity"] in ("critical", "high") for x in d["new_issues"]) or
                           any(h in d["headers_removed"] for h in
                               ("content-security-policy", "strict-transport-security",
                                "x-frame-options", "x-content-type-options")))
    return d

def render_diff(d: Dict[str, Any]) -> None:
    print_header(f"Baseline Diff — {d['url']}")
    info(f"Baseline taken: {d['baseline_taken']}")
    arrow = "→"
    delta = round(d["score_after"] - d["score_before"], 1)
    dc = C.GREEN if delta > 0 else C.RED if delta < 0 else C.DIM
    print(f"  Grade {grade_color(str(d['grade_before']))} {arrow} {grade_color(d['grade_after'])}   "
          f"score {d['score_before']} {arrow} {d['score_after']}  {color(f'({delta:+})', dc)}")
    if d["headers_added"]:
        section("Headers Added")
        for k, v in d["headers_added"].items():
            print(f"  │ {color('+', C.GREEN)} {k}: {color('; '.join(v)[:100], C.DIM)}")
    if d["headers_removed"]:
        section("Headers Removed")
        for k, v in d["headers_removed"].items():
            print(f"  │ {color('-', C.RED)} {k}: {color('; '.join(v)[:100], C.DIM)}")
    if d["headers_changed"]:
        section("Headers Changed")
        for k, v in d["headers_changed"].items():
            print(f"  │ {color('~', C.YELLOW)} {k}")
            print(f"  │     {color('before:', C.DIM)} {'; '.join(v['before'])[:110]}")
            print(f"  │     {color('after: ', C.DIM)} {'; '.join(v['after'])[:110]}")
    if d["new_issues"]:
        section("New Issues")
        for x in d["new_issues"]:
            print(f"  │ {sev_label(x['severity'])} {x['title']}")
    if d["resolved"]:
        section("Resolved Issues")
        for x in d["resolved"]:
            print(f"  │ {color('[✔]', C.GREEN)} {x['title']}")
    if d["subscore_delta"]:
        section("Subscore Changes")
        for cat, dv in d["subscore_delta"].items():
            print(f"  │ {CATEGORIES[cat][0]:<26} {color(f'{dv:+d}', C.GREEN if dv > 0 else C.RED)}")
    print()
    if d["regression"]:
        err("REGRESSION detected against baseline.")
    elif not (d["headers_added"] or d["headers_removed"] or d["headers_changed"] or d["new_issues"]):
        ok("No change versus baseline.")
    else:
        ok("Changed, but no regression.")
