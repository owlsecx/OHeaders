from __future__ import annotations

import concurrent.futures as cf
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .audit_orchestrator import _letter, audit, grade_color
from .colour_design_system import C, color
from .config import CONFIG
from .http_fetch import _describe_exc
from .ui_primitives import ok, print_header, progress_bar, section, table

# ═══════════════════════════════════════════════════════════════
# MODULE — BATCH AUDIT
# ═══════════════════════════════════════════════════════════════

def read_url_list(path: str) -> List[str]:
    """Read URLs from a file (one per line, '#' comments, CSV first column ok)."""
    p = Path(path.strip().strip("'\"")).expanduser()
    if not p.is_file():
        raise FileNotFoundError(f"file not found: {p}")
    urls: List[str] = []
    with open(p, "r", encoding="utf-8", errors="replace") as fh:
        for ln in fh:
            ln = ln.split("#", 1)[0].strip()
            if not ln:
                continue
            first = re.split(r"[,\s;]+", ln)[0]
            if first and first not in urls:
                urls.append(first)
    return urls

def run_batch(urls: List[str], live: bool = True, workers: Optional[int] = None) -> List[Dict[str, Any]]:
    workers = int(workers or CONFIG["workers"])
    results: Dict[str, Dict[str, Any]] = {}
    total = len(urls)
    done = 0
    with cf.ThreadPoolExecutor(max_workers=max(1, min(workers, total or 1))) as ex:
        futs = {ex.submit(audit, u): u for u in urls}
        for fut in cf.as_completed(futs):
            u = futs[fut]
            try:
                results[u] = fut.result()
            except Exception as e:  # noqa: BLE001
                results[u] = {"url": u, "error": _describe_exc(e), "findings": [],
                              "subscores": {}, "headers": [], "grade": {"grade": "?", "score": 0}}
            done += 1
            if live:
                sys.stdout.write("\r" + progress_bar(done, total, label=f"{done}/{total} audited"))
                sys.stdout.flush()
    if live:
        print()
    return [results[u] for u in urls]

def render_batch_summary(reports: List[Dict[str, Any]]) -> None:
    print_header(f"Batch Summary — {len(reports)} target(s)")
    print()
    rows: List[List[str]] = []
    short = ["transport", "csp", "hsts", "framing", "cookies", "cors"]
    for r in sorted(reports, key=lambda x: -(x.get("grade", {}).get("score", 0) or 0)):
        if r.get("error"):
            rows.append([r["url"], color("ERR", C.RED), "-", "-"] + ["-"] * len(short)
                        + [color(r["error"][:30], C.RED)])
            continue
        g = r["grade"]
        cnt = g.get("counts", {})
        crit_high = cnt.get("critical", 0) + cnt.get("high", 0)
        subs = []
        for c in short:
            v = r["subscores"].get(c)
            subs.append("-" if v is None else color(str(v), C.GREEN if v >= 80 else C.YELLOW if v >= 55 else C.RED))
        rows.append([r["url"], grade_color(g["grade"]), str(g["score"]),
                     color(str(crit_high), C.RED if crit_high else C.GREEN)] + subs
                    + [str(r.get("status", ""))])
    table(["URL", "GRADE", "SCORE", "C+H", "TLS", "CSP", "HSTS", "FRAME", "COOK", "CORS", "HTTP"], rows)
    good = [r for r in reports if not r.get("error")]
    if good:
        avg = sum(r["grade"]["score"] for r in good) / len(good)
        print()
        ok(f"{len(good)} audited, {len(reports) - len(good)} failed — average score {avg:.1f} "
           f"({_letter(avg)})")
        worst: Dict[str, int] = {}
        for r in good:
            for x in r["findings"]:
                if x["severity"] in ("critical", "high", "medium"):
                    worst[x["title"]] = worst.get(x["title"], 0) + 1
        if worst:
            section("Most Common Issues")
            for t, n in sorted(worst.items(), key=lambda kv: -kv[1])[:8]:
                print(f"  │ {color(f'{n:>3}×', C.ORANGE)} {t}")
