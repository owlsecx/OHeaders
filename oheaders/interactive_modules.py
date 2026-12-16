from __future__ import annotations

import concurrent.futures as cf
import json
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from .audit_orchestrator import audit, grade_color
from .baseline_diff import default_baseline_path, diff_baseline, load_baseline, render_diff, save_baseline
from .colour_design_system import C, color, no_color
from .config import CONFIG, _BASELINE_DIR, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .finding_model import CATEGORIES, sev_label
from .http_fetch import fetch, normalize_url, parse_raw_headers
from .identity_constants import __author__, __version__, __website__
from .module_batch import read_url_list, render_batch_summary, run_batch
from .module_csp import analyze_csp, analyze_csp_policy
from .module_remediation import _RENDERERS, build_remediation, recommended_csp
from .rendering import render_chain, render_findings, render_grade, render_report, render_tls, top_actions
from .save_export import _safe_name, offer_clipboard, offer_export, offer_save
from .ui_primitives import ask, confirm, err, hint, info, menu_choice, ok, print_header, section, table, warn

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════

_LAST: Dict[str, Any] = {"report": None, "body": ""}

def _ask_url() -> Optional[str]:
    raw = ask("Target URL (e.g. https://example.com)")
    if not raw:
        err("No URL given."); return None
    try:
        return normalize_url(raw)
    except ValueError as e:
        err(f"Invalid URL: {e}"); return None

def _run_with_spinner(url: str) -> Dict[str, Any]:
    info(f"Auditing {url} (timeout {CONFIG['timeout']}s) ...")
    t0 = time.time()
    with cf.ThreadPoolExecutor(max_workers=1) as ex:
        fut = ex.submit(audit, url)
        frames = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
        i = 0
        while not fut.done():
            if not no_color():
                sys.stdout.write(f"\r  {color(frames[i % len(frames)], C.CYAN)} "
                                 f"{color(f'working… {time.time()-t0:4.1f}s', C.DIM)}")
                sys.stdout.flush()
            i += 1
            time.sleep(0.1)
        if not no_color():
            sys.stdout.write("\r" + " " * 40 + "\r")
        rep = fut.result()
    return rep

def _remember(rep: Dict[str, Any]) -> None:
    _LAST["report"] = rep
    _LAST["body"] = ""

def module_audit() -> None:
    print_header("Full Audit — Single URL")
    url = _ask_url()
    if not url:
        return
    rep = _run_with_spinner(url)
    _remember(rep)
    render_report(rep)
    if not rep.get("error"):
        offer_export([rep])
        if confirm("Generate remediation pack now?"):
            _remediation_for(rep)

def module_grade() -> None:
    print_header("Quick Grade")
    url = _ask_url()
    if not url:
        return
    rep = _run_with_spinner(url)
    _remember(rep)
    if rep.get("error"):
        err(rep["error"]); return
    render_grade(rep)
    for i, x in enumerate(top_actions(rep, 5), 1):
        print(f"  │ {color(str(i)+'.', C.BOLD)} {sev_label(x['severity'])} {x['title']}")

def module_csp() -> None:
    print_header("Deep CSP Analyzer")
    print(f"  {color('[1]', C.GREEN)}  Fetch CSP from a URL")
    print(f"  {color('[2]', C.GREEN)}  Paste a CSP string")
    ch = ask("Choose", "1")
    if ch == "2":
        pol = ask("CSP")
        if not pol:
            err("Empty policy."); return
        ff, det = analyze_csp_policy(pol)
        fake = {"findings": ff, "subscores": {"csp": det["score"]}, "final_url": "https://example.com",
                "details": {"csp": {"policies": [det]}}}
    else:
        url = _ask_url()
        if not url:
            return
        resp = fetch(url)
        if resp["error"]:
            err(resp["error"]); return
        ff, det = analyze_csp(resp)
        fake = {"findings": ff, "subscores": {"csp": det["score"]}, "final_url": resp["final_url"],
                "details": {"csp": det}}
        _LAST["body"] = resp.get("body", "")
    pols = det.get("policies", [det])
    for p in pols:
        section(f"Parsed policy ({p.get('source', 'input')}{', report-only' if p.get('report_only') else ''})")
        for d, srcs in p.get("directives", {}).items():
            print(f"  │ {color(f'{d:<26}', C.CYAN)} {' '.join(srcs) or color('(no value)', C.DIM)}")
    render_findings(fake, ["csp"])
    section("Suggested hardened policy")
    sug = recommended_csp(fake, _LAST.get("body", ""))
    for part in sug.split("; "):
        print(f"  │ {color(part, C.GREEN)}")
    offer_clipboard(sug)

def module_category(cats: List[str], title: str) -> None:
    print_header(title)
    url = _ask_url()
    if not url:
        return
    rep = _run_with_spinner(url)
    _remember(rep)
    if rep.get("error"):
        err(rep["error"]); return
    if "transport" in cats:
        render_chain(rep); render_tls(rep)
    if "cookies" in cats:
        cks = rep["details"].get("cookies", {}).get("cookies", [])
        if cks:
            section("Cookie Matrix")
            rows = [[c["name"][:28],
                     color("✔", C.GREEN) if c["secure"] else color("✘", C.RED),
                     color("✔", C.GREEN) if c["httponly"] else color("✘", C.RED),
                     str(c["samesite"] or "—"), str(c["domain"] or "(host)"),
                     str(c["path"] or "/"), "session" if c["lifetime_days"] is None else f"{c['lifetime_days']}d"]
                    for c in cks]
            table(["NAME", "SECURE", "HTTPONLY", "SAMESITE", "DOMAIN", "PATH", "LIFE"], rows)
    if "cors" in cats:
        probes = rep["details"].get("cors", {}).get("probes", [])
        if probes:
            section("CORS Probes")
            rows = [[p["label"], p["origin"][:40], p.get("acao", p.get("error", ""))[:40] or "—",
                     p.get("acac", "") or "—"] for p in probes]
            table(["PROBE", "ORIGIN SENT", "ACAO", "CREDS"], rows)
    render_findings(rep, cats)

def _remediation_for(rep: Dict[str, Any]) -> None:
    print()
    opts = {"0": "All servers"}
    for i, (k, (name, _fn)) in enumerate(_RENDERERS.items(), 1):
        opts[str(i)] = name
    ch = menu_choice(opts, "Server")
    if ch is None:
        return
    key = "all" if ch == "0" else list(_RENDERERS)[int(ch) - 1]
    gaps = not confirm("Include headers that already pass (full baseline)?")
    body = _LAST.get("body", "")
    if not body and rep.get("final_url", "").startswith("http"):
        body = fetch(rep["final_url"]).get("body", "")
    pack = build_remediation(rep, key, gaps, body)
    print()
    for ln in pack.splitlines():
        print("  " + (color(ln, C.DIM) if ln.startswith("#") else color(ln, C.GREEN)))
    offer_save(pack, f"oheaders-fix-{_safe_name(rep['final_url'])}-{key}.conf")
    offer_clipboard(pack)

def module_remediation() -> None:
    print_header("Remediation Generator")
    rep = _LAST.get("report")
    if rep and not rep.get("error") and confirm(f"Use last audit ({rep['final_url']})?", True):
        pass
    else:
        url = _ask_url()
        if not url:
            return
        rep = _run_with_spinner(url)
        _remember(rep)
        if rep.get("error"):
            err(rep["error"]); return
    _remediation_for(rep)

def module_batch() -> None:
    print_header("Batch Audit — URL List")
    path = ask("Path to URL list file")
    if not path:
        err("No file given."); return
    try:
        urls = read_url_list(path)
    except (OSError, FileNotFoundError) as e:
        err(str(e)); return
    if not urls:
        warn("File contains no URLs."); return
    info(f"{len(urls)} URL(s) — {CONFIG['workers']} workers")
    reps = run_batch(urls)
    render_batch_summary(reps)
    offer_export(reps, label="batch")

def module_baseline() -> None:
    print_header("Baseline Snapshot & Regression Diff")
    ch = menu_choice({"1": "Save a new baseline", "2": "Diff current state against a baseline",
                      "3": "List saved baselines"}, "Choose")
    if ch == "3":
        files = sorted(_BASELINE_DIR.glob("*.json")) if _BASELINE_DIR.is_dir() else []
        if not files:
            warn(f"No baselines in {_BASELINE_DIR}"); return
        for p in files:
            try:
                d = json.loads(p.read_text(encoding="utf-8"))
                print(f"  │ {color(p.name, C.CYAN)}  {d.get('url')}  "
                      f"{grade_color((d.get('grade') or {}).get('grade', '?'))}  {color(d.get('taken', ''), C.DIM)}")
            except (OSError, ValueError):
                print(f"  │ {color(p.name, C.RED)} (unreadable)")
        return
    if ch not in ("1", "2"):
        return
    url = _ask_url()
    if not url:
        return
    rep = _run_with_spinner(url)
    if rep.get("error"):
        err(rep["error"]); return
    if ch == "1":
        p = save_baseline(rep, ask("Baseline file", str(default_baseline_path(url))))
        if p:
            ok(f"Baseline saved → {p}  (grade {rep['grade']['grade']}, fp {rep['fingerprint']})")
    else:
        bp = ask("Baseline file", str(default_baseline_path(url)))
        base = load_baseline(bp)
        if base:
            d = diff_baseline(base, rep)
            render_diff(d)
            offer_save(json.dumps(d, indent=2, default=str),
                       f"oheaders-diff-{_safe_name(url)}-{datetime.now():%Y%m%d-%H%M%S}.json")

def module_offline() -> None:
    print_header("Offline Analysis — Raw Headers")
    print(f"  {color('[1]', C.GREEN)}  Paste headers (end with an empty line)")
    print(f"  {color('[2]', C.GREEN)}  Load from file (e.g. curl -I output)")
    ch = ask("Choose", "1")
    if ch == "2":
        path = ask("File path")
        try:
            text = Path(path.strip("'\"")).expanduser().read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            err(f"Cannot read file: {e}"); return
    else:
        lines: List[str] = []
        while True:
            try:
                ln = input()
            except EOFError:
                break
            if not ln.strip():
                break
            lines.append(ln)
        text = "\n".join(lines)
    resp = parse_raw_headers(text)
    if not resp["headers"]:
        err("No headers recognised."); return
    origin = ask("Original URL (for scheme/host context)", "https://example.com")
    try:
        resp["url"] = resp["final_url"] = normalize_url(origin)
    except ValueError:
        pass
    rep = audit(resp["url"], resp=resp)
    _remember(rep)
    render_report(rep)
    offer_export([rep])

def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<14} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "verify_tls" and not CONFIG[k]:
                warn("TLS verification disabled — use only for lab/internal targets.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, float):
                    nv: Any = float(v)
                    if not 1 <= nv <= 120:
                        raise ValueError("timeout must be 1–120s")
                elif isinstance(cur, int):
                    nv = int(v)
                    if not 0 <= nv <= 64:
                        raise ValueError("value must be 0–64")
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OHeaders")
    print()
    info(f"Version : {__version__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    print()
    section("Grading model (weights)")
    for cat, (name, w) in CATEGORIES.items():
        print(f"  │ {name:<26} {color('■' * w, C.CYAN)} {w}")
    print()
    hint("Critical findings cap the grade at E; ≥4 high findings cap it at D.")
    hint("CORS probes send harmless GET requests with forged Origin headers.")
    hint("Audit only sites you own or are authorized to assess.")
