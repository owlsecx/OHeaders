from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .audit_orchestrator import audit
from .baseline_diff import diff_baseline, load_baseline, render_diff, save_baseline
from .config import CONFIG
from .finding_model import sev_label
from .http_fetch import fetch, normalize_url, parse_raw_headers
from .identity_constants import __version__
from .module_batch import read_url_list, render_batch_summary, run_batch
from .module_csp import analyze_csp, analyze_csp_policy
from .module_remediation import _RENDERERS, build_remediation, recommended_csp
from .rendering import render_findings, render_grade, render_report, top_actions
from .save_export import report_to_csv, report_to_json, report_to_txt
from .ui_primitives import info, print_header, section

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════

_EPILOG = """examples:
  OHeaders -u https://example.com            full audit
  OHeaders -u example.com -g                 grade + subscores only
  OHeaders -u https://site --csp-only        deep CSP review
  OHeaders -u https://site --fix nginx       remediation snippet
  OHeaders --batch urls.txt --format csv -o out.csv
  OHeaders -u https://site --save-baseline
  OHeaders -u https://site --diff base.json --fail-on-regression
  OHeaders --raw headers.txt                 offline (curl -I output)
  OHeaders --csp "default-src *; script-src 'unsafe-inline'"
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _fmt(reports: List[Dict[str, Any]], fmt: str) -> str:
    return {"json": report_to_json, "csv": report_to_csv}.get(fmt, report_to_txt)(reports)

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OHeaders", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OHeaders — HTTP security headers auditor & hardening advisor")
    parser.add_argument("-u", "--url", help="target URL")
    parser.add_argument("-g", "--grade", action="store_true", help="show grade + subscores only")
    parser.add_argument("--csp-only", action="store_true", help="analyze only the CSP")
    parser.add_argument("--csp", metavar="POLICY", help="analyze a CSP string offline")
    parser.add_argument("--raw", metavar="FILE", help="analyze raw headers from a file ('-' = stdin)")
    parser.add_argument("--batch", metavar="FILE", help="audit every URL in FILE")
    parser.add_argument("--fix", metavar="SERVER", nargs="?", const="all",
                        choices=["all"] + list(_RENDERERS),
                        help="print remediation (all|" + "|".join(_RENDERERS) + ")")
    parser.add_argument("--json", action="store_true", help="output JSON (same as --format json)")
    parser.add_argument("--format", choices=["txt", "csv", "json"], help="report format for -o / batch")
    parser.add_argument("-o", "--output", help="write report to file")
    parser.add_argument("--save-baseline", nargs="?", const="", metavar="FILE",
                        help="save a baseline snapshot (default ~/OHeaders/baselines)")
    parser.add_argument("--diff", metavar="BASELINE", help="diff against a baseline snapshot")
    parser.add_argument("--fail-on-regression", action="store_true",
                        help="exit 3 if --diff finds a regression")
    parser.add_argument("--min-grade", metavar="G", help="exit 2 if grade is below G (CI gate)")
    parser.add_argument("--timeout", type=float, help="request timeout in seconds")
    parser.add_argument("-A", "--user-agent", help="custom User-Agent string")
    parser.add_argument("-k", "--insecure", action="store_true", help="do not verify TLS certificates")
    parser.add_argument("--no-cors-probe", action="store_true", help="skip active CORS probes")
    parser.add_argument("--no-tls", action="store_true", help="skip TLS certificate inspection")
    parser.add_argument("--no-http-check", action="store_true", help="skip HTTP→HTTPS check")
    parser.add_argument("-w", "--workers", type=int, help="batch worker threads")
    parser.add_argument("-q", "--quiet", action="store_true", help="hide passed checks / headers")
    parser.add_argument("--version", action="version", version=f"OHeaders {__version__}")
    args = parser.parse_args(argv)

    if args.timeout is not None:
        if not 0.5 <= args.timeout <= 300:
            parser.error("--timeout must be between 0.5 and 300")
        CONFIG["timeout"] = args.timeout
    if args.user_agent:
        CONFIG["user_agent"] = args.user_agent
    if args.insecure:
        CONFIG["verify_tls"] = False
    if args.no_cors_probe:
        CONFIG["probe_cors"] = False
    if args.no_tls:
        CONFIG["check_tls"] = False
    if args.no_http_check:
        CONFIG["check_http"] = False
    if args.workers:
        CONFIG["workers"] = max(1, min(64, args.workers))
    fmt = "json" if args.json else (args.format or "txt")

    # ── offline CSP string ──
    if args.csp:
        ff, det = analyze_csp_policy(args.csp)
        if fmt == "json":
            return _emit(json.dumps({"policy": det, "findings": ff}, indent=2), args.output)
        rep = {"findings": ff, "subscores": {"csp": det["score"]}}
        render_findings(rep, ["csp"], show_pass=not args.quiet)
        print(f"\nCSP score: {det['score']}/100")
        return 0

    # ── batch ──
    if args.batch:
        try:
            urls = read_url_list(args.batch)
        except (OSError, FileNotFoundError) as e:
            print(f"[ERROR] {e}", file=sys.stderr); return 1
        if not urls:
            print("[ERROR] no URLs in file", file=sys.stderr); return 1
        reps = run_batch(urls, live=sys.stderr.isatty() and not args.json)
        if args.output or fmt != "txt":
            return _emit(_fmt(reps, fmt), args.output)
        render_batch_summary(reps)
        return 0

    # ── single target (live or raw) ──
    if args.raw:
        try:
            text = sys.stdin.read() if args.raw == "-" else Path(args.raw).expanduser().read_text(
                encoding="utf-8", errors="replace")
        except OSError as e:
            print(f"[ERROR] cannot read {args.raw}: {e}", file=sys.stderr); return 1
        resp = parse_raw_headers(text)
        if not resp["headers"]:
            print("[ERROR] no headers recognised", file=sys.stderr); return 1
        if args.url:
            try:
                resp["url"] = resp["final_url"] = normalize_url(args.url)
            except ValueError:
                pass
        rep = audit(resp["url"], resp=resp)
    elif args.url:
        try:
            url = normalize_url(args.url)
        except ValueError as e:
            print(f"[ERROR] invalid URL: {e}", file=sys.stderr); return 1
        if args.csp_only:
            resp = fetch(url)
            if resp["error"]:
                print(f"[ERROR] {url}: {resp['error']}", file=sys.stderr); return 1
            ff, det = analyze_csp(resp)
            if fmt == "json":
                return _emit(json.dumps({"url": url, "csp": det, "findings": ff},
                                        indent=2, default=str), args.output)
            print_header(f"CSP — {resp['final_url']}")
            render_findings({"findings": ff, "subscores": {"csp": det["score"]}}, ["csp"],
                            show_pass=not args.quiet)
            print()
            info("Suggested policy:")
            print("  " + recommended_csp({"final_url": resp["final_url"],
                                         "details": {"csp": det}}, resp.get("body", "")))
            return 0
        rep = audit(url)
    else:
        parser.print_help()
        return 0

    if rep.get("error"):
        if fmt == "json":
            _emit(report_to_json([rep]), args.output)
        print(f"[ERROR] {rep['url']}: {rep['error']}", file=sys.stderr)
        if "certificate" in rep["error"].lower():
            print("[hint] re-run with -k/--insecure to audit headers despite the TLS problem",
                  file=sys.stderr)
        return 1

    rc = 0
    if args.save_baseline is not None:
        p = save_baseline(rep, args.save_baseline or None)
        if p:
            print(f"[+] baseline saved: {p}", file=sys.stderr)
    if args.diff:
        base = load_baseline(args.diff)
        if not base:
            return 1
        d = diff_baseline(base, rep)
        if fmt == "json":
            _emit(json.dumps(d, indent=2, default=str), args.output)
        else:
            render_diff(d)
        if args.fail_on_regression and d["regression"]:
            return 3
        return 0

    if args.fix:
        body = fetch(rep["final_url"]).get("body", "") if not rep.get("offline") else ""
        return _emit(build_remediation(rep, args.fix, True, body), args.output)

    if fmt != "txt" or args.output:
        rc = _emit(_fmt([rep], fmt), args.output)
    elif args.grade:
        render_grade(rep)
        top = top_actions(rep, 5)
        if top:
            section("Top Priority Fixes")
            for i, x in enumerate(top, 1):
                print(f"  │ {i}. {sev_label(x['severity'])} {x['title']}")
    else:
        render_report(rep, show_headers=not args.quiet, verbose=True)
    if args.min_grade:
        order = ["F", "E", "D", "C", "B", "A", "A+"]
        want = args.min_grade.upper()
        if want in order and order.index(rep["grade"]["grade"]) < order.index(want):
            print(f"[FAIL] grade {rep['grade']['grade']} below required {want}", file=sys.stderr)
            rc = 2
    return rc
