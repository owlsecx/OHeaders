from __future__ import annotations

import csv
import io
import json
import re
import subprocess
import sys
import textwrap
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

from .colour_design_system import C, color
from .config import CONFIG, _APP_DIR
from .finding_model import CATEGORIES
from .http_fetch import host_of
from .identity_constants import __version__, __website__
from .ui_primitives import err, info, ok, stamp, warn

# ═══════════════════════════════════════════════════════════════
# SAVE / EXPORT
# ═══════════════════════════════════════════════════════════════

def report_to_txt(reports: List[Dict[str, Any]]) -> str:
    buf = io.StringIO()
    buf.write(f"OHeaders v{__version__} — HTTP Security Headers Report\n")
    buf.write(f"Generated: {stamp()}  |  {__website__}\n")
    buf.write("=" * 72 + "\n")
    for r in reports:
        buf.write(f"\nURL        : {r['url']}\n")
        if r.get("error"):
            buf.write(f"ERROR      : {r['error']}\n")
            continue
        g = r["grade"]
        buf.write(f"Final URL  : {r['final_url']}\n")
        buf.write(f"Status     : {r['status']} {r['reason']}\n")
        buf.write(f"Grade      : {g['grade']}  ({g['score']}/100)\n")
        for cap in g.get("caps", []):
            buf.write(f"  cap      : {cap}\n")
        buf.write("-" * 72 + "\nSubscores\n")
        for cat, (name, w) in CATEGORIES.items():
            if cat in r["subscores"]:
                buf.write(f"  {name:<26} {r['subscores'][cat]:>3}/100  (weight {w})\n")
        buf.write("-" * 72 + "\nFindings\n")
        for x in r["findings"]:
            buf.write(f"  [{x['severity'].upper():<8}] {CATEGORIES[x['category']][0]:<24} {x['title']}\n")
            if x["detail"] and x["severity"] != "pass":
                for ln in textwrap.wrap(x["detail"], 60):
                    buf.write(f"{'':38}{ln}\n")
            if x["fix"] and x["severity"] not in ("pass", "info"):
                buf.write(f"{'':38}fix: {x['fix']}\n")
        buf.write("-" * 72 + "\nRaw headers\n")
        for k, v in r["headers"]:
            buf.write(f"  {k}: {v}\n")
        buf.write("=" * 72 + "\n")
    return buf.getvalue()

def report_to_csv(reports: List[Dict[str, Any]]) -> str:
    buf = io.StringIO()
    wr = csv.writer(buf)
    wr.writerow(["url", "final_url", "status", "grade", "score", "category",
                 "severity", "check", "title", "detail", "fix"])
    for r in reports:
        if r.get("error"):
            wr.writerow([r["url"], "", "", "?", 0, "", "error", "fetch", r["error"], "", ""])
            continue
        for x in r["findings"]:
            wr.writerow([r["url"], r["final_url"], r["status"], r["grade"]["grade"],
                         r["grade"]["score"], x["category"], x["severity"], x["check"],
                         x["title"], x["detail"], x["fix"]])
    return buf.getvalue()

def _jsonable(report: Dict[str, Any]) -> Dict[str, Any]:
    r = dict(report)
    r["headers"] = [[k, v] for k, v in report.get("headers", [])]
    return r

def report_to_json(reports: List[Dict[str, Any]]) -> str:
    data = [_jsonable(r) for r in reports]
    return json.dumps(data[0] if len(data) == 1 else
                      {"tool": "OHeaders", "version": __version__, "generated": stamp(),
                       "reports": data}, indent=2, default=str)

def _safe_name(url: str) -> str:
    h = host_of(url) or "report"
    return re.sub(r"[^A-Za-z0-9._-]", "_", h)[:60]

def offer_save(result: str, default_name: str, ask_first: bool = True) -> None:
    """Ask user where to save the result with full path control."""
    print()
    if ask_first:
        save_r = input(color("  [»] Save to file? [y/N]: ", C.YELLOW)).strip().lower()
        if save_r != "y":
            return
    print()
    print(color("  ┌─ Save Location", C.YELLOW + C.BOLD))
    _sd   = CONFIG.get("save_dir", str(_APP_DIR))
    _cwd  = str(Path.cwd())
    _home = str(Path.home())
    print(f"  {color('[1]', C.GREEN)} {color('Default directory', C.WHITE)}  "
          + color(f"({_sd})", C.DIM))
    print(f"  {color('[2]', C.GREEN)} {color('Current directory', C.WHITE)}  "
          + color(f"({_cwd})", C.DIM))
    print(f"  {color('[3]', C.GREEN)} {color('Home directory', C.WHITE)}     "
          + color(f"({_home})", C.DIM))
    print(f"  {color('[4]', C.GREEN)} {color('Custom path', C.WHITE)}        "
          + color("(enter full path)", C.DIM))
    print()
    loc_ch = input(color("  [»] Choose location [1]: ", C.CYAN)).strip() or "1"
    if loc_ch == "1":
        base_dir = Path(_sd).expanduser()
    elif loc_ch == "2":
        base_dir = Path.cwd()
    elif loc_ch == "3":
        base_dir = Path.home()
    elif loc_ch == "4":
        custom = input(color("  [»] Full save path (file or directory): ", C.CYAN)).strip().strip("'\"")
        if not custom:
            err("No path entered."); return
        custom_p = Path(custom).expanduser()
        if custom_p.suffix and not custom_p.is_dir():
            _write_file(custom_p, result)
            return
        base_dir = custom_p
    else:
        warn("Invalid choice — using default directory.")
        base_dir = Path(_sd).expanduser()
    fname_r = input(color(f"  [»] Filename [{default_name}]: ", C.CYAN)).strip()
    fname   = fname_r if fname_r else default_name
    target  = base_dir / fname
    if target.exists():
        ow = input(color(f"  [!] File exists: {target}. Overwrite? [y/N]: ", C.ORANGE)).strip().lower()
        if ow != "y":
            info("Save cancelled.")
            return
    _write_file(target, result)

def _write_file(target: Path, result: str) -> bool:
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(result), encoding="utf-8")
        ok(f"Saved → {color(str(target.resolve()), C.CYAN)}")
        info(f"Size: {target.stat().st_size:,} bytes")
        return True
    except PermissionError:
        err(f"Permission denied: {target}")
    except OSError as e:
        err(f"OS error saving file: {e}")
    return False

def offer_export(reports: List[Dict[str, Any]], label: str = "") -> None:
    """Format picker → save chooser."""
    if not reports:
        return
    print()
    if input(color("  [»] Export report? [y/N]: ", C.YELLOW)).strip().lower() != "y":
        return
    print()
    print(f"  {color('[1]', C.GREEN)}  TXT")
    print(f"  {color('[2]', C.GREEN)}  CSV")
    print(f"  {color('[3]', C.GREEN)}  JSON")
    fmt = input(color("  [»] Format [1]: ", C.CYAN)).strip() or "1"
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = f"oheaders-{label or _safe_name(reports[0].get('final_url') or reports[0]['url'])}-{ts}"
    if fmt == "2":
        data, ext = report_to_csv(reports), ".csv"
    elif fmt == "3":
        data, ext = report_to_json(reports), ".json"
    else:
        data, ext = report_to_txt(reports), ".txt"
    offer_save(data, base + ext, ask_first=False)

def offer_clipboard(result: str) -> None:
    if not CONFIG.get("clipboard", True):
        return
    cp = input(color("  [»] Copy to clipboard? [y/N]: ", C.YELLOW)).strip().lower()
    if cp != "y":
        return
    text = result
    try:
        if sys.platform == "darwin":
            subprocess.run("pbcopy", input=text.encode(), check=True,
                           capture_output=True, timeout=5)
        elif sys.platform.startswith("linux"):
            try:
                subprocess.run(
                    ["xclip", "-selection", "clipboard"],
                    input=text.encode(), check=True, capture_output=True, timeout=5
                )
            except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                try:
                    subprocess.run(
                        ["xsel", "--clipboard", "--input"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
                except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    subprocess.run(
                        ["wl-copy"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
        elif sys.platform == "win32":
            subprocess.run("clip", input=text.encode("utf-16-le"),
                           check=True, shell=True, capture_output=True, timeout=5)
        ok("Copied to clipboard.")
    except subprocess.TimeoutExpired:
        err("Clipboard timed out.")
    except Exception as e:
        err(f"Clipboard unavailable: {e}")
