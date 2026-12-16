from __future__ import annotations

import sys
import time

from .colour_design_system import C, clear, color, no_color, pause, terminal_width
from .identity_constants import __website__
from .interactive_modules import module_about, module_audit, module_baseline, module_batch, module_category, module_csp, module_grade, module_offline, module_remediation, module_settings
from .ui_primitives import banner, err, warn

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Full Audit",          "all headers, findings, grade"),
    ("2",  C.GREEN,   "Quick Grade",         "A+…F score with subscores"),
    ("3",  C.CYAN,    "CSP Analyzer",        "deep Content-Security-Policy review"),
    ("4",  C.CYAN,    "HSTS & Transport",    "HSTS, HTTP→HTTPS, TLS certificate"),
    ("5",  C.CYAN,    "Cookie Auditor",      "Secure / HttpOnly / SameSite / prefixes"),
    ("6",  C.CYAN,    "CORS Checker",        "active Origin reflection probes"),
    ("7",  C.CYAN,    "Clickjacking & More", "XFO, XCTO, Referrer, Permissions, COOP"),
    ("8",  C.MAGENTA, "Remediation",         "Nginx / Apache / Caddy / IIS snippets"),
    ("9",  C.MAGENTA, "Batch Audit",         "audit a list of URLs from a file"),
    ("10", C.MAGENTA, "Baseline / Diff",     "snapshot & catch regressions"),
    ("11", C.BLUE,    "Offline Analysis",    "analyse pasted raw headers"),
    ("S",  C.YELLOW,  "Settings",            "timeout, user-agent, TLS verify ..."),
    ("A",  C.YELLOW,  "About",               "version & grading model"),
    ("X",  C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1":  module_audit,
    "2":  module_grade,
    "3":  module_csp,
    "4":  lambda: module_category(["transport", "hsts"], "HSTS & Transport Security"),
    "5":  lambda: module_category(["cookies"], "Cookie Flags Auditor"),
    "6":  lambda: module_category(["cors"], "CORS Misconfiguration Checker"),
    "7":  lambda: module_category(["framing", "content", "referrer", "permissions",
                                   "isolation", "cache", "disclosure"],
                                  "Clickjacking & Other Headers"),
    "8":  module_remediation,
    "9":  module_batch,
    "10": module_baseline,
    "11": module_offline,
    "S":  module_settings,
    "A":  module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
