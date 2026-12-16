from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

from .finding_model import finding
from .http_fetch import fetch, h_get, host_of

# ═══════════════════════════════════════════════════════════════
# MODULE — CORS CHECKER
# ═══════════════════════════════════════════════════════════════

_EVIL_ORIGIN = "https://oheaders-probe.invalid"

def _cors_probe_origins(url: str) -> List[Tuple[str, str]]:
    host = host_of(url) or "target"
    base = host.split(":")[0]
    return [
        ("arbitrary origin",   _EVIL_ORIGIN),
        ("null origin",        "null"),
        ("suffix match",       f"https://{base}.oheaders-probe.invalid"),
        ("prefix match",       f"https://oheaders{base}"),
        ("plaintext scheme",   f"http://{base}"),
    ]

def _eval_cors_response(label: str, origin: str, acao: str, acac: str,
                        f: List[Dict[str, str]]) -> int:
    creds = acac.strip().lower() == "true"
    if not acao:
        return 0
    a = acao.strip()
    if a == origin and origin != "null":
        sev = "critical" if creds and label != "plaintext scheme" else "high"
        if label == "plaintext scheme":
            sev = "medium"
        f.append(finding("cors", "cors-reflect", sev,
                         f"CORS reflects {label} ({origin})"
                         + (" WITH credentials" if creds else ""),
                         "The server echoes the request Origin back, so any site can read "
                         "responses" + (" using the victim's cookies." if creds else "."),
                         "Validate Origin against an exact allow-list; never echo it blindly.",
                         f"Access-Control-Allow-Origin: {a}"))
        return {"critical": 60, "high": 35, "medium": 15}[sev]
    if a == "null" and origin == "null":
        sev = "high" if creds else "medium"
        f.append(finding("cors", "cors-null", sev,
                         "CORS allows the 'null' origin" + (" with credentials" if creds else ""),
                         "Sandboxed iframes and data: documents send Origin: null, so "
                         "attackers can trivially obtain it.",
                         "Remove 'null' from the allowed origins."))
        return 35 if creds else 15
    return 0

def analyze_cors(resp: Dict[str, Any], probe: bool = True) -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
    f: List[Dict[str, str]] = []
    pen = 0
    acao = h_get(resp, "Access-Control-Allow-Origin")
    acac = h_get(resp, "Access-Control-Allow-Credentials")
    acam = h_get(resp, "Access-Control-Allow-Methods")
    acah = h_get(resp, "Access-Control-Allow-Headers")
    aceh = h_get(resp, "Access-Control-Expose-Headers")
    details: Dict[str, Any] = {"acao": acao, "acac": acac, "probes": [], "score": 100}
    if acao.strip() == "*":
        if acac.strip().lower() == "true":
            f.append(finding("cors", "cors-wild-creds", "medium",
                             "ACAO '*' combined with Allow-Credentials: true",
                             "Browsers refuse this combination, but it signals a server "
                             "that may reflect origins elsewhere.",
                             "Use an explicit origin allow-list when credentials are needed."))
            pen += 12
        else:
            f.append(finding("cors", "cors-wildcard", "low",
                             "Access-Control-Allow-Origin: *",
                             "Any site can read this resource (without cookies). Fine for "
                             "public assets/APIs, risky for intranet or IP-authenticated content.",
                             "Restrict to known origins if the content is not public."))
            pen += 5
    if "," in acao:
        f.append(finding("cors", "cors-multi-origin", "low",
                         "Multiple origins in Access-Control-Allow-Origin",
                         "Only a single origin is valid; browsers reject the response.",
                         "Return the single matching origin dynamically."))
        pen += 3
    if acam and re.search(r"\b(PUT|DELETE|PATCH|TRACE|CONNECT)\b", acam, re.I):
        f.append(finding("cors", "cors-methods", "info",
                         f"CORS allows state-changing methods: {acam}",
                         "Ensure these are needed cross-origin."))
    if acah.strip() == "*":
        f.append(finding("cors", "cors-headers-wild", "info",
                         "Access-Control-Allow-Headers: *"))
    if aceh and re.search(r"authorization|set-cookie|x-csrf|token", aceh, re.I):
        f.append(finding("cors", "cors-expose-sensitive", "low",
                         f"Sensitive headers exposed to scripts: {aceh}",
                         "", "Expose only headers that cross-origin JS truly needs."))
        pen += 4
    url = resp.get("final_url", "")
    if probe and url.startswith("http"):
        for label, origin in _cors_probe_origins(url):
            r = fetch(url, "GET", {"Origin": origin}, follow=False, body_limit=0)
            if r["error"]:
                details["probes"].append({"label": label, "origin": origin, "error": r["error"]})
                continue
            pa = h_get(r, "Access-Control-Allow-Origin")
            pc = h_get(r, "Access-Control-Allow-Credentials")
            vary = h_get(r, "Vary")
            details["probes"].append({"label": label, "origin": origin, "acao": pa, "acac": pc})
            pen += _eval_cors_response(label, origin, pa, pc, f)
            if pa and pa not in ("*",) and "origin" not in vary.lower():
                f.append(finding("cors", "cors-no-vary", "low",
                                 "Dynamic ACAO without 'Vary: Origin'",
                                 "Shared caches may serve one origin's CORS grant to another.",
                                 "Add 'Vary: Origin' whenever ACAO depends on the request."))
                pen += 3
                break
    if not [x for x in f if x["severity"] not in ("info", "pass")]:
        f.append(finding("cors", "cors-ok", "pass",
                         "No permissive CORS behaviour detected" if probe
                         else "No permissive CORS headers present"))
    details["score"] = max(0, 100 - pen)
    return f, details
