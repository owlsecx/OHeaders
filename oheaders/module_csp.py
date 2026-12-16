from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from .finding_model import finding
from .http_fetch import h_all

# ═══════════════════════════════════════════════════════════════
# MODULE — DEEP CSP ANALYZER
# ═══════════════════════════════════════════════════════════════

_CSP_FETCH_DIRECTIVES = [
    "default-src", "script-src", "script-src-elem", "script-src-attr",
    "style-src", "style-src-elem", "style-src-attr", "img-src", "font-src",
    "connect-src", "media-src", "object-src", "frame-src", "child-src",
    "worker-src", "manifest-src", "prefetch-src",
]
_CSP_OTHER_DIRECTIVES = [
    "base-uri", "form-action", "frame-ancestors", "sandbox", "report-uri",
    "report-to", "upgrade-insecure-requests", "block-all-mixed-content",
    "require-trusted-types-for", "trusted-types", "navigate-to",
    "plugin-types", "referrer", "require-sri-for", "webrtc",
]
_CSP_DEPRECATED = {
    "block-all-mixed-content": "superseded by upgrade-insecure-requests",
    "plugin-types": "removed from CSP3; use object-src 'none'",
    "referrer": "removed; use the Referrer-Policy header",
    "require-sri-for": "never shipped in browsers",
    "prefetch-src": "removed from the spec",
    "navigate-to": "removed from the spec",
}
_CSP_KEYWORDS = {
    "'self'", "'none'", "'unsafe-inline'", "'unsafe-eval'", "'strict-dynamic'",
    "'unsafe-hashes'", "'report-sample'", "'unsafe-allow-redirects'",
    "'wasm-unsafe-eval'", "'inline-speculation-rules'",
}
# Fallback chain per the CSP3 spec (most specific first)
_CSP_FALLBACK: Dict[str, List[str]] = {
    "script-src-elem": ["script-src-elem", "script-src", "default-src"],
    "script-src-attr": ["script-src-attr", "script-src", "default-src"],
    "script-src":      ["script-src", "default-src"],
    "style-src-elem":  ["style-src-elem", "style-src", "default-src"],
    "style-src-attr":  ["style-src-attr", "style-src", "default-src"],
    "style-src":       ["style-src", "default-src"],
    "object-src":      ["object-src", "default-src"],
    "frame-src":       ["frame-src", "child-src", "default-src"],
    "worker-src":      ["worker-src", "child-src", "script-src", "default-src"],
    "img-src":         ["img-src", "default-src"],
    "connect-src":     ["connect-src", "default-src"],
    "font-src":        ["font-src", "default-src"],
    "media-src":       ["media-src", "default-src"],
    "manifest-src":    ["manifest-src", "default-src"],
}
# Hosts known to serve JSONP / Angular gadgets that bypass host allow-lists
_CSP_BYPASS_HOSTS = [
    "*.googleapis.com", "ajax.googleapis.com", "www.google.com", "*.google.com",
    "cdnjs.cloudflare.com", "cdn.jsdelivr.net", "*.jsdelivr.net", "unpkg.com",
    "*.cloudfront.net", "*.amazonaws.com", "raw.githubusercontent.com",
    "*.herokuapp.com", "*.firebaseapp.com", "*.appspot.com", "*.azurewebsites.net",
    "accounts.google.com", "*.gstatic.com", "*.yandex.ru", "*.vk.com",
    "*.facebook.net", "connect.facebook.net", "*.twitter.com", "*.hotjar.com",
]

def parse_csp(policy: str) -> "OrderedCSP":
    return OrderedCSP(policy)

class OrderedCSP:
    """Parsed CSP: ordered directive → list of source expressions."""

    def __init__(self, policy: str) -> None:
        self.raw = policy or ""
        self.directives: Dict[str, List[str]] = {}
        self.duplicates: List[str] = []
        self.unknown: List[str] = []
        for part in self.raw.split(";"):
            tokens = part.strip().split()
            if not tokens:
                continue
            name = tokens[0].lower()
            if not re.match(r"^[a-z0-9-]+$", name):
                self.unknown.append(name)
                continue
            if name in self.directives:
                self.duplicates.append(name)   # browsers ignore repeats
                continue
            self.directives[name] = tokens[1:]
            if name not in _CSP_FETCH_DIRECTIVES and name not in _CSP_OTHER_DIRECTIVES:
                self.unknown.append(name)

    def has(self, d: str) -> bool:
        return d in self.directives

    def effective(self, d: str) -> Tuple[Optional[str], List[str]]:
        """Resolve a fetch directive through its fallback chain."""
        for cand in _CSP_FALLBACK.get(d, [d, "default-src"]):
            if cand in self.directives:
                return cand, self.directives[cand]
        return None, []

    def to_string(self) -> str:
        return "; ".join(" ".join([k] + v) for k, v in self.directives.items())

def _src_is_nonce_or_hash(s: str) -> bool:
    return bool(re.match(r"^'(nonce-[A-Za-z0-9+/=_-]+|sha(256|384|512)-[A-Za-z0-9+/=_-]+)'$", s, re.I))

def _csp_source_issues(directive: str, srcs: List[str], script_like: bool,
                       f: List[Dict[str, str]], via: str) -> int:
    """Inspect one source list; append findings; return penalty points."""
    pen = 0
    lowered = [s.lower() for s in srcs]
    has_nonce_hash = any(_src_is_nonce_or_hash(s) for s in srcs)
    strict_dyn = "'strict-dynamic'" in lowered
    label = directive if via == directive else f"{directive} (via {via})"

    if "'none'" in lowered and len(lowered) > 1:
        f.append(finding("csp", "csp-none-mixed", "low",
                         f"{label}: 'none' combined with other sources",
                         "'none' must be the only source; browsers ignore it otherwise.",
                         f"Use either '{directive} 'none'' or a real allow-list."))
        pen += 3
    if "'unsafe-inline'" in lowered:
        if script_like and not (has_nonce_hash or strict_dyn):
            f.append(finding("csp", "csp-unsafe-inline", "high",
                             f"{label} allows 'unsafe-inline'",
                             "Inline <script> and event handlers execute, so CSP gives "
                             "almost no XSS protection.",
                             "Remove 'unsafe-inline'; adopt nonces ('nonce-…') or hashes "
                             "plus 'strict-dynamic'.", " ".join(srcs)))
            pen += 30
        elif script_like:
            f.append(finding("csp", "csp-unsafe-inline-ignored", "info",
                             f"{label}: 'unsafe-inline' neutralised by nonce/hash",
                             "CSP2+ browsers ignore 'unsafe-inline' when a nonce or hash "
                             "is present; kept only as a CSP1 fallback."))
        else:
            f.append(finding("csp", "csp-style-inline", "low",
                             f"{label} allows 'unsafe-inline' styles",
                             "Inline styles enable CSS-injection data exfiltration.",
                             "Move inline styles to files or use style nonces/hashes."))
            pen += 4
    if "'unsafe-eval'" in lowered and script_like:
        f.append(finding("csp", "csp-unsafe-eval", "medium",
                         f"{label} allows 'unsafe-eval'",
                         "eval(), new Function() and string setTimeout are permitted, "
                         "widening DOM-XSS sinks.",
                         "Refactor code that relies on eval; use 'wasm-unsafe-eval' if "
                         "only WebAssembly needs it."))
        pen += 12
    if "'unsafe-hashes'" in lowered and script_like:
        f.append(finding("csp", "csp-unsafe-hashes", "low",
                         f"{label} uses 'unsafe-hashes'",
                         "Allows hashed inline event handlers; acceptable only as a "
                         "migration step.", "Move event handlers to addEventListener."))
        pen += 3
    for s in srcs:
        sl = s.lower()
        if sl == "*":
            sev = "high" if script_like or directive == "object-src" else "low"
            f.append(finding("csp", "csp-wildcard", sev,
                             f"{label} allows wildcard '*'",
                             "Any origin may supply this resource type.",
                             f"Replace '*' in {directive} with explicit origins."))
            pen += 25 if sev == "high" else 3
        elif sl in ("http:", "https:", "http://*", "https://*") and script_like \
                and strict_dyn and has_nonce_hash:
            f.append(finding("csp", "csp-scheme-fallback", "info",
                             f"{label}: '{s}' is a CSP1/2 fallback",
                             "Ignored by CSP3 browsers because 'strict-dynamic' is present."))
        elif sl in ("http:", "https:", "http://*", "https://*"):
            sev = "high" if script_like else "low"
            f.append(finding("csp", "csp-scheme-source", sev,
                             f"{label} allows any host via scheme source '{s}'",
                             "A bare scheme matches every host on the internet.",
                             "List specific hosts or use nonces + 'strict-dynamic'."))
            pen += 20 if script_like else 3
        elif sl.startswith("http://") or (sl.startswith("http:") and sl != "http:"):
            f.append(finding("csp", "csp-insecure-source", "medium",
                             f"{label} allows plaintext source {s}",
                             "Resources over http:// can be tampered with in transit.",
                             f"Switch {s} to https://."))
            pen += 8
        elif sl == "data:":
            if script_like:
                f.append(finding("csp", "csp-data-script", "high",
                                 f"{label} allows data: URIs",
                                 "<script src=\"data:…\"> lets attackers run arbitrary code.",
                                 f"Remove data: from {directive}."))
                pen += 25
            elif directive in ("object-src", "frame-src", "child-src"):
                f.append(finding("csp", "csp-data-frame", "medium",
                                 f"{label} allows data: URIs",
                                 "data: documents in frames/objects can host phishing or XSS.",
                                 f"Remove data: from {directive}."))
                pen += 8
        elif sl == "blob:" and script_like:
            f.append(finding("csp", "csp-blob-script", "medium",
                             f"{label} allows blob: URIs",
                             "Attacker-controlled blobs could be executed as script.",
                             f"Remove blob: from {directive} unless strictly required."))
            pen += 8
        elif sl == "filesystem:" and script_like:
            f.append(finding("csp", "csp-fs-script", "low",
                             f"{label} allows filesystem: URIs", "", f"Remove filesystem:."))
            pen += 3
        elif script_like and not strict_dyn:
            for bh in _CSP_BYPASS_HOSTS:
                bh_re = "^(https?://)?" + re.escape(bh).replace(r"\*", "[^/]*") + "(/.*)?$"
                if re.match(bh_re, sl):
                    f.append(finding("csp", "csp-bypass-host", "medium",
                                     f"{label} trusts {s}",
                                     "This host serves JSONP endpoints or script libraries "
                                     "(e.g. AngularJS) usable to bypass host allow-lists.",
                                     "Prefer nonce-based CSP with 'strict-dynamic' instead of "
                                     "host allow-lists.", s))
                    pen += 6
                    break
        if sl.startswith("'") and sl.endswith("'") and sl not in _CSP_KEYWORDS \
                and not _src_is_nonce_or_hash(s):
            f.append(finding("csp", "csp-bad-keyword", "low",
                             f"{label}: unrecognised keyword {s}",
                             "Unknown quoted keywords are ignored by browsers — likely a typo."))
            pen += 2
        if sl.startswith("'nonce-"):
            nonce = s[7:-1]
            if len(nonce) < 16:
                f.append(finding("csp", "csp-weak-nonce", "medium",
                                 f"{label}: short nonce ({len(nonce)} chars)",
                                 "Nonces should carry ≥128 bits of randomness and change per "
                                 "response.", "Generate a fresh base64 nonce of ≥ 22 chars "
                                 "per response."))
                pen += 8
    if strict_dyn and not has_nonce_hash and script_like:
        f.append(finding("csp", "csp-strict-dynamic-orphan", "medium",
                         f"{label}: 'strict-dynamic' without nonce/hash",
                         "'strict-dynamic' disables host allow-lists; without a nonce or "
                         "hash no script can load at all — or the policy is misconfigured.",
                         "Add 'nonce-…' to accompany 'strict-dynamic'."))
        pen += 6
    return pen

def analyze_csp_policy(policy: str, report_only: bool = False,
                       source: str = "header") -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
    """Analyze a single CSP string; return findings and a details dict."""
    f: List[Dict[str, str]] = []
    csp = parse_csp(policy)
    pen = 0
    details: Dict[str, Any] = {
        "source": source, "report_only": report_only, "raw": csp.raw,
        "directives": csp.directives, "score": 0,
    }
    if not csp.directives:
        f.append(finding("csp", "csp-empty", "high", "CSP present but empty / unparsable",
                         "No valid directives were found.", "Rebuild the policy from the "
                         "recommended template.", csp.raw[:200]))
        details["score"] = 0
        return f, details

    for d in csp.duplicates:
        f.append(finding("csp", "csp-duplicate", "low", f"Duplicate directive '{d}'",
                         "Only the first occurrence is honoured; later ones are ignored.",
                         f"Merge the '{d}' entries into one directive."))
        pen += 3
    for d in csp.unknown:
        f.append(finding("csp", "csp-unknown", "low", f"Unknown directive '{d}'",
                         "Unrecognised directives are ignored (possible typo).",
                         f"Check the spelling of '{d}'."))
        pen += 2
    for d, why in _CSP_DEPRECATED.items():
        if csp.has(d):
            f.append(finding("csp", "csp-deprecated", "info",
                             f"Deprecated directive '{d}'", why))

    # default-src
    if not csp.has("default-src"):
        f.append(finding("csp", "csp-no-default", "medium", "Missing default-src",
                         "Fetch directives without an explicit value fall back to "
                         "'allow everything'.", "Add default-src 'self' (or 'none') as a "
                         "safe baseline."))
        pen += 12
    # script execution
    via, srcs = csp.effective("script-src")
    if via is None:
        f.append(finding("csp", "csp-no-script", "high", "No script-src / default-src",
                         "Scripts from any origin are allowed — CSP does not mitigate XSS.",
                         "Add script-src 'nonce-{RANDOM}' 'strict-dynamic'."))
        pen += 30
    else:
        pen += _csp_source_issues("script-src", srcs, True, f, via)
    for sub in ("script-src-elem", "script-src-attr"):
        if csp.has(sub):
            pen += _csp_source_issues(sub, csp.directives[sub], True, f, sub)
    # styles
    via, srcs = csp.effective("style-src")
    if via is not None:
        pen += _csp_source_issues("style-src", srcs, False, f, via)
    # object-src
    via, srcs = csp.effective("object-src")
    if via is None:
        f.append(finding("csp", "csp-no-object", "medium", "Missing object-src",
                         "Plugins (<object>/<embed>) are unrestricted and can execute script.",
                         "Add object-src 'none'."))
        pen += 10
    else:
        if [s.lower() for s in srcs] != ["'none'"]:
            sev = "medium" if via == "object-src" else "low"
            f.append(finding("csp", "csp-object-not-none", sev,
                             f"object-src is not 'none' (effective via {via})",
                             "Legacy plugin content is rarely needed and is an XSS vector.",
                             "Set object-src 'none'.", " ".join(srcs)))
            pen += 6 if sev == "medium" else 3
        pen += _csp_source_issues("object-src", srcs, False, f, via)
    # other fetch directives
    for d in ("frame-src", "worker-src", "connect-src", "img-src", "font-src", "media-src"):
        if csp.has(d):
            pen += _csp_source_issues(d, csp.directives[d], d == "worker-src", f, d)
    # navigation / document directives (no fallback to default-src!)
    if not csp.has("base-uri"):
        f.append(finding("csp", "csp-no-base-uri", "medium", "Missing base-uri",
                         "Injected <base href> can re-point relative script URLs to an "
                         "attacker host (does not fall back to default-src).",
                         "Add base-uri 'none' (or 'self')."))
        pen += 8
    elif any(s in ("*", "https:", "http:") for s in csp.directives["base-uri"]):
        f.append(finding("csp", "csp-base-uri-wild", "medium", "base-uri is permissive",
                         "", "Use base-uri 'none' or 'self'."))
        pen += 6
    if not csp.has("frame-ancestors"):
        f.append(finding("csp", "csp-no-frame-ancestors", "low", "Missing frame-ancestors",
                         "Framing is governed only by X-Frame-Options (if any).",
                         "Add frame-ancestors 'none' (or 'self')."))
        pen += 5
    elif report_only:
        f.append(finding("csp", "csp-ro-frame-ancestors", "info",
                         "frame-ancestors in a Report-Only policy is not enforced"))
    if not csp.has("form-action"):
        f.append(finding("csp", "csp-no-form-action", "low", "Missing form-action",
                         "Injected forms may post credentials to foreign hosts "
                         "(does not fall back to default-src).", "Add form-action 'self'."))
        pen += 4
    if source == "meta":
        for d in ("frame-ancestors", "report-uri", "sandbox"):
            if csp.has(d):
                f.append(finding("csp", "csp-meta-ignored", "low",
                                 f"'{d}' is ignored in <meta> CSP",
                                 "Browsers only honour this directive in the HTTP header.",
                                 "Deliver the policy as an HTTP response header."))
                pen += 3
    # reporting
    if not (csp.has("report-uri") or csp.has("report-to")):
        f.append(finding("csp", "csp-no-report", "info", "No CSP violation reporting",
                         "Without report-uri/report-to you will not see violations or attacks.",
                         "Add report-to (with a Reporting-Endpoints header) and report-uri."))
    else:
        for u in csp.directives.get("report-uri", []):
            if u.lower().startswith("http://"):
                f.append(finding("csp", "csp-report-http", "low",
                                 "report-uri uses plaintext http", "", "Use an https endpoint."))
                pen += 2
    if csp.has("require-trusted-types-for"):
        f.append(finding("csp", "csp-trusted-types", "pass", "Trusted Types enforced",
                         "DOM-XSS sinks require typed values — excellent hardening."))
        pen -= 5
    if csp.has("upgrade-insecure-requests"):
        f.append(finding("csp", "csp-upgrade", "pass", "upgrade-insecure-requests set"))
    via, srcs = csp.effective("script-src")
    if via and any(_src_is_nonce_or_hash(s) for s in srcs) and "'unsafe-eval'" not in \
            [s.lower() for s in srcs]:
        f.append(finding("csp", "csp-strict", "pass", "Nonce/hash-based script policy",
                         "This is the modern 'strict CSP' approach recommended by Google."))
        pen -= 5
    score = max(0, min(100, 100 - pen))
    if report_only:
        score = min(score, 40)
    details["score"] = score
    return f, details

def extract_meta_csp(body: str) -> List[str]:
    out: List[str] = []
    for m in re.finditer(r"<meta\b[^>]*>", body or "", re.I):
        tag = m.group(0)
        if re.search(r"http-equiv\s*=\s*[\"']?content-security-policy[\"'\s>]", tag, re.I) and \
                not re.search(r"report-only", tag, re.I):
            c = re.search(r"content\s*=\s*\"([^\"]*)\"|content\s*=\s*'([^']*)'", tag, re.I)
            if c:
                out.append(c.group(1) or c.group(2) or "")
    return out

def analyze_csp(resp: Dict[str, Any]) -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
    """Analyze every CSP delivered by the response (header, report-only, meta)."""
    f: List[Dict[str, str]] = []
    enforced = h_all(resp, "Content-Security-Policy")
    ro       = h_all(resp, "Content-Security-Policy-Report-Only")
    meta     = extract_meta_csp(resp.get("body", ""))
    legacy   = h_all(resp, "X-Content-Security-Policy") + h_all(resp, "X-WebKit-CSP")
    details: Dict[str, Any] = {"policies": [], "score": 0}
    if legacy:
        f.append(finding("csp", "csp-legacy-header", "low",
                         "Legacy X-Content-Security-Policy / X-WebKit-CSP header",
                         "Prefixed CSP headers are obsolete and may conflict with the standard one.",
                         "Remove prefixed headers; use Content-Security-Policy."))
    best = 0
    if enforced:
        if len(enforced) > 1:
            f.append(finding("csp", "csp-multiple", "info",
                             f"{len(enforced)} CSP headers sent",
                             "Multiple policies are all enforced (intersection) — the most "
                             "restrictive wins, which can break pages unexpectedly."))
        for pol in enforced:
            ff, d = analyze_csp_policy(pol, False, "header")
            f.extend(ff); details["policies"].append(d)
            best = max(best, d["score"])
    elif meta:
        f.append(finding("csp", "csp-meta-only", "low", "CSP delivered only via <meta> tag",
                         "Meta CSP cannot set frame-ancestors/report-uri/sandbox and only "
                         "protects content after the tag.",
                         "Send the policy as an HTTP response header."))
        for pol in meta:
            ff, d = analyze_csp_policy(pol, False, "meta")
            f.extend(ff); details["policies"].append(d)
            best = max(best, d["score"] - 10)
    if ro and not enforced:
        f.append(finding("csp", "csp-report-only", "medium",
                         "CSP is Report-Only (not enforced)",
                         "Violations are reported but nothing is blocked.",
                         "Once reports are clean, switch the header to Content-Security-Policy."))
        for pol in ro:
            ff, d = analyze_csp_policy(pol, True, "report-only")
            for x in ff:
                if x["severity"] in ("critical", "high", "medium"):
                    x["severity"] = "low"
                x["title"] = "[report-only] " + x["title"]
            f.extend(ff); details["policies"].append(d)
            best = max(best, d["score"])
    elif ro:
        f.append(finding("csp", "csp-ro-testing", "info",
                         "A Report-Only policy is also being tested alongside the enforced one."))
    if not enforced and not meta and not ro:
        f.append(finding("csp", "csp-missing", "high", "Content-Security-Policy missing",
                         "No CSP: any injected script runs with full page privileges.",
                         "Deploy a CSP — see remediation for a starter policy."))
        best = 0
    details["score"] = max(0, min(100, best))
    return f, details
