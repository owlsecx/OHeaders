from __future__ import annotations

import re
import socket
import ssl
import time
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

from .config import CONFIG
from .finding_model import finding
from .http_fetch import _describe_exc, _ssl_context, fetch, host_of

# ═══════════════════════════════════════════════════════════════
# MODULE — TRANSPORT: HTTP→HTTPS REDIRECT & TLS CERTIFICATE
# ═══════════════════════════════════════════════════════════════

_CERT_ABBR = {"commonName": "CN", "organizationName": "O", "countryName": "C",
              "organizationalUnitName": "OU"}

def _cert_name(seq: Any) -> str:
    """Flatten ssl's nested ((('CN','x'),),) structures into a readable string."""
    parts: List[str] = []
    for rdn in seq or ():
        for k, v in rdn:
            if k in _CERT_ABBR:
                parts.append(f"{_CERT_ABBR[k]}={v}")
    return ", ".join(parts)

def _hostname_matches(host: str, pattern: str) -> bool:
    host = host.lower().rstrip("."); pattern = pattern.lower().rstrip(".")
    if pattern.startswith("*."):
        suffix = pattern[1:]
        return host.endswith(suffix) and host.count(".") == pattern.count(".")
    return host == pattern

def tls_inspect(host: str, port: int = 443, timeout: Optional[float] = None) -> Dict[str, Any]:
    """Connect with TLS and return certificate / protocol facts. Never raises."""
    timeout = float(timeout if timeout is not None else CONFIG["timeout"])
    out: Dict[str, Any] = {"host": host, "port": port, "ok": False, "verified": False,
                           "error": "", "protocol": "", "cipher": "", "bits": 0,
                           "subject": "", "issuer": "", "san": [], "not_before": "",
                           "not_after": "", "days_left": None, "hostname_match": None,
                           "self_signed": None}
    def _connect(ctx: ssl.SSLContext) -> Tuple[Any, str, Tuple[Any, ...]]:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as s:
                return s.getpeercert(), s.version() or "", s.cipher() or ("", "", 0)
    try:
        cert, proto, ciph = _connect(_ssl_context(True))
        out["verified"] = True
    except ssl.SSLCertVerificationError as e:
        out["error"] = f"certificate not trusted: {getattr(e, 'verify_message', e)}"
        try:
            cert, proto, ciph = _connect(_ssl_context(False))
            cert = {}                       # unverified: dict form unavailable
        except Exception as e2:  # noqa: BLE001
            out["error"] += f"; {_describe_exc(e2)}"
            return out
    except Exception as e:  # noqa: BLE001
        out["error"] = _describe_exc(e)
        return out
    out["ok"] = True
    out["protocol"] = proto
    out["cipher"] = ciph[0] if ciph else ""
    out["bits"] = ciph[2] if ciph and len(ciph) > 2 and ciph[2] else 0
    if cert:
        out["subject"] = _cert_name(cert.get("subject"))
        out["issuer"]  = _cert_name(cert.get("issuer"))
        out["self_signed"] = cert.get("subject") == cert.get("issuer")
        out["san"] = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
        out["not_before"] = cert.get("notBefore", "")
        out["not_after"]  = cert.get("notAfter", "")
        try:
            exp = ssl.cert_time_to_seconds(out["not_after"])
            out["days_left"] = int((exp - time.time()) // 86400)
        except (ValueError, TypeError):
            pass
        out["hostname_match"] = any(_hostname_matches(host, p) for p in out["san"]) if out["san"] else None
    return out

def check_http_upgrade(url: str) -> Dict[str, Any]:
    """Request the http:// variant and report how (and if) it upgrades to HTTPS."""
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname or ""
    http_url = f"http://{host}{':' + str(parts.port) if parts.port and parts.port != 443 else ''}{parts.path or '/'}"
    r = fetch(http_url, "GET", follow=True, body_limit=0)
    res: Dict[str, Any] = {"http_url": http_url, "error": r["error"], "chain": r["chain"],
                           "final_url": r["final_url"], "status": r["status"],
                           "upgrades": False, "first_hop_https": False, "first_code": None,
                           "same_host_first": False}
    if r["chain"]:
        first = r["chain"][0]
        res["first_code"] = first["status"]
        loc = first["location"]
        res["first_hop_https"] = loc.lower().startswith("https://")
        res["same_host_first"] = host_of(loc) == host
    res["upgrades"] = r["final_url"].lower().startswith("https://")
    return res

def analyze_transport(resp: Dict[str, Any], do_tls: bool = True,
                      do_http: bool = True) -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
    f: List[Dict[str, str]] = []
    final = resp.get("final_url", "")
    sp = urllib.parse.urlsplit(final) if final.startswith("http") else None
    details: Dict[str, Any] = {"tls": None, "upgrade": None, "score": 0}
    score = 100
    if sp is None:
        return f, details
    is_https = sp.scheme == "https"
    host = sp.hostname or ""
    if not is_https:
        f.append(finding("transport", "plain-http", "critical", "Site is served over plain HTTP",
                         "All traffic, cookies and credentials are readable and modifiable "
                         "on the network.", "Obtain a certificate (e.g. Let's Encrypt) and "
                         "redirect all HTTP to HTTPS with 301."))
        score = 0
    # redirect chain hygiene
    for hop in resp.get("chain", []):
        if hop["url"].lower().startswith("https://") and hop["location"].lower().startswith("http://"):
            f.append(finding("transport", "https-downgrade", "high",
                             "Redirect downgrades HTTPS → HTTP",
                             f"{hop['url']} → {hop['location']}", "Never redirect to http://."))
            score -= 35
    if do_http and is_https:
        up = check_http_upgrade(final)
        details["upgrade"] = up
        if up["error"] and not up["chain"]:
            f.append(finding("transport", "http-closed", "info",
                             "Port 80 not reachable", f"{up['error']} — acceptable if HTTPS-only "
                             "and HSTS-preloaded."))
        elif not up["upgrades"]:
            f.append(finding("transport", "http-no-redirect", "high",
                             "HTTP does not redirect to HTTPS",
                             f"{up['http_url']} is served over plaintext (status {up['status']}).",
                             "return 301 https://$host$request_uri;"))
            score -= 35
        else:
            if not up["first_hop_https"]:
                f.append(finding("transport", "http-indirect", "low",
                                 "First HTTP redirect does not go to HTTPS",
                                 "Intermediate plaintext hops weaken HSTS bootstrapping.",
                                 "Redirect http:// straight to https:// on the same host."))
                score -= 8
            elif not up["same_host_first"]:
                f.append(finding("transport", "http-cross-host", "info",
                                 "HTTP redirects to HTTPS on a different host first",
                                 "HSTS preload requires the first redirect to stay on the same host."))
            if up["first_code"] in (302, 303, 307):
                f.append(finding("transport", "http-temp-redirect", "low",
                                 f"HTTP→HTTPS uses temporary redirect ({up['first_code']})",
                                 "Temporary redirects aren't cached; prefer permanent.",
                                 "Use 301 or 308."))
                score -= 4
            else:
                f.append(finding("transport", "http-redirect-ok", "pass",
                                 f"HTTP redirects to HTTPS ({up['first_code']})"))
    if do_tls and is_https:
        t = tls_inspect(host, sp.port or 443)
        details["tls"] = t
        if not t["ok"]:
            f.append(finding("transport", "tls-fail", "critical", "TLS handshake failed",
                             t["error"], "Fix the server's TLS configuration."))
            score = 0
        else:
            if not t["verified"]:
                f.append(finding("transport", "tls-untrusted", "critical",
                                 "Certificate is not trusted", t["error"],
                                 "Install a certificate from a public CA with the full chain."))
                score -= 60
            else:
                f.append(finding("transport", "tls-trusted", "pass",
                                 f"Trusted certificate — issuer {t['issuer'] or '?'}"))
            proto = t["protocol"]
            if proto in ("SSLv3", "TLSv1", "TLSv1.1"):
                f.append(finding("transport", "tls-old", "high", f"Negotiated obsolete {proto}",
                                 "TLS < 1.2 is deprecated (RFC 8996).",
                                 "ssl_protocols TLSv1.2 TLSv1.3;"))
                score -= 30
            elif proto == "TLSv1.2":
                f.append(finding("transport", "tls12", "info", "Negotiated TLSv1.2",
                                 "Fine, but enable TLSv1.3 for speed and forward secrecy."))
            elif proto:
                f.append(finding("transport", "tls13", "pass", f"Negotiated {proto}"))
            if t["cipher"] and re.search(r"(RC4|3DES|DES-CBC|NULL|EXPORT|MD5)", t["cipher"]):
                f.append(finding("transport", "tls-weak-cipher", "high", f"Weak cipher {t['cipher']}",
                                 "", "Restrict to AEAD ciphers (AES-GCM / CHACHA20)."))
                score -= 25
            elif t["cipher"] and "CBC" in t["cipher"].upper() and "TLS_" not in t["cipher"]:
                f.append(finding("transport", "tls-cbc", "low", f"CBC cipher negotiated ({t['cipher']})",
                                 "", "Prefer AEAD ciphers."))
                score -= 4
            dl = t["days_left"]
            if dl is not None:
                if dl < 0:
                    f.append(finding("transport", "cert-expired", "critical",
                                     f"Certificate expired {-dl} day(s) ago", "", "Renew now."))
                    score -= 60
                elif dl < 14:
                    f.append(finding("transport", "cert-expiring", "high",
                                     f"Certificate expires in {dl} day(s)", t["not_after"],
                                     "Renew immediately and automate renewal."))
                    score -= 20
                elif dl < 30:
                    f.append(finding("transport", "cert-soon", "medium",
                                     f"Certificate expires in {dl} day(s)", t["not_after"],
                                     "Schedule renewal / verify ACME automation."))
                    score -= 8
                else:
                    f.append(finding("transport", "cert-valid", "pass",
                                     f"Certificate valid for {dl} more day(s)"))
            if t["hostname_match"] is False:
                f.append(finding("transport", "cert-mismatch", "high",
                                 "Certificate SAN does not cover hostname",
                                 f"SANs: {', '.join(t['san'][:6])}", "Reissue with the correct SAN."))
                score -= 30
            if t["self_signed"]:
                f.append(finding("transport", "cert-self", "high", "Self-signed certificate", "",
                                 "Use a publicly trusted CA."))
                score -= 20
    details["score"] = max(0, min(100, score))
    return f, details
