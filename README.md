<h1 align="center">🦉 OHeaders</h1>

<p align="center"><b>HTTP Security Headers Auditor</b><br/>
CSP · HSTS · cookies · CORS · clickjacking · TLS · grade · remediation · batch · baseline · diff</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OHeaders/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit only sites you own or are permitted to assess. The active CORS probes send real requests — use them only against targets you are authorized to test. Unauthorised use is illegal.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · pure Python standard library · no runtime dependencies.

OHeaders audits a site's **HTTP security posture**. It captures the full
**redirect chain** (stdlib `urllib`, custom UA, timeout, TLS-verify toggle),
then runs a deep **CSP** analyzer (directive parser, fallback resolution,
nonce/hash/strict-dynamic awareness, meta-tag discovery, report-only), an
**HSTS** analyzer (max-age tiers, `includeSubDomains`, preload eligibility), a
**cookie** auditor (Secure / HttpOnly / SameSite, `__Host-`/`__Secure-`
prefixes, scope, lifetime), a **CORS** checker with active evil/null **Origin
probes**, **clickjacking** (`X-Frame-Options` vs `frame-ancestors`), and XCTO,
Referrer-Policy, Permissions-Policy, COOP/COEP/CORP, Cache-Control and
info-disclosure checks — plus an **HTTP→HTTPS** upgrade check and a **TLS
certificate** reader. It grades the result **A+…F** with per-category subscores,
generates **remediation** snippets for Nginx / Apache / Caddy / IIS / HAProxy,
runs a threaded **batch** mode, snapshots JSON **baselines** with regression
**diff**, and also analyzes **raw headers** offline.

## 💭 Why I built this

Security headers are the cheapest hardening you can ship and the easiest to get
subtly wrong — a CSP with `default-src *`, an HSTS without `includeSubDomains`,
a cookie missing `SameSite`, a CORS config that reflects `Origin` *with*
credentials. I wanted one stdlib-only tool that reads each header the way a
browser does, actively probes CORS, reads the TLS cert, grades the whole thing,
and hands back the exact server-config snippet to fix it — with a baseline so CI
catches the day someone regresses it.

## ✨ Features

- **Fetch** — full redirect chain, custom UA, timeout, TLS-verify toggle
- **CSP** — directive parser, fallback chain, nonce/hash/strict-dynamic, meta-tag, report-only, JSONP-gadget hosts
- **HSTS** — max-age tiers, `includeSubDomains`, preload-list eligibility
- **Cookies** — Secure / HttpOnly / SameSite, `__Host-`/`__Secure-` prefix rules, scope, lifetime
- **CORS** — active evil/null Origin probes, reflected origin, wildcard + credentials
- **Clickjacking** — `X-Frame-Options` vs CSP `frame-ancestors`
- **More headers** — XCTO, Referrer-Policy, Permissions-Policy, COOP/COEP/CORP, Cache-Control, info-disclosure
- **Transport** — HTTP→HTTPS upgrade, TLS cert (issuer, SAN match, expiry, protocol, cipher)
- **Grade** A+…F with subscores, **remediation** for Nginx/Apache/Caddy/IIS/HAProxy
- Threaded **batch**, JSON **baseline + diff**, offline **raw-header** analysis
- Export: **TXT · CSV · JSON**, interactive menu TUI + full non-interactive CLI

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: nothing else needed
- From source: Python 3.8+, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OHeaders.git
cd OHeaders
pip install .          # installs the `OHeaders` command
# or: python3 -m oheaders
```

## 🚀 Usage

```bash
OHeaders                                       # interactive menu
OHeaders -u https://example.com                # full audit
OHeaders -u example.com -g                     # grade + subscores only
OHeaders -u https://site --csp-only            # deep CSP review
OHeaders -u https://site --fix nginx           # remediation snippet
OHeaders --batch urls.txt --format csv -o out.csv
OHeaders -u https://site --diff base.json --fail-on-regression
OHeaders --raw headers.txt                     # offline (curl -I output)
OHeaders --csp "default-src *; script-src 'unsafe-inline'"
```

## 🗂️ Project layout

A Python package (`oheaders/`): `colour_design_system`, `ui_primitives`,
`identity_constants`, `config`, `finding_model`, `http_fetch`, the analyzer
modules (`module_csp`, `module_hsts`, `module_cookies`, `module_cors`,
`module_clickjacking`, `module_other_headers`, `module_transport`),
`audit_orchestrator`, `module_remediation`, `rendering`, `save_export`,
`module_batch`, `baseline_diff`, `interactive_modules`, `menu`, `cli_mode` and
`entry_point`.

## 📦 Part of OwlSec Toolkit

275+ original security and privacy tools — [owlsec.org](https://owlsec.org).

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU GPL-3.0](LICENSE).
