# 🦉 OHeaders

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0c10?style=flat-square"/>
  <img src="https://img.shields.io/badge/Category-OWeb-blue?style=flat-square"/>
  <img src="https://img.shields.io/badge/License-Source_by_2027-red?style=flat-square"/>
  <img src="https://img.shields.io/badge/Part%20of-OwlSec%20Toolkit-7b5ea7?style=flat-square"/>
  <img src="https://img.shields.io/badge/Version-1.0.0-cyan?style=flat-square"/>
</p>

> **OHeaders** — Security Headers Auditor

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

---

## 📌 Overview

OHeaders — Security Headers Auditor. It provides single URL audit with full redirect-chain capture (stdlib urllib, custom UA, timeout, TLS verify toggle). Findings and exports support authorised defensive assessments within the OwlSec Toolkit.

---

## ✨ Features

- Single URL audit with full redirect-chain capture (stdlib urllib, custom UA, timeout, TLS verify toggle)
- Deep CSP analyzer — directive parser, fallback resolution, nonce/hash/strict-dynamic awareness, meta-tag CSP discovery, report-only detection, score
- HSTS analyzer — max-age tiers, includeSubDomains, preload-list eligibility check
- Cookie auditor — Secure / HttpOnly / SameSite, __Host- / __Secure- prefix rules, scope, lifetime
- CORS checker — active Origin probes (evil / null), reflected origin, wildcard + credentials detection
- Clickjacking — X-Frame-Options vs frame-ancestors

---

## ⚙️ Requirements

- **Linux**
- **No Python installation needed** — runs as a standalone executable

---

## 🚀 Usage

```bash
./OHeaders                                     # interactive menu
./OHeaders --json -o report.json
./OHeaders --url https://example.com
./OHeaders --help
```

---

## 📦 Part of OwlSec Toolkit

This tool is part of the **OwlSec** suite — a collection of 275+ security and privacy tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Owlsec LLC. All rights reserved — source will be published by 1 January 2027.

*Tools are distributed as pre-built executables until their source is published, by 1 January 2027 at the latest.*

---

## 🔍 Verification & Transparency

This tool is a pre-built executable until its source is published. These files let you see exactly what is inside it,
without the source:

- [`SBOM.cdx.json`](SBOM.cdx.json) — CycloneDX inventory: SHA-256 of this
  binary, bundled CPython version, and every bundled library with its exact
  version and license. Feed it to Grype, Trivy or Dependency-Track to audit
  our dependencies for CVEs yourself.
- [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md) — the full license text
  of every third-party component, extracted from this binary.

**No telemetry, no analytics, no licence check-in.** This tool does not phone
home. Verify that claim yourself:

```bash
sudo strace -f -e trace=network ./OHeaders --help   # watch every network call
firejail --net=none ./OHeaders --help               # deny the network entirely
```

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)
