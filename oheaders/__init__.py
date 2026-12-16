# OHeaders — HTTP Security Headers Auditor
# Audits a site's HTTP security posture: captures the redirect chain (stdlib
# urllib), then a deep CSP analyzer, HSTS tiers, cookie flags (Secure/HttpOnly/
# SameSite, __Host-/__Secure- prefixes), active CORS probes, clickjacking
# (X-Frame-Options vs frame-ancestors), XCTO, Referrer-/Permissions-Policy,
# COOP/COEP/CORP, cache and info-disclosure checks, plus an HTTP→HTTPS upgrade
# check and TLS certificate reader. Produces an A+…F grade with per-category
# subscores, remediation snippets (CSP/Nginx/Apache/Caddy/IIS/HAProxy), threaded
# batch mode, JSON baseline + diff and TXT/CSV/JSON export. Standard library only.

__version__ = "1.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
