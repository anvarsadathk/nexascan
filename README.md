<h1 align="center">🛰️ nexascan</h1>

<p align="center">
  <b>Master web recon & OWASP Top 10 scanner.</b><br>
  One target in → a consolidated, severity-ranked, OWASP-mapped report out (console · JSON · HTML).
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.8%2B-blue">
  <img src="https://img.shields.io/badge/license-MIT-green">
  <img src="https://img.shields.io/badge/core-stdlib--only-brightgreen">
  <img src="https://img.shields.io/badge/scope-enforced-red">
  <img src="https://img.shields.io/badge/OWASP-Top%2010-orange">
  <img src="https://img.shields.io/badge/version-2.0.0-blueviolet">
</p>

---

Bug hunters and pentesters lose hours stitching together subdomain tools, port scanners, header checkers and secret finders, then hand-sort the noise and risk straying out of scope. **`nexascan` runs the whole first-pass web recon sweep in one command, refuses to touch any host outside your scope, and gives you one report ranked by severity and mapped to OWASP Top 10 (2021).** It's also the orchestrator that ties the [NexaSEC Recon toolkit](https://github.com/anvarsadathk/nexasec-recon) together.

- **Passive + active in one pass:** Certificate Transparency subdomains, DNS and zone-transfer (AXFR) exposure, subdomain takeover candidates, exposed database and admin services.
- **Web checks that matter:** TLS/SSL audit, security headers, cookie flags, dangerous HTTP methods, exposed `.git` / `.env` / backups / Swagger / Actuator, CORS misconfigurations, secrets in JavaScript.
- **Injection leads:** reflected-parameter (XSS candidate) analysis, error-based SQLi detection, open redirects.
- **Scope enforced on every host:** each module checks every host against `--scope` and aborts anything out of scope. Active checks require an explicit `--yes-authorized`.
- **Reports you can hand over:** console summary, JSON for automation, dark-themed HTML for sharing, all severity-ranked and OWASP-tagged.
- **Authenticated, threaded, CI-ready (v2.0):** `--cookie` / `--header` scans, `--threads` and `--rate-limit`, SARIF + Markdown output, `--fail-on` exit codes.
- **Stdlib-only core:** Python 3.8+, nothing to install for the main scan.

> **Detection, not exploitation.** nexascan surfaces findings and candidate issues. It never weaponizes, exploits, or persists anything.

<p align="center">
  <img src="docs/demo.gif" alt="nexascan scanning a local intentionally-vulnerable lab server" width="800">
  <br><sub>Real run against a local intentionally-vulnerable lab server (<a href="docs/lab">docs/lab</a>).</sub>
</p>

## 🆕 What's new in v2.0

- **Authenticated scans:** `--cookie` / `--header` (repeatable). Credentials are attached **only to in-scope hosts**, are never sent to third-party passive sources, and never appear in any report. A with/without-credentials diff flags private-looking endpoints that return the same content to everyone (A01).
- **Scope-safe redirects:** every request goes through one choke point. Redirects are followed **only while the next hop stays in scope**; an out-of-scope hop is refused and counted. Covered by `tests/`.
- **Faster:** per-host and per-URL modules run concurrently (`--threads`), with a global `--rate-limit` so a scan can be fast *and* polite. `--all-hosts` runs the per-host checks on discovered live subdomains.
- **6 new checks:** GraphQL introspection, path traversal, SSRF-parameter leads, JWT analysis (`alg=none`, no expiry), `robots.txt` / `security.txt`, auth-enforcement diff. Plus automatic link discovery from the landing page (`--no-crawl` to disable).
- **CI + reporting:** `--sarif` (GitHub code scanning), `--markdown`, `--fail-on <severity>` exit code, `--version`.
- **Fixes:** IP/localhost targets skip CT/DNS recon instead of querying garbage domains; takeover findings are now OWASP-tagged; every `Set-Cookie` is audited, not just the first.

## 🔎 What it checks

Every finding is tagged with its **OWASP Top 10 (2021)** category.

| Module | Finds | OWASP | Active? |
|--------|-------|-------|---------|
| Subdomains | hosts via Certificate Transparency logs | — | passive |
| DNS + AXFR | records; **zone-transfer** exposure (CRITICAL) | A05 | mixed |
| Takeover | dangling subdomains on unclaimed services | A05 | active |
| Ports | exposed DB/admin services (MySQL, Redis, Docker API, Kibana…) | A05 | active |
| TLS / SSL | expired/expiring certs, weak protocol, no HTTPS redirect | A02 | active |
| Security headers | missing HSTS / CSP / X-Frame-Options, tech disclosure | A05/A06 | active |
| Cookies | missing HttpOnly / Secure / SameSite flags | A05 | active |
| HTTP methods | dangerous verbs enabled (PUT, DELETE, TRACE…) | A05 | active |
| Sensitive files | exposed `.git`, `.env`, backups, dumps, swagger, actuator | A05 | active |
| CORS | origin reflection, `*`+credentials (CRITICAL) | A05 | active |
| JS secrets | AWS/GCP/Slack/GitHub/Stripe keys, private keys in scripts | A02 | active |
| Reflected params | XSS candidate points (which chars survive raw) | A03 | active |
| SQL injection | error-based detection across every parameter | A03 | active |
| Open redirect | unvalidated `url`/`next`/`redirect` params | A01 | active |
| Path traversal | file-like params returning an OS-file signature (read-only check) | A01 | active |
| Auth diff | private-looking paths identical with and without credentials (`--cookie`/`--header`) | A01 | active |
| GraphQL | introspection enabled, IDE exposed | A05 | active |
| JWT | `alg=none`, missing `exp` in tokens seen in responses and cookies | A02/A07 | passive |
| SSRF leads | params that look like server-side fetches (name-based, no internal payloads) | A10 | passive |
| robots / security.txt | sensitive paths in `robots.txt`, missing disclosure contact | A05 | active |

### OWASP Top 10 (2021) coverage

| | Category | Covered by |
|---|----------|-----------|
| **A01** | Broken Access Control | open redirect |
| **A02** | Cryptographic Failures | TLS/SSL audit, leaked secrets |
| **A03** | Injection | SQLi (error-based), reflected XSS |
| **A05** | Security Misconfiguration | headers, cookies, methods, CORS, sensitive files, AXFR, GraphQL introspection, robots.txt |
| **A06** | Vulnerable Components | tech/version disclosure |
| **A07** | Identification & Auth Failures *(leads)* | JWT `alg=none` / no expiry |
| **A10** | Server-Side Request Forgery *(leads)* | SSRF-parameter names |

A04, A08 and A09 need manual review, and A07/A10 are covered only as leads (nexascan never replays tokens or sends internal-address payloads). nexascan flags the evidence a human then confirms.

## ⚡ Install

```bash
git clone https://github.com/anvarsadathk/nexascan.git
cd nexascan
pip install -r requirements.txt   # optional: DNS + AXFR
python3 nexascan.py --help
```

## 🚀 Usage

```bash
# Full scan of a domain (scope defaults to its registrable domain)
python3 nexascan.py example.com --yes-authorized

# Tighten scope, add zone-transfer attempt, feed param URLs, name the report
python3 nexascan.py https://app.example.com/ \
    --scope example.com,api.example.com \
    --axfr --urls wayback-urls.txt \
    -o acme-report --yes-authorized
```

```bash
# Authenticated scan (credentials go to in-scope hosts only), throttled to 10 req/s
python3 nexascan.py https://app.example.com/ --scope example.com \
    --cookie "session=..." --header "Authorization: Bearer ..." \
    --threads 20 --rate-limit 10 --yes-authorized

# CI: fail the build on HIGH+, upload SARIF to GitHub code scanning
python3 nexascan.py https://staging.example.com/ --scope example.com \
    --sarif --markdown --fail-on high -o scan --yes-authorized

# Also run per-host checks on discovered live subdomains
python3 nexascan.py example.com --all-hosts --max-hosts 25 --yes-authorized
```

Outputs `acme-report.json` (automation) and `acme-report.html` (shareable, dark-themed); add `--sarif` / `--markdown` for `.sarif` / `.md`.

<details><summary><b>All options</b></summary>

| Flag | Purpose |
|---|---|
| `--scope a.com,b.com` | in-scope host suffixes (default: target's registrable domain / the IP itself) |
| `--cookie`, `--header 'Name: value'` | credentials for authenticated scans (in-scope hosts only) |
| `--threads N`, `--rate-limit RPS` | concurrency and global request rate |
| `--urls file`, `--no-crawl` | extra URLs for parameter/auth checks; disable landing-page link discovery |
| `--axfr`, `--no-ports`, `--no-subdomains` | DNS zone transfer attempt; skip port scan; skip CT/DNS/takeover recon |
| `--all-hosts`, `--max-hosts N` | per-host checks on discovered live subdomains |
| `-o name`, `--sarif`, `--markdown` | report basename and extra formats |
| `--fail-on critical\|high\|medium\|low` | exit 1 if a finding at/above that severity exists |
| `-q`, `--version`, `--yes-authorized` | quiet; version; required confirmation for active checks |

</details>

Run the scope-safety tests with `python3 -m unittest discover -s tests -v`.

> nexascan runs **active** checks — it requires `--yes-authorized`. Every module validates each host against `--scope` and **hard-aborts anything out of scope**; scope safety is in the code, not a disclaimer.

## 📋 Example output

```
=== nexascan findings (14) ===
[CRITICAL] A05 cors            app.example.com/  — arbitrary origin reflected WITH credentials
[HIGH]     A05 sensitive-file  app.example.com/.env  — exposed sensitive file (.env)
[HIGH]     A02 leaked-secret   app.example.com/static/main.js — AWS Access Key: AKIA...
[HIGH]     A03 sqli            /search?id=..  — param 'id' triggers SQL error
[MEDIUM]   A01 open-redirect   /go?next=..  — param 'next' redirects to attacker-controlled URL
[MEDIUM]   A05 missing-header  app.example.com/ — CSP missing
Summary: CRITICAL=1, HIGH=3, MEDIUM=4, LOW=3, INFO=3  (9.2s)
OWASP: A01, A02, A03, A05, A06
```

## ⚠️ Responsible use

For **authorized security testing only** — assets you own or have explicit written permission to assess. Unauthorized scanning is illegal in most jurisdictions. You are responsible for staying in scope and within the law. Report findings through the proper disclosure or bug-bounty channel.

## 👤 Author

**Anvar Sadath K.** — Founder & Director, [NexaSEC Cyber Solution LLP](https://nexasec.in).
VAPT · OSINT · Red Team · API & Web3 Security.

## License
MIT — see [LICENSE](LICENSE). Use responsibly.
