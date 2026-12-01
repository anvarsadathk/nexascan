#!/usr/bin/env python3
"""
nexascan - master web reconnaissance & bug-finding scanner.

One target in, a consolidated severity-ranked report out. nexascan chains
passive recon and active web checks into a single pass, enforces scope on
every host it touches, and writes console + JSON + HTML reports.

Modules: subdomains (CT logs) · DNS + AXFR · subdomain takeover ·
port scan · security headers · CORS · JS secrets/endpoints · reflected
parameters · SQLi · open redirect · TLS · cookies · HTTP methods ·
GraphQL introspection · SSRF / path-traversal leads · JWT · robots/security.txt ·
auth-enforcement diff.

v2.0: threaded + rate-limited scanning, authenticated scans (--cookie /
--header, sent only to in-scope hosts), SARIF + Markdown output, CI exit
codes (--fail-on). Redirects are only followed while they stay in scope.

It is a DETECTION tool: it surfaces findings and candidate issues. It does
not exploit, weaponize, or persist anything.

Author: Anvar Sadath K. — NexaSEC  |  License: MIT
Authorized testing only. Every active module hard-aborts out of scope.
"""
import argparse
import asyncio
import base64
import concurrent.futures as cf
import html
import json
import re
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

try:
    import dns.resolver, dns.query, dns.zone
    HAVE_DNS = True
except ImportError:
    HAVE_DNS = False

VERSION = "2.0.0"
UA = f"nexascan/{VERSION}"
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

# OWASP Top 10 (2021) category names
OWASP_NAMES = {
    "A01": "A01 Broken Access Control",
    "A02": "A02 Cryptographic Failures",
    "A03": "A03 Injection",
    "A04": "A04 Insecure Design",
    "A05": "A05 Security Misconfiguration",
    "A06": "A06 Vulnerable & Outdated Components",
    "A07": "A07 Identification & Auth Failures",
    "A08": "A08 Software & Data Integrity Failures",
    "A09": "A09 Logging & Monitoring Failures",
    "A10": "A10 Server-Side Request Forgery",
    "-":   "Recon / Informational",
}

# finding type -> OWASP category
OWASP_MAP = {
    "cors": "A05", "missing-header": "A05", "insecure-cookie": "A05",
    "http-method": "A05", "dir-listing": "A05", "sensitive-file": "A05",
    "zone-transfer": "A05", "exposed-service": "A05", "takeover": "A05",
    "leaked-secret": "A02", "tls": "A02",
    "reflected-param": "A03", "sqli": "A03",
    "open-redirect": "A01",
    "tech-disclosure": "A06",
    "login-exposed": "A07",
    "missing-sri": "A08",
    # v1 fix: this type was emitted as "subdomain-takeover" but mapped as "takeover"
    "subdomain-takeover": "A05",
    # v2.0 additions
    "graphql-introspection": "A05", "graphql-ide": "A05",
    "robots-disclosure": "A05",
    "ssrf-lead": "A10",
    "path-traversal": "A01", "auth-not-enforced": "A01",
    "jwt-alg-none": "A02", "jwt-no-expiry": "A07", "jwt-found": "A07",
}


def owasp_for(ftype):
    return OWASP_MAP.get(ftype, "-")

BANNER = r"""
  _ __   _____  ____ _ ___  ___ __ _ _ __
 | '_ \ / _ \ \/ / _` / __|/ __/ _` | '_ \
 | | | |  __/>  < (_| \__ \ (_| (_| | | | |
 |_| |_|\___/_/\_\__,_|___/\___\__,_|_| |_|
   master web recon & OWASP Top 10 scanner  v%s
""" % VERSION


# --------------------------------------------------------------------------- #
#  Scope enforcement (non-negotiable)
# --------------------------------------------------------------------------- #
class Scope:
    def __init__(self, suffixes):
        self.suffixes = [s.strip().lstrip("*.").lower() for s in suffixes if s.strip()]

    def allows(self, host: str) -> bool:
        host = (host or "").lower().strip().rstrip(".")
        if not host:
            return False
        return any(host == s or host.endswith("." + s) for s in self.suffixes)

    def require(self, host: str):
        if not self.allows(host):
            raise OutOfScope(host)


class OutOfScope(Exception):
    pass


def registrable(host: str) -> str:
    host = host.split("//")[-1].split("/")[0].split(":")[0]
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


# --------------------------------------------------------------------------- #
#  HTTP helpers
# --------------------------------------------------------------------------- #
def _ctx():
    c = ssl.create_default_context()
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE
    return c


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # don't follow — surface the 3xx + Location to the caller


# opener carries the TLS context (OpenerDirector.open() takes no context= kwarg)
_NOREDIR_OPENER = urllib.request.build_opener(
    _NoRedirect, urllib.request.HTTPSHandler(context=_ctx()))


class Config:
    """Process-wide scan settings. Set once in main(); read by every request."""
    scope = None          # Scope: every non-passive request is checked against it
    threads = 15          # worker count for module-internal thread pools
    rate = 0.0            # max requests/sec across ALL threads (0 = unlimited)
    auth_headers = {}     # credentials; attached ONLY to in-scope hosts
    blocked = 0           # out-of-scope redirect hops refused


CFG = Config()
_rate_lock = threading.Lock()
_next_slot = [0.0]
MAX_REDIRECTS = 5


def _throttle():
    if CFG.rate <= 0:
        return
    with _rate_lock:
        now = time.monotonic()
        wait = _next_slot[0] - now
        _next_slot[0] = max(now, _next_slot[0]) + 1.0 / CFG.rate
    if wait > 0:
        time.sleep(wait)


def _hdrs(msg):
    """Header dict that keeps repeated headers (e.g. Set-Cookie) joined by \\n."""
    out = {}
    if msg is None:
        return out
    for k, v in msg.items():
        out[k] = out[k] + "\n" + v if k in out else v
    return out


def http_request(url, method="GET", data=None, headers=None, timeout=12,
                 allow_redirects=True, passive=False, use_auth=True):
    """The single choke point for every HTTP request nexascan makes.

    * active requests (default) must target an in-scope host, else OutOfScope
    * redirects are followed manually, and ONLY while the next hop is in scope
    * auth headers/cookies are attached ONLY to in-scope hosts, never to
      third-party passive sources (CT logs)
    * only http/https URLs are ever requested
    * a global --rate-limit is applied across all threads
    """
    hops = 0
    while True:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return None, {}, ""
        if not passive and CFG.scope is not None:
            CFG.scope.require(parsed.hostname or "")
        h = {"User-Agent": UA}
        if use_auth and not passive and CFG.auth_headers:
            h.update(CFG.auth_headers)
        if headers:
            h.update(headers)
        _throttle()
        req = urllib.request.Request(url, data=data, headers=h, method=method)
        try:
            with _NOREDIR_OPENER.open(req, timeout=timeout) as r:
                status, hdrs = r.status, _hdrs(r.headers)
                body = r.read(200000).decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            # 3xx (we never auto-follow) and 4xx/5xx land here; headers carry Location
            try:
                body = e.read(200000).decode("utf-8", "replace")
            except Exception:
                body = ""
            status, hdrs = e.code, _hdrs(getattr(e, "headers", None))
        except Exception:
            return None, {}, ""
        if allow_redirects and status in (301, 302, 303, 307, 308) and hops < MAX_REDIRECTS:
            loc = {k.lower(): v for k, v in hdrs.items()}.get("location")
            if loc:
                nxt = urllib.parse.urljoin(url, loc)
                nhost = urllib.parse.urlparse(nxt).hostname or ""
                if passive or CFG.scope is None or CFG.scope.allows(nhost):
                    url, hops = nxt, hops + 1
                    if status == 303 or (status in (301, 302) and method == "POST"):
                        method, data = "GET", None
                    continue
                CFG.blocked += 1   # out-of-scope hop: hand back the 3xx, do not follow
        return status, hdrs, body


def http_get(url, timeout=12, headers=None, allow_redirects=True,
             passive=False, use_auth=True):
    return http_request(url, "GET", None, headers, timeout, allow_redirects,
                        passive, use_auth)


# --------------------------------------------------------------------------- #
#  Modules — each returns a list of finding dicts
# --------------------------------------------------------------------------- #
def _add_sub(name, domain, subs):
    name = name.strip().lstrip("*.").lower()
    if name.endswith(domain) and re.match(r"^[a-z0-9.\-]+$", name):
        subs.add(name)


def mod_subdomains(domain, scope, log):
    """Passive CT-log enumeration. crt.sh is flaky under load, so we retry
    with a browser-like UA and fall back to certspotter."""
    browser_ua = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/120.0 Safari/537.36")
    subs = set()

    # --- source 1: crt.sh, with retries ---
    crt = f"https://crt.sh/?q=%25.{urllib.parse.quote(domain)}&output=json"
    for attempt in range(1, 4):
        log("subdomains", f"crt.sh attempt {attempt}/3")
        status, _, body = http_get(crt, timeout=40, headers={"User-Agent": browser_ua},
                                   passive=True)
        body = (body or "").strip()
        if not body:
            time.sleep(2 * attempt)
            continue
        try:
            data = json.loads(body)
        except json.JSONDecodeError:
            # crt.sh sometimes streams newline-delimited objects or an HTML error
            if body.lstrip().startswith("<"):
                time.sleep(2 * attempt)
                continue
            data = []
            for line in body.splitlines():
                line = line.strip().rstrip(",")
                if line.startswith("{"):
                    try:
                        data.append(json.loads(line))
                    except Exception:
                        pass
        for entry in data:
            for name in str(entry.get("name_value", "")).splitlines():
                _add_sub(name, domain, subs)
        if subs:
            break
        time.sleep(2 * attempt)

    # --- source 2: certspotter fallback ---
    if not subs:
        log("subdomains", "crt.sh empty — trying certspotter")
        cs = (f"https://api.certspotter.com/v1/issuances?domain={urllib.parse.quote(domain)}"
              "&include_subdomains=true&expand=dns_names")
        _, _, body = http_get(cs, timeout=30, headers={"User-Agent": browser_ua},
                              passive=True)
        try:
            for entry in json.loads(body or "[]"):
                for name in entry.get("dns_names", []):
                    _add_sub(name, domain, subs)
        except Exception as e:
            log("subdomains", f"certspotter error: {e}")

    subs = sorted(s for s in subs if scope.allows(s))
    if not subs:
        log("subdomains", "0 found (CT sources rate-limited or no certs) — continuing")
    else:
        log("subdomains", f"{len(subs)} in-scope subdomains")
    return subs, [{"severity": "INFO", "type": "subdomain", "target": s,
                   "detail": "discovered via CT logs"} for s in subs]


def resolve(host):
    try:
        return host, socket.gethostbyname(host)
    except Exception:
        return host, None


def mod_dns(domain, scope, do_axfr, log):
    findings = []
    if not HAVE_DNS:
        log("dns", "dnspython not installed — skipping (pip install dnspython)")
        return findings
    log("dns", "enumerating records")
    resolver = dns.resolver.Resolver()
    ns_hosts = []
    for rt in ["A", "MX", "TXT", "NS", "SOA", "CAA"]:
        try:
            for a in resolver.resolve(domain, rt, lifetime=5):
                val = a.to_text()
                if rt == "NS":
                    ns_hosts.append(val.split()[0].rstrip("."))
                findings.append({"severity": "INFO", "type": f"dns-{rt}",
                                 "target": domain, "detail": val})
        except Exception:
            pass
    if do_axfr:
        for ns in ns_hosts:
            try:
                ip = socket.gethostbyname(ns)
                zone = dns.zone.from_xfr(dns.query.xfr(ip, domain, lifetime=8))
                names = [str(n) for n in zone.nodes.keys()]
                findings.append({"severity": "CRITICAL", "type": "zone-transfer",
                                 "target": ns,
                                 "detail": f"AXFR allowed — {len(names)} records exposed"})
                log("dns", f"AXFR allowed on {ns} (CRITICAL)")
            except Exception:
                pass
    return findings


TAKEOVER_FP = {
    "github.io": "There isn't a GitHub Pages site here.",
    "herokuapp.com": "No such app",
    "amazonaws.com": "NoSuchBucket",
    "cloudfront.net": "ERROR: The request could not be satisfied",
    "wpengine.com": "The site you were looking for couldn't be found",
    "surge.sh": "project not found",
    "shopify.com": "Sorry, this shop is currently unavailable",
    "azurewebsites.net": "404 Web Site not found",
    "fastly.net": "Fastly error: unknown domain",
}


def mod_takeover(hosts, scope, log):
    findings = []
    log("takeover", f"checking {len(hosts)} hosts")

    def check(host):
        for scheme in ("https", "http"):
            status, _, body = http_get(f"{scheme}://{host}", timeout=8)
            if body:
                for svc, sig in TAKEOVER_FP.items():
                    if sig.lower() in body.lower():
                        return {"severity": "HIGH", "type": "subdomain-takeover",
                                "target": host,
                                "detail": f"unclaimed {svc} fingerprint matched"}
                break
        return None

    with cf.ThreadPoolExecutor(max_workers=CFG.threads) as ex:
        for res in ex.map(check, hosts):
            if res:
                findings.append(res)
                log("takeover", f"{res['target']} — {res['detail']} (HIGH)")
    return findings


def mod_ports(host, scope, log):
    scope.require(host)
    ports = [21, 22, 25, 53, 80, 110, 143, 443, 445, 587, 993, 995, 1433, 1521,
             2049, 2375, 3000, 3306, 3389, 5000, 5432, 5601, 5672, 5900, 6379,
             6443, 8000, 8080, 8081, 8443, 8888, 9000, 9200, 9300, 11211, 27017]
    try:
        ip = socket.gethostbyname(host)
    except Exception:
        return []
    log("ports", f"scanning {len(ports)} ports on {host}")
    risky = {3306: "MySQL", 5432: "Postgres", 6379: "Redis", 27017: "MongoDB",
             9200: "Elasticsearch", 11211: "Memcached", 2375: "Docker API",
             3389: "RDP", 445: "SMB", 5601: "Kibana"}

    async def scan():
        open_ports = []
        sem = asyncio.Semaphore(200)

        async def one(p):
            async with sem:
                try:
                    fut = asyncio.open_connection(ip, p)
                    _, w = await asyncio.wait_for(fut, timeout=1.5)
                    w.close()
                    open_ports.append(p)
                except Exception:
                    pass
        await asyncio.gather(*(one(p) for p in ports))
        return sorted(open_ports)

    open_ports = asyncio.run(scan())
    findings = []
    for p in open_ports:
        if p in risky:
            findings.append({"severity": "MEDIUM", "type": "exposed-service",
                             "target": f"{host}:{p}",
                             "detail": f"{risky[p]} port reachable — review exposure"})
        else:
            findings.append({"severity": "INFO", "type": "open-port",
                             "target": f"{host}:{p}", "detail": "open"})
    log("ports", f"{len(open_ports)} open")
    return findings


SEC_HEADERS = {
    "strict-transport-security": ("HSTS missing", "MEDIUM"),
    "content-security-policy": ("CSP missing", "MEDIUM"),
    "x-frame-options": ("X-Frame-Options missing (clickjacking)", "LOW"),
    "x-content-type-options": ("X-Content-Type-Options missing", "LOW"),
    "referrer-policy": ("Referrer-Policy missing", "INFO"),
    "permissions-policy": ("Permissions-Policy missing", "INFO"),
}


def mod_headers(url, scope, log):
    host = urllib.parse.urlparse(url).hostname or ""
    scope.require(host)
    log("headers", f"auditing {url}")
    status, headers, _ = http_get(url)
    if status is None:
        return []
    lower = {k.lower(): v for k, v in headers.items()}
    findings = []
    for h, (desc, sev) in SEC_HEADERS.items():
        if h not in lower:
            findings.append({"severity": sev, "type": "missing-header",
                             "target": url, "detail": desc})
    server = lower.get("server") or lower.get("x-powered-by")
    if server:
        findings.append({"severity": "INFO", "type": "tech-disclosure",
                         "target": url, "detail": f"server banner: {server}"})
    return findings


def mod_cors(url, scope, log):
    host = urllib.parse.urlparse(url).hostname or ""
    scope.require(host)
    log("cors", f"testing {url}")
    evil = "https://nexascan-evil.example"
    _, headers, _ = http_get(url, headers={"Origin": evil})
    lower = {k.lower(): v for k, v in headers.items()}
    acao = lower.get("access-control-allow-origin")
    acac = (lower.get("access-control-allow-credentials") or "").lower() == "true"
    if not acao:
        return []
    if acao == evil and acac:
        return [{"severity": "CRITICAL", "type": "cors",
                 "target": url, "detail": "arbitrary origin reflected WITH credentials"}]
    if acao == evil:
        return [{"severity": "MEDIUM", "type": "cors",
                 "target": url, "detail": "arbitrary origin reflected"}]
    if acao == "*" and acac:
        return [{"severity": "HIGH", "type": "cors",
                 "target": url, "detail": "wildcard origin with credentials"}]
    return []


SECRET_RX = {
    "AWS Access Key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "Google API Key": re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
    "Slack Token": re.compile(r"xox[baprs]-[0-9A-Za-z\-]{10,}"),
    "GitHub Token": re.compile(r"gh[pousr]_[0-9A-Za-z]{36}"),
    "Stripe Key": re.compile(r"(?:sk|pk)_(?:test|live)_[0-9a-zA-Z]{24,}"),
    "Private Key": re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
}
JS_SRC_RX = re.compile(r'<script[^>]+src=["\']([^"\']+\.js[^"\']*)["\']', re.I)


def mod_js_secrets(base_url, scope, log):
    host = urllib.parse.urlparse(base_url).hostname or ""
    scope.require(host)
    log("js", f"scanning scripts on {base_url}")
    status, _, body = http_get(base_url)
    if not body:
        return []
    scripts = JS_SRC_RX.findall(body)
    findings = []
    seen = set()
    for src in scripts[:25]:
        js_url = urllib.parse.urljoin(base_url, src)
        jhost = urllib.parse.urlparse(js_url).hostname or ""
        if not scope.allows(jhost) or js_url in seen:
            continue
        seen.add(js_url)
        _, _, js = http_get(js_url)
        for name, rx in SECRET_RX.items():
            for m in rx.finditer(js or ""):
                findings.append({"severity": "HIGH", "type": "leaked-secret",
                                 "target": js_url,
                                 "detail": f"{name}: {m.group(0)[:40]}"})
    if findings:
        log("js", f"{len(findings)} secret hit(s) (HIGH)")
    return findings


def mod_reflected(urls, scope, log):
    findings = []
    specials = ['"', "'", "<", ">"]
    targets = [u for u in urls if "?" in u and "=" in u]
    if not targets:
        return findings
    log("reflected", f"testing {len(targets)} parameterized URL(s)")

    def test(url):
        host = urllib.parse.urlparse(url).hostname or ""
        if not scope.allows(host):
            return []
        parsed = urllib.parse.urlparse(url)
        params = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        out = []
        for i, (k, _) in enumerate(params):
            canary = f"nxq{i}" + "".join(specials) + "nxz"
            mut = list(params); mut[i] = (k, canary)
            turl = parsed._replace(query=urllib.parse.urlencode(mut)).geturl()
            _, _, body = http_get(turl)
            if body and f"nxq{i}" in body and "nxz" in body:
                seg = body[body.find(f"nxq{i}"): body.find("nxz") + 3]
                raw = [c for c in specials if c in seg]
                sev = "HIGH" if {"<", ">"} & set(raw) else (
                      "MEDIUM" if {'"', "'"} & set(raw) else "LOW")
                out.append({"severity": sev, "type": "reflected-param",
                            "target": url,
                            "detail": f"param '{k}' reflected; raw: {''.join(raw) or 'encoded'}"})
        return out

    with cf.ThreadPoolExecutor(max_workers=CFG.threads) as ex:
        for res in ex.map(test, targets):
            findings.extend(res)
    return findings


# --------------------------------------------------------------------------- #
#  OWASP Top 10 modules (detection-only, scope-enforced)
# --------------------------------------------------------------------------- #
def mod_tls(host, scope, log):
    """A02 Cryptographic Failures — cert validity, negotiated protocol,
    HTTP->HTTPS redirect."""
    scope.require(host)
    log("tls", f"inspecting TLS on {host}:443")
    findings = []
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, 443), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                proto = ss.version()
                cert = ss.getpeercert()
        if proto in ("TLSv1", "TLSv1.1", "SSLv3"):
            findings.append({"severity": "MEDIUM", "type": "tls", "target": host,
                             "detail": f"weak TLS protocol negotiated: {proto}"})
        if cert and cert.get("notAfter"):
            import calendar
            exp = calendar.timegm(time.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z"))
            days = int((exp - time.time()) / 86400)
            if days < 0:
                findings.append({"severity": "HIGH", "type": "tls", "target": host,
                                 "detail": "TLS certificate is EXPIRED"})
            elif days < 21:
                findings.append({"severity": "LOW", "type": "tls", "target": host,
                                 "detail": f"TLS certificate expires in {days} days"})
    except Exception as e:
        log("tls", f"no/failed TLS: {e}")
    # HTTP -> HTTPS redirect check (no-follow so we can read the Location)
    try:
        status, headers, _ = http_get(f"http://{host}/", timeout=8, allow_redirects=False)
        loc = {k.lower(): v for k, v in headers.items()}.get("location", "")
        redirects_https = status and 300 <= status < 400 and loc.lower().startswith("https")
        if status and not redirects_https:
            findings.append({"severity": "LOW", "type": "tls", "target": host,
                             "detail": "HTTP does not redirect to HTTPS"})
    except Exception:
        pass
    return findings


SENSITIVE_PATHS = {
    ".git/config": "[core]", ".git/HEAD": "ref:", ".env": "=",
    ".DS_Store": "Bud1", "backup.zip": "PK", "backup.sql": "",
    "db.sql": "", "dump.sql": "", ".htaccess": "", "web.config": "<?xml",
    "config.php.bak": "<?php", "phpinfo.php": "phpinfo()",
    "info.php": "phpinfo()", "server-status": "Apache Server Status",
    "actuator/health": '"status"', "actuator/env": '"propertySources"',
    "swagger.json": '"swagger"', "openapi.json": '"openapi"',
    "swagger-ui.html": "swagger", ".svn/entries": "", "wp-config.php.bak": "DB_",
    "composer.json": '"require"', "package.json": '"dependencies"',
    ".aws/credentials": "aws_access", "id_rsa": "PRIVATE KEY",
}


def mod_sensitive_files(base_url, scope, log):
    """A05 Security Misconfiguration — exposed VCS, configs, backups, dumps."""
    host = urllib.parse.urlparse(base_url).hostname or ""
    scope.require(host)
    log("files", f"probing {len(SENSITIVE_PATHS)} sensitive paths")
    base = base_url if base_url.endswith("/") else base_url + "/"
    # baseline 404 body to avoid soft-404 false positives
    _, _, baseline = http_get(urllib.parse.urljoin(base, "nexascan-404-xyz"))
    findings = []

    def probe(item):
        path, sig = item
        url = urllib.parse.urljoin(base, path)
        status, _, body = http_get(url)
        if status == 200 and body and body != baseline:
            if not sig or sig.lower() in body.lower():
                sev = "HIGH" if path in (".git/config", ".env", "id_rsa",
                                         ".aws/credentials", "actuator/env",
                                         "backup.sql", "db.sql", "dump.sql") else "MEDIUM"
                return {"severity": sev, "type": "sensitive-file", "target": url,
                        "detail": f"exposed sensitive file ({path})"}
        return None

    with cf.ThreadPoolExecutor(max_workers=CFG.threads) as ex:
        for res in ex.map(probe, SENSITIVE_PATHS.items()):
            if res:
                findings.append(res)
                log("files", f"{res['target']} ({res['severity']})")
    return findings


SQL_ERRORS = [
    "you have an error in your sql syntax", "warning: mysql", "mysqli",
    "unclosed quotation mark after the character string", "quoted string not properly terminated",
    "pg_query()", "postgresql query failed", "sqlite3.operationalerror",
    "ora-01756", "ora-00933", "microsoft ole db provider for sql server",
    "sqlstate[", "syntax error at or near", "psqlexception",
]


def mod_sqli(urls, scope, log):
    """A03 Injection — error-based SQLi detection (non-destructive probe)."""
    targets = [u for u in urls if "?" in u and "=" in u]
    if not targets:
        return []
    log("sqli", f"error-based probe on {len(targets)} URL(s)")
    findings = []

    def test(url):
        host = urllib.parse.urlparse(url).hostname or ""
        if not scope.allows(host):
            return []
        parsed = urllib.parse.urlparse(url)
        params = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        out = []
        for i, (k, v) in enumerate(params):
            for payload in ("'", "'\"", "1')--"):
                mut = list(params); mut[i] = (k, v + payload)
                turl = parsed._replace(query=urllib.parse.urlencode(mut)).geturl()
                _, _, body = http_get(turl)
                low = (body or "").lower()
                hit = next((e for e in SQL_ERRORS if e in low), None)
                if hit:
                    out.append({"severity": "HIGH", "type": "sqli", "target": url,
                                "detail": f"param '{k}' triggers SQL error ({hit[:30]}...)"})
                    break
        return out

    with cf.ThreadPoolExecutor(max_workers=CFG.threads) as ex:
        for res in ex.map(test, targets):
            findings.extend(res)
    if findings:
        log("sqli", f"{len(findings)} candidate(s) (HIGH)")
    return findings


REDIRECT_PARAMS = {"url", "next", "redirect", "redirect_uri", "return", "returnurl",
                   "return_url", "dest", "destination", "continue", "goto", "rurl", "target"}


def mod_open_redirect(urls, scope, log):
    """A01 Broken Access Control — unvalidated redirect detection."""
    targets = [u for u in urls if "?" in u and "=" in u]
    if not targets:
        return []
    log("redirect", f"testing {len(targets)} URL(s) for open redirect")
    evil = "https://nexascan-evil.example/"
    findings = []

    def test(url):
        host = urllib.parse.urlparse(url).hostname or ""
        if not scope.allows(host):
            return []
        parsed = urllib.parse.urlparse(url)
        params = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        out = []
        for i, (k, _) in enumerate(params):
            if k.lower() not in REDIRECT_PARAMS:
                continue
            mut = list(params); mut[i] = (k, evil)
            turl = parsed._replace(query=urllib.parse.urlencode(mut)).geturl()
            status, headers, _ = http_get(turl, allow_redirects=False)
            loc = {h.lower(): v for h, v in headers.items()}.get("location", "")
            if loc.startswith(evil) or loc.startswith("//nexascan-evil"):
                out.append({"severity": "MEDIUM", "type": "open-redirect", "target": url,
                            "detail": f"param '{k}' redirects to attacker-controlled URL"})
        return out

    with cf.ThreadPoolExecutor(max_workers=CFG.threads) as ex:
        for res in ex.map(test, targets):
            findings.extend(res)
    return findings


def mod_cookies(base_url, scope, log):
    """A05 — Set-Cookie flag audit (HttpOnly / Secure / SameSite), every cookie."""
    host = urllib.parse.urlparse(base_url).hostname or ""
    scope.require(host)
    _, headers, _ = http_get(base_url)
    findings = []
    lower = {k.lower(): v for k, v in headers.items()}
    for line in filter(None, (lower.get("set-cookie") or "").split("\n")):
        name = line.split("=", 1)[0]
        low = line.lower()
        missing = [flag for flag, tok in
                   (("HttpOnly", "httponly"), ("Secure", "secure"), ("SameSite", "samesite"))
                   if tok not in low]
        if missing:
            findings.append({"severity": "LOW", "type": "insecure-cookie", "target": base_url,
                             "detail": f"cookie '{name}' missing: {', '.join(missing)}"})
    return findings


def mod_http_methods(base_url, scope, log):
    """A05 — dangerous HTTP methods enabled."""
    host = urllib.parse.urlparse(base_url).hostname or ""
    scope.require(host)
    status, headers, _ = http_request(base_url, "OPTIONS", timeout=10,
                                      allow_redirects=False)
    if status is None:
        return []
    allow = {k.lower(): v for k, v in headers.items()}.get("allow", "")
    dangerous = [m for m in ("PUT", "DELETE", "TRACE", "CONNECT", "PATCH")
                 if m in allow.upper()]
    if dangerous:
        return [{"severity": "MEDIUM", "type": "http-method", "target": base_url,
                 "detail": f"dangerous methods allowed: {', '.join(dangerous)}"}]
    return []


# --------------------------------------------------------------------------- #
#  v2.0 modules (detection-only, scope-enforced via http_request)
# --------------------------------------------------------------------------- #
HREF_RX = re.compile(r'(?:href|action)=["\']([^"\'#\s]+)["\']', re.I)


def _in_scope_params(urls, scope):
    return [u for u in urls if "?" in u and "=" in u
            and scope.allows(urllib.parse.urlparse(u).hostname or "")]


def mod_crawl(base_url, scope, log, limit=40):
    """Discover in-scope links from the landing page (one request). Parameterised
    links feed the reflected/SQLi/redirect/SSRF/traversal modules; the rest feed
    the auth-enforcement diff."""
    scope.require(urllib.parse.urlparse(base_url).hostname or "")
    _, _, body = http_get(base_url)
    found = []
    for href in HREF_RX.findall(body or ""):
        u = urllib.parse.urljoin(base_url, href)
        pu = urllib.parse.urlparse(u)
        if (pu.scheme in ("http", "https") and scope.allows(pu.hostname or "")
                and u not in found):
            found.append(u)
    log("crawl", f"{len(found)} in-scope link(s), "
                 f"{sum(1 for u in found if '?' in u and '=' in u)} parameterised")
    return found[:limit]


GRAPHQL_PATHS = ["graphql", "api/graphql", "v1/graphql", "graphiql", "query"]
GRAPHQL_PROBE = b'{"query":"{__schema{queryType{name}}}"}'


def mod_graphql(base_url, scope, log):
    """A05 — GraphQL introspection enabled / IDE exposed (read-only schema probe)."""
    scope.require(urllib.parse.urlparse(base_url).hostname or "")
    base = base_url if base_url.endswith("/") else base_url + "/"
    log("graphql", f"probing {len(GRAPHQL_PATHS)} common endpoints")
    findings = []
    for path in GRAPHQL_PATHS:
        url = urllib.parse.urljoin(base, path)
        st, _, body = http_request(url, "POST", data=GRAPHQL_PROBE, timeout=10,
                                   headers={"Content-Type": "application/json"})
        if st == 200 and '"__schema"' in (body or ""):
            findings.append({"severity": "MEDIUM", "type": "graphql-introspection",
                             "target": url,
                             "detail": "GraphQL introspection enabled (full schema readable)"})
        st, _, body = http_get(url)
        if st == 200 and re.search(r"graphiql|graphql playground|altair", body or "", re.I):
            findings.append({"severity": "LOW", "type": "graphql-ide", "target": url,
                             "detail": "GraphQL IDE exposed"})
    if findings:
        log("graphql", f"{len(findings)} finding(s)")
    return findings


SSRF_PARAMS = {"url", "uri", "dest", "destination", "redirect", "callback", "webhook",
               "feed", "image", "img", "src", "source", "host", "domain", "proxy",
               "fetch", "link", "site", "endpoint", "remote", "next_url"}


def mod_ssrf_leads(urls, scope, log):
    """A10 SSRF — passive, name-based leads. nexascan never sends internal-address
    payloads; confirm with an out-of-band collaborator by hand."""
    findings = []
    for url in _in_scope_params(urls, scope):
        for k, _ in urllib.parse.parse_qsl(urllib.parse.urlparse(url).query,
                                           keep_blank_values=True):
            if k.lower() in SSRF_PARAMS:
                findings.append({
                    "severity": "LOW", "type": "ssrf-lead", "target": url,
                    "detail": f"param '{k}' looks like a server-side fetch parameter - "
                              "test manually with an out-of-band collaborator"})
    if findings:
        log("ssrf", f"{len(findings)} lead(s)")
    return findings


TRAVERSAL_PARAMS = {"file", "filename", "path", "page", "template", "doc", "document",
                    "include", "inc", "folder", "dir", "download", "load", "read",
                    "lang", "resource"}
TRAVERSAL_PAYLOADS = ["../../../../../../etc/passwd",
                      "..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
                      "....//....//....//....//....//etc/passwd",
                      "..\\..\\..\\..\\..\\windows\\win.ini"]
TRAVERSAL_SIGS = ("root:x:0:0", "root:*:0:0", "[extensions]", "for 16-bit app support")


def mod_path_traversal(urls, scope, log):
    """A01 — path traversal on file-like parameters. Read-only: checks the response
    for an OS-file signature, stores no file content."""
    targets = _in_scope_params(urls, scope)
    if not targets:
        return []

    def test(url):
        parsed = urllib.parse.urlparse(url)
        params = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        out = []
        for i, (k, _) in enumerate(params):
            if k.lower() not in TRAVERSAL_PARAMS:
                continue
            _, _, base_body = http_get(url)
            if any(sig in (base_body or "").lower() for sig in TRAVERSAL_SIGS):
                continue   # signature already present without a payload -> not a signal
            for payload in TRAVERSAL_PAYLOADS:
                mut = list(params)
                mut[i] = (k, payload)
                turl = parsed._replace(
                    query=urllib.parse.urlencode(mut, safe="/%")).geturl()
                _, _, body = http_get(turl)
                if any(sig in (body or "").lower() for sig in TRAVERSAL_SIGS):
                    out.append({"severity": "HIGH", "type": "path-traversal",
                                "target": url,
                                "detail": f"param '{k}' returned an OS-file signature "
                                          "with a traversal payload"})
                    break
        return out

    log("traversal", f"testing file-like params on {len(targets)} URL(s)")
    findings = []
    with cf.ThreadPoolExecutor(max_workers=CFG.threads) as ex:
        for res in ex.map(test, targets):
            findings.extend(res)
    if findings:
        log("traversal", f"{len(findings)} candidate(s) (HIGH)")
    return findings


JWT_RX = re.compile(r"eyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*")


def _b64json(seg):
    seg += "=" * (-len(seg) % 4)
    return json.loads(base64.urlsafe_b64decode(seg))


def mod_jwt(base_url, scope, log):
    """A02/A07 — JWTs observed in responses/cookies: alg=none, no expiry.
    Decodes only; never forges, replays or stores token values."""
    scope.require(urllib.parse.urlparse(base_url).hostname or "")
    _, headers, body = http_get(base_url)
    blob = "\n".join(f"{k}: {v}" for k, v in headers.items()) + "\n" + (body or "")
    findings, seen = [], set()
    for tok in JWT_RX.findall(blob):
        if tok in seen:
            continue
        seen.add(tok)
        try:
            hdr, pl = _b64json(tok.split(".")[0]), _b64json(tok.split(".")[1])
        except Exception:
            continue
        alg = str(hdr.get("alg", "")).lower()
        if alg == "none":
            findings.append({"severity": "HIGH", "type": "jwt-alg-none", "target": base_url,
                             "detail": "JWT with alg=none (unsigned token) observed"})
        else:
            findings.append({"severity": "INFO", "type": "jwt-found", "target": base_url,
                             "detail": f"JWT observed (alg={alg or '?'}) - "
                                       "review claims and test for weak secrets offline"})
        if isinstance(pl, dict) and "exp" not in pl:
            findings.append({"severity": "LOW", "type": "jwt-no-expiry", "target": base_url,
                             "detail": "JWT has no 'exp' claim (never expires)"})
    if findings:
        log("jwt", f"{len(findings)} finding(s)")
    return findings


ROBOTS_SENSITIVE = ("admin", "backup", "internal", "private", "config", "secret",
                    "staging", "debug", "phpmyadmin", "dump")


def mod_wellknown(base_url, scope, log):
    """robots.txt path disclosure + security.txt presence."""
    scope.require(urllib.parse.urlparse(base_url).hostname or "")
    base = base_url if base_url.endswith("/") else base_url + "/"
    findings = []
    st, _, body = http_get(urllib.parse.urljoin(base, "robots.txt"))
    if st == 200 and body:
        paths = [ln.split(":", 1)[1].strip() for ln in body.splitlines()
                 if ln.lower().startswith("disallow:") and ":" in ln]
        hits = [p for p in paths if any(w in p.lower() for w in ROBOTS_SENSITIVE)]
        if hits:
            findings.append({"severity": "LOW", "type": "robots-disclosure",
                             "target": urllib.parse.urljoin(base, "robots.txt"),
                             "detail": "robots.txt advertises sensitive-looking paths: "
                                       + ", ".join(hits[:8])})
    st, _, body = http_get(urllib.parse.urljoin(base, ".well-known/security.txt"))
    if not (st == 200 and "contact:" in (body or "").lower()):
        findings.append({"severity": "INFO", "type": "security-txt-missing",
                         "target": base_url,
                         "detail": "no /.well-known/security.txt (no published disclosure contact)"})
    return findings


PRIVATE_PATH_HINTS = ("account", "profile", "admin", "user", "settings", "dashboard",
                      "order", "invoice", "billing", "private")
PRIVATE_PATH_EXACT = ("me", "whoami")


def _similar(a, b):
    if a == b:
        return True
    return abs(len(a) - len(b)) <= 0.05 * max(len(a), len(b), 1) and a[:200] == b[:200]


def mod_auth_diff(urls, scope, log):
    """A01 — authenticated scans only. For private-looking paths, compare the
    response WITH and WITHOUT the supplied credentials; identical content means
    the endpoint is public or access control is missing."""
    if not CFG.auth_headers:
        return []
    cands = []
    for u in urls:
        pu = urllib.parse.urlparse(u)
        if not scope.allows(pu.hostname or ""):
            continue
        segs = [s for s in pu.path.lower().split("/") if s]
        if any(s in PRIVATE_PATH_EXACT or s.startswith(PRIVATE_PATH_HINTS) for s in segs):
            cands.append(u)
    cands = sorted(set(cands))
    if not cands:
        return []
    log("authdiff", f"comparing {len(cands)} private-looking URL(s) with/without credentials")

    def test(u):
        s1, _, b1 = http_get(u)
        s2, _, b2 = http_get(u, use_auth=False)
        if s1 == 200 and s2 == 200 and b1 and b2 and _similar(b1, b2):
            return {"severity": "MEDIUM", "type": "auth-not-enforced", "target": u,
                    "detail": "same content with and without credentials - "
                              "verify this endpoint should require auth"}
        return None

    findings = []
    with cf.ThreadPoolExecutor(max_workers=CFG.threads) as ex:
        for res in ex.map(test, cands):
            if res:
                findings.append(res)
    if findings:
        log("authdiff", f"{len(findings)} candidate(s) (MEDIUM)")
    return findings


# --------------------------------------------------------------------------- #
#  Reporting
# --------------------------------------------------------------------------- #
def write_json(findings, meta, path):
    with open(path, "w") as f:
        json.dump({"meta": meta, "findings": findings}, f, indent=2)


SARIF_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning",
               "LOW": "note", "INFO": "note"}


def write_sarif(findings, meta, path):
    """SARIF 2.1.0 — loads into GitHub code scanning and most CI viewers."""
    rules, results = {}, []
    for f in findings:
        rid = f["type"]
        owasp = OWASP_NAMES.get(f.get("owasp", "-"), "-")
        rules.setdefault(rid, {"id": rid, "name": rid,
                               "shortDescription": {"text": rid},
                               "properties": {"owasp": owasp}})
        results.append({
            "ruleId": rid,
            "level": SARIF_LEVEL.get(f["severity"], "note"),
            "message": {"text": f"{f['detail']} [{f['severity']}, {owasp}]"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": str(f["target"])}}}],
            "properties": {"severity": f["severity"], "owasp": f.get("owasp", "-")},
        })
    doc = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
           "version": "2.1.0",
           "runs": [{"tool": {"driver": {
               "name": "nexascan", "version": VERSION,
               "informationUri": "https://github.com/anvarsadathk/nexascan",
               "rules": list(rules.values())}},
               "results": results}]}
    with open(path, "w") as fh:
        json.dump(doc, fh, indent=2)


def write_markdown(findings, meta, path):
    """Markdown report — paste into a ticket, PR comment or client doc."""
    def esc(x):
        return str(x).replace("|", "\\|").replace("\n", " ")
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITY_ORDER}
    lines = [f"# nexascan report - {meta['target']}", "",
             f"- Scope: {', '.join(meta['scope'])}",
             f"- Started: {meta['started']}",
             f"- Authenticated scan: {'yes' if meta.get('authenticated') else 'no'}",
             f"- nexascan v{VERSION}", "",
             "**Summary:** " + ", ".join(f"{s}={n}" for s, n in counts.items() if n), "",
             "| Severity | OWASP | Type | Target | Detail |",
             "|---|---|---|---|---|"]
    for f in findings:
        lines.append(f"| {f['severity']} | {esc(OWASP_NAMES.get(f.get('owasp', '-'), '-'))} "
                     f"| {esc(f['type'])} | {esc(f['target'])} | {esc(f['detail'])} |")
    lines += ["", "_Authorized testing only. Detection, not exploitation._", ""]
    with open(path, "w") as fh:
        fh.write("\n".join(lines))


def write_html(findings, meta, path):
    colors = {"CRITICAL": "#b00020", "HIGH": "#e65100", "MEDIUM": "#f9a825",
              "LOW": "#1565c0", "INFO": "#607d8b"}
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITY_ORDER}
    rows = ""
    for f in findings:
        c = colors.get(f["severity"], "#777")
        owasp = OWASP_NAMES.get(f.get("owasp", "-"), "-")
        rows += (f'<tr><td><span class="sev" style="background:{c}">{f["severity"]}</span></td>'
                 f'<td>{html.escape(owasp)}</td>'
                 f'<td>{html.escape(f["type"])}</td>'
                 f'<td>{html.escape(str(f["target"]))}</td>'
                 f'<td>{html.escape(str(f["detail"]))}</td></tr>')
    chips = " ".join(
        f'<span class="chip" style="background:{colors[s]}">{s}: {counts[s]}</span>'
        for s in SEVERITY_ORDER if counts[s])
    owasp_counts = {}
    for f in findings:
        o = f.get("owasp", "-")
        if o != "-":
            owasp_counts[o] = owasp_counts.get(o, 0) + 1
    owasp_chips = " ".join(
        f'<span class="chip" style="background:#37474f">{html.escape(OWASP_NAMES[o])}: {n}</span>'
        for o, n in sorted(owasp_counts.items()))
    doc = f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<title>nexascan report — {html.escape(meta['target'])}</title>
<style>
body{{font-family:system-ui,Segoe UI,Roboto,sans-serif;margin:0;background:#0f1115;color:#e6e6e6}}
header{{padding:24px 32px;background:#161922;border-bottom:1px solid #262b36}}
h1{{margin:0;font-size:20px}} .muted{{color:#8a93a6;font-size:13px;margin-top:4px}}
.wrap{{padding:24px 32px}} .chips{{margin:12px 0 20px}}
.chip,.sev{{color:#fff;padding:3px 9px;border-radius:12px;font-size:12px;font-weight:600}}
table{{width:100%;border-collapse:collapse;font-size:14px}}
th,td{{text-align:left;padding:9px 10px;border-bottom:1px solid #232834;vertical-align:top}}
th{{color:#8a93a6;font-weight:600}} tr:hover td{{background:#161922}}
code{{color:#9cdcfe}}
</style></head><body>
<header><h1>🛰️ nexascan report</h1>
<div class="muted">Target: <code>{html.escape(meta['target'])}</code> ·
Scope: {html.escape(', '.join(meta['scope']))} ·
{html.escape(meta['started'])} · {len(findings)} findings</div></header>
<div class="wrap"><div class="chips">{chips or 'No findings.'}</div>
<div class="chips">{owasp_chips}</div>
<table><thead><tr><th>Severity</th><th>OWASP</th><th>Type</th><th>Target</th><th>Detail</th></tr></thead>
<tbody>{rows}</tbody></table>
<p class="muted">Generated by nexascan v{VERSION} — authorized testing only.</p>
</div></body></html>"""
    with open(path, "w") as f:
        f.write(doc)


# --------------------------------------------------------------------------- #
#  Orchestrator
# --------------------------------------------------------------------------- #
def dedupe(findings):
    seen, out = set(), []
    for f in findings:
        key = (f["type"], str(f["target"]), str(f["detail"]))
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


def _parse_auth(cookie, header_list):
    """Build the auth header dict. Values are never logged or written to reports."""
    auth = {}
    if cookie:
        auth["Cookie"] = cookie.replace("\r", "").replace("\n", "").strip()
    for hv in header_list or []:
        if ":" not in hv:
            raise ValueError(f"--header must look like 'Name: value' (got {hv!r})")
        name, val = hv.split(":", 1)
        name, val = name.strip(), val.replace("\r", "").replace("\n", "").strip()
        if not name or not re.match(r"^[A-Za-z0-9\-_]+$", name):
            raise ValueError(f"invalid header name {name!r}")
        auth[name] = val
    return auth


# per-host module set, run concurrently
HOST_CHECKS = (mod_headers, mod_cors, mod_js_secrets, mod_sensitive_files, mod_cookies,
               mod_http_methods, mod_graphql, mod_jwt, mod_wellknown)
# URL-list module set, run concurrently
URL_CHECKS = (mod_reflected, mod_sqli, mod_open_redirect, mod_ssrf_leads,
              mod_path_traversal, mod_auth_diff)


def main():
    p = argparse.ArgumentParser(
        description="nexascan - master web recon & bug-finding scanner.",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("target", help="domain or URL, e.g. example.com or https://example.com/")
    p.add_argument("--version", action="version", version=f"nexascan {VERSION}")
    p.add_argument("--scope", help="comma-separated in-scope host suffixes "
                                   "(default: the target's registrable domain)")
    p.add_argument("--axfr", action="store_true", help="attempt DNS zone transfer")
    p.add_argument("--no-ports", action="store_true", help="skip port scan")
    p.add_argument("--no-subdomains", action="store_true",
                   help="skip CT subdomain / DNS / takeover recon (auto for IPs and localhost)")
    p.add_argument("--no-crawl", action="store_true",
                   help="do not discover links from the landing page")
    p.add_argument("--all-hosts", action="store_true",
                   help="also run the per-host checks on discovered live subdomains")
    p.add_argument("--max-hosts", type=int, default=25,
                   help="cap for --all-hosts (default 25)")
    p.add_argument("--urls", help="file of URLs for the parameter / auth checks")
    p.add_argument("--threads", type=int, default=15,
                   help="worker threads per module (default 15)")
    p.add_argument("--rate-limit", type=float, default=0.0, metavar="RPS",
                   help="max requests/second across all threads (default: unlimited)")
    p.add_argument("--cookie", help="Cookie header for authenticated scans "
                                    "(sent only to in-scope hosts)")
    p.add_argument("--header", action="append", metavar="'Name: value'",
                   help="extra request header, repeatable "
                        "(e.g. 'Authorization: Bearer ...'; in-scope hosts only)")
    p.add_argument("-o", "--output", default="nexascan-report",
                   help="output basename (writes .json and .html)")
    p.add_argument("--sarif", action="store_true", help="also write <output>.sarif")
    p.add_argument("--markdown", action="store_true", help="also write <output>.md")
    p.add_argument("--fail-on", choices=["critical", "high", "medium", "low"],
                   help="exit 1 if any finding is at or above this severity (for CI)")
    p.add_argument("-q", "--quiet", action="store_true")
    p.add_argument("--yes-authorized", action="store_true",
                   help="confirm you are authorized to test the target + scope")
    args = p.parse_args()

    if not args.quiet:
        print(BANNER, file=sys.stderr)
    if not args.yes_authorized:
        print("[!] nexascan runs ACTIVE checks. Re-run with --yes-authorized to "
              "confirm the target and scope are authorized.", file=sys.stderr)
        sys.exit(2)
    try:
        auth = _parse_auth(args.cookie, args.header)
    except ValueError as e:
        print(f"[!] {e}", file=sys.stderr)
        sys.exit(2)

    raw = args.target
    host = urllib.parse.urlparse(raw).hostname or raw.split("/")[0].split(":")[0]
    is_ip = bool(re.match(r"^[0-9.]+$", host)) or ":" in host or host == "localhost"
    domain = host if is_ip else registrable(host)
    base_url = raw if raw.startswith("http") else f"https://{host}/"
    scope = Scope(args.scope.split(",") if args.scope else [domain])
    if not scope.allows(host):
        print(f"[!] target host {host!r} is outside the declared scope "
              f"{scope.suffixes} - aborting.", file=sys.stderr)
        sys.exit(2)

    CFG.scope, CFG.threads = scope, max(1, args.threads)
    CFG.rate, CFG.auth_headers = max(0.0, args.rate_limit), auth

    log_lock = threading.Lock()

    def log(mod, msg):
        if not args.quiet:
            with log_lock:
                print(f"  [{mod:10}] {msg}", file=sys.stderr)

    meta = {"target": raw, "domain": domain, "scope": scope.suffixes,
            "started": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "version": VERSION, "authenticated": bool(auth),
            "threads": CFG.threads, "rate_limit": CFG.rate}
    print(f"[*] nexascan target={raw}  scope={scope.suffixes}"
          + ("  auth=on" if auth else ""), file=sys.stderr)

    findings = []
    t0 = time.time()

    def run(task):
        fn, targs = task
        try:
            return fn(*targs)
        except OutOfScope as e:
            log(fn.__name__, f"out of scope, skipped: {e}")
        except Exception as e:
            log(fn.__name__, f"error: {e}")
        return []

    def run_all(tasks):
        out = []
        with cf.ThreadPoolExecutor(max_workers=min(len(tasks) or 1, 8)) as ex:
            for res in ex.map(run, tasks):   # map keeps task order -> stable reports
                out.extend(res)
        return out

    # --- recon (domain targets only) ---
    subs, live_hosts = [], [host]
    if is_ip or args.no_subdomains:
        log("recon", "IP/localhost or --no-subdomains: skipping CT subdomains, DNS, takeover")
    else:
        subs, sub_findings = mod_subdomains(domain, scope, log)
        findings += sub_findings
        live_hosts = [host] + [s for s in subs if s != host]
        findings += mod_dns(domain, scope, args.axfr, log)
        findings += mod_takeover(live_hosts[:60], scope, log)

    # --- URL discovery for the parameter / auth checks ---
    urls = []
    if "?" in raw and "=" in raw:
        urls.append(raw)
    if args.urls:
        try:
            with open(args.urls) as f:
                urls += [x.strip() for x in f if x.strip() and not x.startswith("#")]
        except Exception as e:
            log("urls", f"error reading list: {e}")
    if not args.no_crawl:
        try:
            urls += [u for u in mod_crawl(base_url, scope, log) if u not in urls]
        except OutOfScope as e:
            log("crawl", f"out of scope: {e}")
    urls = list(dict.fromkeys(urls))

    # --- everything below runs concurrently ---
    tasks = [(fn, (base_url, scope, log)) for fn in HOST_CHECKS]
    tasks.append((mod_tls, (host, scope, log)))
    if not args.no_ports:
        tasks.append((mod_ports, (host, scope, log)))
    if args.all_hosts and subs:
        def live_url(h):
            for scheme in ("https", "http"):
                st, _, _ = http_get(f"{scheme}://{h}/", timeout=6)
                if st:
                    return f"{scheme}://{h}/"
            return None
        cand = [s for s in subs if s != host][:max(0, args.max_hosts)]
        with cf.ThreadPoolExecutor(max_workers=CFG.threads) as ex:
            live = [u for u in ex.map(live_url, cand) if u]
        log("hosts", f"{len(live)}/{len(cand)} subdomains live - running per-host checks")
        for u in live:
            tasks += [(fn, (u, scope, log)) for fn in HOST_CHECKS]
    if urls:
        tasks += [(fn, (urls, scope, log)) for fn in URL_CHECKS]
    findings += run_all(tasks)

    if CFG.blocked:
        log("scope", f"{CFG.blocked} out-of-scope redirect hop(s) refused (not followed)")
        meta["out_of_scope_redirects_refused"] = CFG.blocked

    # tag OWASP category, dedupe, sort
    findings = dedupe(findings)
    for f in findings:
        f["owasp"] = owasp_for(f["type"])
    findings.sort(key=lambda f: SEVERITY_ORDER.get(f["severity"], 9))

    # console summary
    print(f"\n=== nexascan findings ({len(findings)}) ===")
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    for f in findings:
        if f["severity"] in ("CRITICAL", "HIGH", "MEDIUM"):
            tag = f.get("owasp", "-")
            tag = f"{tag} " if tag != "-" else ""
            print(f"[{f['severity']}] {tag}{f['type']}  {f['target']}  — {f['detail']}")
    print("\nSummary: " + ", ".join(f"{k}={counts[k]}"
          for k in SEVERITY_ORDER if k in counts) + f"  ({time.time()-t0:.1f}s)")
    owasp_hit = sorted({f["owasp"] for f in findings if f.get("owasp", "-") != "-"})
    if owasp_hit:
        print("OWASP: " + ", ".join(owasp_hit))

    out = [f"{args.output}.json", f"{args.output}.html"]
    write_json(findings, meta, out[0])
    write_html(findings, meta, out[1])
    if args.sarif:
        write_sarif(findings, meta, f"{args.output}.sarif")
        out.append(f"{args.output}.sarif")
    if args.markdown:
        write_markdown(findings, meta, f"{args.output}.md")
        out.append(f"{args.output}.md")
    print("[+] Reports: " + "  ".join(out), file=sys.stderr)

    if args.fail_on:
        limit = SEVERITY_ORDER[args.fail_on.upper()]
        if any(SEVERITY_ORDER.get(f["severity"], 9) <= limit for f in findings):
            print(f"[!] --fail-on {args.fail_on}: matching findings present", file=sys.stderr)
            sys.exit(1)


if __name__ == "__main__":
    main()
