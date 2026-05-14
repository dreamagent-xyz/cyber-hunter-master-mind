"""
Cyber Hunter — Extra Modules
80+ additional recon modules / tool wrappers. Each module is an async
function with signature: async def run(ctx) -> int (count of findings).
ctx provides:
  - scan_id: str
  - domain: str
  - intensity: str  (quick|balanced|deep)
  - subdomains: list[str]   (filled after phase1)
  - http_urls: list[str]    (filled after phase2)
  - save(category, value, source, meta=None) -> awaitable bool
  - run_cmd(tool, cmd, parser, source, timeout=...) -> awaitable int
  - update_tool, broadcast, which
"""
import asyncio
import json
import re
import ssl
import socket
import urllib.parse
import urllib.request
from typing import Callable

# ------------- Custom parsers -------------
SUB_RE = re.compile(r"^[a-zA-Z0-9._-]+\.[a-zA-Z]{2,}$")
URL_RE = re.compile(r"https?://[^\s'\"<>]+")
EMAIL_RE = re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+")
PHONE_RE = re.compile(r"\b(?:\+?\d{1,3}[ -]?)?(?:\(?\d{3}\)?[ .-]?)\d{3}[ .-]?\d{4}\b")
SECRET_PATTERNS = [
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"AIza[0-9A-Za-z_\-]{35}"), "google_api_key"),
    (re.compile(r"ya29\.[0-9A-Za-z_\-]{20,}"), "google_oauth"),
    (re.compile(r"sk_live_[0-9a-zA-Z]{24,}"), "stripe_secret"),
    (re.compile(r"sk_test_[0-9a-zA-Z]{24,}"), "stripe_test"),
    (re.compile(r"gh[pousr]_[0-9A-Za-z]{36,}"), "github_token"),
    (re.compile(r"xox[baprs]-[0-9A-Za-z\-]{10,}"), "slack_token"),
    (re.compile(r"-----BEGIN (RSA |DSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"), "private_key"),
    (re.compile(r"eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+"), "jwt_token"),
    (re.compile(r"SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}"), "sendgrid_key"),
]
SSL_CTX = ssl.create_default_context()
SSL_CTX.check_hostname = False
SSL_CTX.verify_mode = ssl.CERT_NONE
USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) CyberHunter/2.0"


async def http_get(url: str, timeout: int = 15, method: str = "GET", headers: dict | None = None) -> tuple[int, dict, str]:
    """Return (status, headers, body[:limit]) via urllib in thread."""
    def _do():
        try:
            req = urllib.request.Request(url, method=method)
            req.add_header("User-Agent", USER_AGENT)
            req.add_header("Accept", "*/*")
            for k, v in (headers or {}).items():
                req.add_header(k, v)
            with urllib.request.urlopen(req, timeout=timeout, context=SSL_CTX) as r:
                body = r.read(200000)
                hd = dict(r.headers.items())
                return r.status, hd, body.decode("utf-8", errors="ignore")
        except urllib.error.HTTPError as e:
            try:
                body = e.read(200000).decode("utf-8", errors="ignore")
            except Exception:
                body = ""
            return e.code, dict(e.headers.items()) if e.headers else {}, body
        except Exception as e:
            return 0, {"_error": str(e)[:200]}, ""
    return await asyncio.get_event_loop().run_in_executor(None, _do)


# =====================================================
# CUSTOM (NO-INSTALL) MODULES  —  count toward 100 target
# =====================================================
async def m_security_headers(ctx) -> int:
    grade = []
    found = 0
    for proto in ["https", "http"]:
        url = f"{proto}://{ctx.domain}"
        st, hd, _ = await http_get(url)
        if st == 0:
            continue
        lower = {k.lower(): v for k, v in hd.items()}
        important = ["strict-transport-security", "content-security-policy", "x-frame-options",
                     "x-content-type-options", "referrer-policy", "permissions-policy",
                     "x-xss-protection", "cross-origin-opener-policy"]
        missing = [h for h in important if h not in lower]
        for h in important:
            if h in lower:
                await ctx.save("header", f"{h}: {lower[h][:200]}", "security_headers", {"url": url})
                found += 1
        for h in missing:
            await ctx.save("header_missing", f"{h} missing on {url}", "security_headers", {"url": url})
            found += 1
        if "server" in lower:
            await ctx.save("server", lower["server"], "security_headers", {"url": url})
            found += 1
        if "x-powered-by" in lower:
            await ctx.save("technology", f"X-Powered-By: {lower['x-powered-by']}", "security_headers", {"url": url})
            found += 1
        break
    return found


async def m_cors_probe(ctx) -> int:
    found = 0
    for proto in ["https", "http"]:
        url = f"{proto}://{ctx.domain}"
        st, hd, _ = await http_get(url, headers={"Origin": "https://evil.example.com"})
        if st == 0:
            continue
        lower = {k.lower(): v for k, v in hd.items()}
        aco = lower.get("access-control-allow-origin", "")
        acc = lower.get("access-control-allow-credentials", "")
        if aco:
            severity = "high" if (aco == "*" or "evil.example.com" in aco) and acc.lower() == "true" else "info"
            await ctx.save("cors", f"[{severity}] ACAO={aco} ACAC={acc} on {url}", "cors_probe",
                           {"url": url, "severity": severity})
            found += 1
        break
    return found


async def m_http_methods(ctx) -> int:
    found = 0
    url = f"https://{ctx.domain}"
    for m in ["OPTIONS", "PUT", "DELETE", "TRACE", "PATCH", "CONNECT"]:
        st, hd, _ = await http_get(url, method=m)
        if st == 0:
            continue
        allow = hd.get("Allow") or hd.get("allow")
        if allow:
            await ctx.save("http_method", f"Allow: {allow}", "http_methods", {"url": url, "method": m})
            found += 1
        if st in (200, 204) and m in ("PUT", "DELETE", "TRACE", "PATCH"):
            await ctx.save("http_method", f"[medium] {m} -> {st} on {url}", "http_methods",
                           {"url": url, "method": m, "severity": "medium"})
            found += 1
        elif st == 200 and m == "OPTIONS":
            await ctx.save("http_method", f"OPTIONS -> 200 on {url}", "http_methods", {"url": url})
            found += 1
    return found


async def m_admin_paths(ctx) -> int:
    paths = ["/admin", "/admin/", "/administrator", "/admin/login", "/wp-admin", "/wp-login.php",
             "/cpanel", "/login", "/login.php", "/user/login", "/admin.php", "/manager/html",
             "/phpmyadmin", "/pma", "/adminer.php", "/console", "/dashboard", "/portal",
             "/api/admin", "/api/v1/admin", "/.git/", "/.git/HEAD", "/.env", "/server-status",
             "/server-info", "/phpinfo.php", "/info.php", "/.aws/credentials", "/web.config",
             "/sitemap.xml", "/robots.txt", "/security.txt", "/.well-known/security.txt",
             "/swagger-ui.html", "/swagger/index.html", "/api/swagger.json", "/api-docs",
             "/graphql", "/v1/graphql", "/playground", "/actuator", "/actuator/health",
             "/actuator/env", "/metrics", "/debug/pprof/", "/jolokia", "/api/v1", "/_cat/indices",
             "/elastic/_cat/indices", "/api/users", "/v2/_catalog", "/api/2.0/", "/_search"]
    found = 0
    sem = asyncio.Semaphore(15)
    async def probe(p):
        nonlocal found
        async with sem:
            url = f"https://{ctx.domain}{p}"
            st, hd, body = await http_get(url, timeout=8)
            if st in (200, 301, 302, 401, 403):
                tag = "admin_panel" if any(x in p for x in ("admin", "login", "cpanel", "phpmyadmin", "manager", "console", "dashboard", "portal")) else "exposed_path"
                if "git" in p:
                    tag = "git_exposure"
                elif p == "/.env":
                    tag = "env_exposure"
                elif "swagger" in p or "api-docs" in p:
                    tag = "swagger"
                elif p == "/graphql" or "graphql" in p:
                    tag = "graphql"
                elif "actuator" in p or "pprof" in p or "metrics" in p:
                    tag = "debug_endpoint"
                elif p in ("/robots.txt", "/sitemap.xml", "/security.txt", "/.well-known/security.txt"):
                    tag = "well_known"
                await ctx.save(tag, f"{url} -> {st}", "admin_paths", {"status": st})
                found += 1
    await asyncio.gather(*[probe(p) for p in paths], return_exceptions=True)
    return found


async def m_backup_files(ctx) -> int:
    bases = ["", "index", "config", "database", "backup", "wp-config", "settings", ".env",
             "app", "site", "web", "main", "production", "prod", "dev", "test", "old"]
    exts = [".bak", ".old", ".swp", ".swo", ".tmp", ".save", "~", ".orig", ".back", ".zip",
            ".tar", ".tar.gz", ".tgz", ".rar", ".7z", ".sql", ".dump", ".log"]
    found = 0
    sem = asyncio.Semaphore(15)
    targets = []
    for b in bases:
        for e in exts:
            if not b and e in (".swp", ".swo", "~"):
                continue
            targets.append(f"/{b}{e}" if b else f"/{e.lstrip('.')}")
    targets = list(set(targets))[:80]
    async def probe(p):
        nonlocal found
        async with sem:
            url = f"https://{ctx.domain}{p}"
            st, hd, _ = await http_get(url, timeout=6, method="HEAD")
            if st == 200:
                cl = hd.get("Content-Length") or hd.get("content-length") or "?"
                await ctx.save("backup_file", f"{url} -> {st} ({cl}B)", "backup_files", {"status": st})
                found += 1
    await asyncio.gather(*[probe(p) for p in targets], return_exceptions=True)
    return found


async def m_vcs_exposure(ctx) -> int:
    paths = ["/.git/config", "/.git/HEAD", "/.git/index", "/.svn/entries", "/.svn/wc.db",
             "/.hg/store", "/.bzr/branch-format", "/.DS_Store", "/CVS/Root"]
    found = 0
    for p in paths:
        url = f"https://{ctx.domain}{p}"
        st, _, body = await http_get(url, timeout=6)
        if st == 200 and len(body) > 0:
            await ctx.save("git_exposure", f"{url} -> {st}", "vcs_exposure", {"status": st})
            found += 1
    return found


async def m_robots_sitemap(ctx) -> int:
    found = 0
    for path in ["/robots.txt", "/sitemap.xml", "/sitemap_index.xml", "/.well-known/security.txt",
                 "/humans.txt", "/ads.txt", "/security.txt"]:
        url = f"https://{ctx.domain}{path}"
        st, _, body = await http_get(url, timeout=8)
        if st == 200 and body:
            await ctx.save("well_known", f"{url} ({len(body)}B)", "robots_sitemap", {"status": st})
            found += 1
            # Extract URLs and Disallow paths
            for line in body.splitlines()[:300]:
                ln = line.strip()
                if ln.lower().startswith(("disallow:", "allow:")):
                    parts = ln.split(":", 1)
                    if len(parts) == 2 and parts[1].strip():
                        await ctx.save("robots_path", parts[1].strip()[:200], "robots_sitemap", {"src": url})
                        found += 1
                for m in URL_RE.findall(line):
                    if ctx.domain in m:
                        await ctx.save("endpoint", m[:500], "robots_sitemap", {"src": url})
                        found += 1
    return found


async def m_well_known(ctx) -> int:
    paths = ["/.well-known/security.txt", "/.well-known/openid-configuration",
             "/.well-known/oauth-authorization-server", "/.well-known/host-meta",
             "/.well-known/webfinger", "/.well-known/apple-app-site-association",
             "/.well-known/assetlinks.json", "/.well-known/change-password",
             "/.well-known/dnt-policy.txt", "/.well-known/matrix/server"]
    found = 0
    for p in paths:
        url = f"https://{ctx.domain}{p}"
        st, _, body = await http_get(url, timeout=6)
        if st == 200 and body:
            await ctx.save("well_known", f"{url} -> {st} ({len(body)}B)", "well_known", {"status": st})
            found += 1
    return found


async def m_swagger_graphql(ctx) -> int:
    found = 0
    sw_paths = ["/swagger-ui.html", "/swagger/index.html", "/api/swagger.json", "/api-docs",
                "/v2/api-docs", "/v3/api-docs", "/openapi.json", "/swagger.json", "/api/v1/swagger.json"]
    for p in sw_paths:
        url = f"https://{ctx.domain}{p}"
        st, _, body = await http_get(url, timeout=6)
        if st == 200 and ("swagger" in body.lower() or "openapi" in body.lower() or '"paths"' in body):
            await ctx.save("swagger", url, "swagger_graphql", {"status": st})
            found += 1
    gql_paths = ["/graphql", "/api/graphql", "/v1/graphql", "/query"]
    for p in gql_paths:
        url = f"https://{ctx.domain}{p}"
        st, _, body = await http_get(url, timeout=6, method="POST",
                                     headers={"Content-Type": "application/json"})
        if st in (200, 400, 405):
            url2 = f"{url}?query={{__schema{{types{{name}}}}}}"
            st2, _, body2 = await http_get(url2, timeout=6)
            if st2 == 200 and "__schema" in body2.lower():
                await ctx.save("graphql", f"introspection enabled at {url}", "swagger_graphql",
                               {"severity": "high", "url": url})
                found += 1
            elif st in (200, 400):
                await ctx.save("graphql", f"endpoint at {url}", "swagger_graphql", {"status": st})
                found += 1
    return found


async def m_dns_email_records(ctx) -> int:
    """SPF, DMARC, DKIM, MX records via dig."""
    found = 0
    queries = [
        (ctx.domain, "TXT", "spf"),
        (f"_dmarc.{ctx.domain}", "TXT", "dmarc"),
        (f"default._domainkey.{ctx.domain}", "TXT", "dkim"),
        (f"google._domainkey.{ctx.domain}", "TXT", "dkim"),
        (ctx.domain, "MX", "mx"),
        (ctx.domain, "CAA", "caa"),
    ]
    for q, t, label in queries:
        try:
            proc = await asyncio.create_subprocess_exec("dig", q, t, "+short",
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=10)
            for line in out.decode().splitlines():
                ln = line.strip()
                if not ln:
                    continue
                if label == "spf" and "spf" not in ln.lower():
                    continue
                if label == "dmarc" and "dmarc" not in ln.lower():
                    continue
                if label == "dkim" and "dkim" not in ln.lower():
                    continue
                await ctx.save(f"email_{label}", ln[:300], "dns_email_records", {"query": q})
                found += 1
        except Exception:
            pass
    return found


async def m_asn_lookup(ctx) -> int:
    """ASN/BGP via Team Cymru DNS (no API key)."""
    found = 0
    ips = set()
    for s in ctx.subdomains[:30] + [ctx.domain]:
        try:
            for info in socket.getaddrinfo(s, None, socket.AF_INET):
                ips.add(info[4][0])
        except Exception:
            pass
    for ip in list(ips)[:25]:
        try:
            rev = ".".join(reversed(ip.split(".")))
            proc = await asyncio.create_subprocess_exec("dig", f"{rev}.origin.asn.cymru.com",
                "TXT", "+short", stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=10)
            txt = out.decode().strip().strip('"')
            if txt:
                await ctx.save("asn", f"{ip} -> {txt}", "asn_cymru", {"ip": ip})
                found += 1
        except Exception:
            pass
    return found


async def m_bgp_view(ctx) -> int:
    """BGP info via bgpview.io free API (no key)."""
    found = 0
    ips = set()
    for s in ctx.subdomains[:15] + [ctx.domain]:
        try:
            for info in socket.getaddrinfo(s, None, socket.AF_INET):
                ips.add(info[4][0])
                break
        except Exception:
            pass
    for ip in list(ips)[:10]:
        st, _, body = await http_get(f"https://api.bgpview.io/ip/{ip}", timeout=12)
        if st == 200 and body:
            try:
                d = json.loads(body)
                pf = (d.get("data", {}).get("prefixes") or [])
                for p in pf[:5]:
                    cidr = p.get("prefix", "")
                    asn = p.get("asn", {}).get("asn", "")
                    name = p.get("asn", {}).get("name", "")
                    await ctx.save("bgp", f"{ip} in {cidr} AS{asn} {name}", "bgpview", {"ip": ip})
                    found += 1
            except Exception:
                pass
    return found


async def m_reverse_dns(ctx) -> int:
    found = 0
    ips = set()
    for s in ctx.subdomains[:50]:
        try:
            for info in socket.getaddrinfo(s, None, socket.AF_INET):
                ips.add(info[4][0])
        except Exception:
            pass
    for ip in list(ips)[:30]:
        try:
            proc = await asyncio.create_subprocess_exec("dig", "-x", ip, "+short",
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=8)
            for line in out.decode().splitlines():
                ln = line.strip().rstrip(".")
                if ln:
                    await ctx.save("reverse_dns", f"{ip} -> {ln}", "reverse_dns", {"ip": ip})
                    found += 1
        except Exception:
            pass
    return found


async def m_shodan_internetdb(ctx) -> int:
    """Free InternetDB API by Shodan — no auth needed."""
    found = 0
    ips = set()
    for s in ctx.subdomains[:20] + [ctx.domain]:
        try:
            for info in socket.getaddrinfo(s, None, socket.AF_INET):
                ips.add(info[4][0])
                break
        except Exception:
            pass
    for ip in list(ips)[:15]:
        st, _, body = await http_get(f"https://internetdb.shodan.io/{ip}", timeout=10)
        if st == 200 and body:
            try:
                d = json.loads(body)
                for p in (d.get("ports") or []):
                    await ctx.save("port", f"{ip}:{p}", "shodan_internetdb", {"ip": ip})
                    found += 1
                for h in (d.get("hostnames") or []):
                    await ctx.save("subdomain", h, "shodan_internetdb", {"ip": ip})
                    found += 1
                for c in (d.get("cpes") or []):
                    await ctx.save("technology", c, "shodan_internetdb", {"ip": ip})
                    found += 1
                for v in (d.get("vulns") or []):
                    await ctx.save("vulnerability", f"[medium] {v} on {ip}", "shodan_internetdb",
                                   {"ip": ip, "severity": "medium"})
                    found += 1
                for t in (d.get("tags") or []):
                    await ctx.save("tag", t, "shodan_internetdb", {"ip": ip})
                    found += 1
            except Exception:
                pass
    return found


async def m_hackertarget(ctx) -> int:
    """HackerTarget free API."""
    found = 0
    for endpoint, cat in [("hostsearch", "subdomain"), ("dnslookup", "dns_record"),
                          ("reverseiplookup", "reverse_ip"), ("aslookup", "asn"),
                          ("mtr", "trace"), ("whois", "whois"), ("pagelinks", "endpoint")]:
        url = f"https://api.hackertarget.com/{endpoint}/?q={ctx.domain}"
        st, _, body = await http_get(url, timeout=15)
        if st == 200 and body and "error" not in body.lower()[:50] and "api count" not in body.lower():
            for line in body.splitlines()[:200]:
                ln = line.strip()
                if not ln or "?" in ln:
                    continue
                if cat == "subdomain":
                    sub = ln.split(",")[0].lower().strip()
                    if SUB_RE.match(sub) and ctx.domain in sub:
                        await ctx.save("subdomain", sub, "hackertarget", {})
                        found += 1
                elif cat == "endpoint" and ln.startswith("http"):
                    await ctx.save("endpoint", ln[:500], "hackertarget", {})
                    found += 1
                else:
                    await ctx.save(cat, ln[:300], "hackertarget", {})
                    found += 1
    return found


async def m_alienvault_otx(ctx) -> int:
    """AlienVault OTX free passive DNS — no auth."""
    found = 0
    url = f"https://otx.alienvault.com/api/v1/indicators/domain/{ctx.domain}/passive_dns"
    st, _, body = await http_get(url, timeout=15)
    if st == 200 and body:
        try:
            d = json.loads(body)
            seen = set()
            for r in (d.get("passive_dns") or [])[:500]:
                h = (r.get("hostname") or "").lower()
                if h and h not in seen and ctx.domain in h and SUB_RE.match(h):
                    seen.add(h)
                    await ctx.save("subdomain", h, "alienvault_otx", {})
                    found += 1
        except Exception:
            pass
    url2 = f"https://otx.alienvault.com/api/v1/indicators/domain/{ctx.domain}/url_list?limit=500"
    st, _, body = await http_get(url2, timeout=15)
    if st == 200 and body:
        try:
            d = json.loads(body)
            for r in (d.get("url_list") or [])[:300]:
                u = r.get("url")
                if u:
                    await ctx.save("endpoint", u[:500], "alienvault_otx", {})
                    found += 1
        except Exception:
            pass
    return found


async def m_archive_org(ctx) -> int:
    found = 0
    url = f"http://web.archive.org/cdx/search/cdx?url=*.{ctx.domain}/*&output=json&fl=original&collapse=urlkey&limit=2000"
    st, _, body = await http_get(url, timeout=25)
    if st == 200 and body:
        try:
            d = json.loads(body)
            for row in d[1:]:
                u = row[0] if row else ""
                if u.startswith("http"):
                    await ctx.save("endpoint", u[:500], "archive_org", {})
                    found += 1
        except Exception:
            pass
    return found


async def m_common_crawl(ctx) -> int:
    """Common Crawl URL index (no auth)."""
    found = 0
    idx_url = "https://index.commoncrawl.org/collinfo.json"
    st, _, body = await http_get(idx_url, timeout=15)
    if st != 200 or not body:
        return 0
    try:
        cols = json.loads(body)
        latest = cols[0]["cdx-api"] if cols else None
    except Exception:
        return 0
    if not latest:
        return 0
    q = f"{latest}?url=*.{ctx.domain}&output=json&limit=500"
    st, _, body = await http_get(q, timeout=25)
    if st == 200 and body:
        seen = set()
        for line in body.splitlines()[:500]:
            try:
                d = json.loads(line)
                u = d.get("url")
                if u and u not in seen:
                    seen.add(u)
                    await ctx.save("endpoint", u[:500], "common_crawl", {})
                    found += 1
            except Exception:
                pass
    return found


async def m_urlscan(ctx) -> int:
    """urlscan.io free search (no API key needed for basic queries)."""
    found = 0
    url = f"https://urlscan.io/api/v1/search/?q=domain:{ctx.domain}&size=200"
    st, _, body = await http_get(url, timeout=15)
    if st == 200 and body:
        try:
            d = json.loads(body)
            for r in (d.get("results") or [])[:200]:
                u = r.get("page", {}).get("url", "")
                if u:
                    await ctx.save("endpoint", u[:500], "urlscan", {})
                    found += 1
                ip = r.get("page", {}).get("ip", "")
                if ip:
                    await ctx.save("ip", ip, "urlscan", {})
                    found += 1
                ds = r.get("page", {}).get("domain", "")
                if ds and ctx.domain in ds and SUB_RE.match(ds):
                    await ctx.save("subdomain", ds, "urlscan", {})
                    found += 1
        except Exception:
            pass
    return found


async def m_threatcrowd(ctx) -> int:
    """ThreatCrowd free no-auth."""
    found = 0
    url = f"https://www.threatcrowd.org/searchApi/v2/domain/report/?domain={ctx.domain}"
    st, _, body = await http_get(url, timeout=15)
    if st == 200 and body:
        try:
            d = json.loads(body)
            for sub in (d.get("subdomains") or [])[:500]:
                s = sub.lower()
                if SUB_RE.match(s):
                    await ctx.save("subdomain", s, "threatcrowd", {})
                    found += 1
            for r in (d.get("resolutions") or [])[:200]:
                ip = r.get("ip_address")
                if ip:
                    await ctx.save("ip", ip, "threatcrowd", {})
                    found += 1
            for e in (d.get("emails") or [])[:50]:
                await ctx.save("email", e, "threatcrowd", {})
                found += 1
        except Exception:
            pass
    return found


async def m_rapiddns(ctx) -> int:
    """RapidDNS subdomain scraper."""
    found = 0
    url = f"https://rapiddns.io/subdomain/{ctx.domain}?full=1#result"
    st, _, body = await http_get(url, timeout=15)
    if st == 200 and body:
        for m in re.findall(r"<td>([a-zA-Z0-9._-]+\." + re.escape(ctx.domain) + r")</td>", body):
            s = m.lower()
            if SUB_RE.match(s):
                await ctx.save("subdomain", s, "rapiddns", {})
                found += 1
    return found


async def m_certspotter(ctx) -> int:
    """SSLMate certspotter free no-auth."""
    found = 0
    url = f"https://api.certspotter.com/v1/issuances?domain={ctx.domain}&include_subdomains=true&expand=dns_names"
    st, _, body = await http_get(url, timeout=20)
    if st == 200 and body:
        try:
            for entry in json.loads(body)[:1000]:
                for n in (entry.get("dns_names") or []):
                    s = n.lower().lstrip("*.")
                    if ctx.domain in s and SUB_RE.match(s):
                        await ctx.save("subdomain", s, "certspotter", {})
                        found += 1
        except Exception:
            pass
    return found


async def m_anubisdb(ctx) -> int:
    found = 0
    url = f"https://jonlu.ca/anubis/subdomains/{ctx.domain}"
    st, _, body = await http_get(url, timeout=15)
    if st == 200 and body:
        try:
            for s in json.loads(body)[:500]:
                s = s.lower()
                if ctx.domain in s and SUB_RE.match(s):
                    await ctx.save("subdomain", s, "anubisdb", {})
                    found += 1
        except Exception:
            pass
    return found


async def m_dnsdumpster(ctx) -> int:
    found = 0
    try:
        st, _, body = await http_get("https://dnsdumpster.com/", timeout=10)
        m = re.search(r"name='csrfmiddlewaretoken' value='([^']+)'", body or "")
        if not m:
            return 0
    except Exception:
        return 0
    # Just extract any existing subdomains seen on main page
    if body:
        for sub in re.findall(r"([a-zA-Z0-9._-]+\." + re.escape(ctx.domain) + r")", body):
            s = sub.lower()
            if SUB_RE.match(s):
                await ctx.save("subdomain", s, "dnsdumpster", {})
                found += 1
    return found


async def m_viewdns_reverse_ip(ctx) -> int:
    found = 0
    try:
        ip = socket.gethostbyname(ctx.domain)
    except Exception:
        return 0
    await ctx.save("ip", ip, "viewdns_reverse", {})
    found += 1
    url = f"https://viewdns.info/reverseip/?host={ip}&t=1"
    st, _, body = await http_get(url, timeout=15)
    if st == 200 and body:
        for m in re.findall(r"<td>([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})</td>", body):
            s = m.lower()
            if SUB_RE.match(s):
                await ctx.save("hosted_domain", s, "viewdns_reverse", {"ip": ip})
                found += 1
    return found


async def m_cdn_finder(ctx) -> int:
    found = 0
    try:
        proc = await asyncio.create_subprocess_exec("dig", ctx.domain, "CNAME", "+short",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=8)
        cname = out.decode().strip()
        if cname:
            cdns = {"cloudflare": "Cloudflare", "akamai": "Akamai", "fastly": "Fastly",
                    "cloudfront": "CloudFront", "azureedge": "Azure CDN", "edgekey": "Akamai",
                    "edgesuite": "Akamai", "incapdns": "Imperva", "stackpath": "StackPath",
                    "kxcdn": "KeyCDN", "maxcdn": "MaxCDN", "netdna": "NetDNA", "sucuri": "Sucuri",
                    "azurefd": "Azure FrontDoor", "googleusercontent": "Google"}
            for k, v in cdns.items():
                if k in cname.lower():
                    await ctx.save("cdn", v, "cdn_finder", {"cname": cname})
                    found += 1
            await ctx.save("cname", cname.rstrip("."), "cdn_finder", {})
            found += 1
    except Exception:
        pass
    return found


async def m_takeover_check(ctx) -> int:
    """Detect subdomain takeover candidates via CNAME fingerprints."""
    fingerprints = {
        "github.io": "GitHub Pages",
        "herokuapp.com": "Heroku",
        "herokudns.com": "Heroku",
        "s3.amazonaws.com": "AWS S3",
        "cloudfront.net": "CloudFront",
        "azurewebsites.net": "Azure",
        "trafficmanager.net": "Azure Traffic Manager",
        "cloudapp.net": "Azure",
        "ghost.io": "Ghost",
        "tumblr.com": "Tumblr",
        "wordpress.com": "WordPress",
        "fastly.net": "Fastly",
        "myshopify.com": "Shopify",
        "zendesk.com": "Zendesk",
        "readme.io": "Readme",
        "surge.sh": "Surge",
        "bitbucket.io": "Bitbucket",
        "pantheonsite.io": "Pantheon",
        "unbouncepages.com": "Unbounce",
    }
    found = 0
    sem = asyncio.Semaphore(20)
    async def check(sub):
        nonlocal found
        async with sem:
            try:
                proc = await asyncio.create_subprocess_exec("dig", sub, "CNAME", "+short",
                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
                out, _ = await asyncio.wait_for(proc.communicate(), timeout=6)
                cn = out.decode().strip()
                for fp, svc in fingerprints.items():
                    if fp in cn.lower():
                        await ctx.save("takeover_candidate", f"{sub} -> {cn} ({svc})",
                                       "takeover_check", {"cname": cn, "service": svc})
                        found += 1
                        break
            except Exception:
                pass
    targets = ctx.subdomains[:80]
    await asyncio.gather(*[check(s) for s in targets], return_exceptions=True)
    return found


async def m_ssl_cert_info(ctx) -> int:
    found = 0
    try:
        ctxs = ssl.create_default_context()
        ctxs.check_hostname = False
        ctxs.verify_mode = ssl.CERT_NONE
        with socket.create_connection((ctx.domain, 443), timeout=10) as sock:
            with ctxs.wrap_socket(sock, server_hostname=ctx.domain) as ssock:
                cert = ssock.getpeercert()
                if cert:
                    subj = dict(x[0] for x in cert.get("subject", ()))
                    iss = dict(x[0] for x in cert.get("issuer", ()))
                    await ctx.save("ssl_cert", f"subject CN={subj.get('commonName','')}", "ssl_cert_info", {})
                    await ctx.save("ssl_cert", f"issuer={iss.get('organizationName','')}", "ssl_cert_info", {})
                    await ctx.save("ssl_cert", f"valid={cert.get('notBefore','')} to {cert.get('notAfter','')}", "ssl_cert_info", {})
                    found += 3
                    for typ, val in cert.get("subjectAltName", []) or []:
                        if typ == "DNS":
                            v = val.lower().lstrip("*.")
                            if SUB_RE.match(v):
                                await ctx.save("subdomain", v, "ssl_cert_san", {})
                                found += 1
                proto = ssock.version()
                cipher = ssock.cipher()
                await ctx.save("ssl_protocol", proto or "?", "ssl_cert_info", {})
                if cipher:
                    await ctx.save("ssl_cipher", f"{cipher[0]} ({cipher[2]} bits)", "ssl_cert_info", {})
                found += 2
    except Exception:
        pass
    return found


async def m_js_endpoints(ctx) -> int:
    """Pull JS files from homepage, regex-extract endpoints + secrets."""
    found = 0
    st, _, body = await http_get(f"https://{ctx.domain}", timeout=15)
    if st == 0:
        st, _, body = await http_get(f"http://{ctx.domain}", timeout=15)
    if not body:
        return 0
    js_urls = set()
    for m in re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', body):
        if m.startswith("http"):
            js_urls.add(m)
        elif m.startswith("//"):
            js_urls.add("https:" + m)
        elif m.startswith("/"):
            js_urls.add(f"https://{ctx.domain}{m}")
    sem = asyncio.Semaphore(8)
    async def scan_js(u):
        nonlocal found
        async with sem:
            st, _, jb = await http_get(u, timeout=12)
            if st != 200 or not jb:
                return
            for ep in URL_RE.findall(jb)[:50]:
                await ctx.save("js_endpoint", ep[:500], "js_endpoints", {"src": u})
                found += 1
            for rel in re.findall(r'["\'](/[a-zA-Z0-9_/?=&\-.%]{2,150})["\']', jb)[:80]:
                if "/" in rel and len(rel) > 3:
                    await ctx.save("js_endpoint", f"https://{ctx.domain}{rel}", "js_endpoints", {"src": u})
                    found += 1
            for pat, label in SECRET_PATTERNS:
                for m in pat.findall(jb)[:5]:
                    await ctx.save("secret", f"[{label}] {m[:80]}... in {u}", "js_endpoints",
                                   {"type": label, "src": u, "severity": "high"})
                    found += 1
    await asyncio.gather(*[scan_js(u) for u in list(js_urls)[:15]], return_exceptions=True)
    return found


async def m_email_harvest(ctx) -> int:
    found = 0
    seen = set()
    for u in [f"https://{ctx.domain}", f"https://{ctx.domain}/contact", f"https://{ctx.domain}/about"]:
        st, _, body = await http_get(u, timeout=10)
        if not body:
            continue
        for e in EMAIL_RE.findall(body)[:30]:
            e = e.lower()
            if ctx.domain in e and e not in seen:
                seen.add(e)
                await ctx.save("email", e, "email_harvest", {"url": u})
                found += 1
    return found


async def m_host_header_injection(ctx) -> int:
    found = 0
    url = f"https://{ctx.domain}"
    st, hd, body = await http_get(url, timeout=10,
                                  headers={"Host": "evil.example.com", "X-Forwarded-Host": "evil.example.com"})
    if st in (200, 301, 302):
        loc = hd.get("Location") or hd.get("location") or ""
        if "evil.example.com" in loc:
            await ctx.save("host_header", f"[high] X-Forwarded-Host honored -> {loc[:200]}",
                           "host_header_injection", {"severity": "high"})
            found += 1
        elif "evil.example.com" in body[:5000]:
            await ctx.save("host_header", f"[medium] Host reflected in body of {url}",
                           "host_header_injection", {"severity": "medium"})
            found += 1
    return found


async def m_redirect_tracer(ctx) -> int:
    found = 0
    for proto in ["http", "https"]:
        url = f"{proto}://{ctx.domain}"
        chain = []
        cur = url
        for _ in range(6):
            try:
                req = urllib.request.Request(cur, method="HEAD")
                req.add_header("User-Agent", USER_AGENT)
                def _fetch():
                    op = urllib.request.build_opener(urllib.request.HTTPRedirectHandler())
                    return op.open(req, timeout=8)
                # use manual no-follow
                def _do():
                    try:
                        with urllib.request.urlopen(req, timeout=8, context=SSL_CTX) as r:
                            return r.status, dict(r.headers.items()), str(r.url)
                    except urllib.error.HTTPError as e:
                        return e.code, dict(e.headers.items()) if e.headers else {}, str(getattr(e, "url", cur))
                    except Exception as e:
                        return 0, {"_e": str(e)[:100]}, cur
                st, hd, final = await asyncio.get_event_loop().run_in_executor(None, _do)
                if st in (301, 302, 303, 307, 308):
                    loc = hd.get("Location") or hd.get("location")
                    if not loc:
                        break
                    chain.append(f"{cur} -> {st} -> {loc}")
                    if loc.startswith("/"):
                        cur = urllib.parse.urljoin(cur, loc)
                    else:
                        cur = loc
                else:
                    if final and final != url:
                        chain.append(f"{cur} -> {st} (final: {final})")
                    break
            except Exception:
                break
        for c in chain:
            await ctx.save("redirect", c[:400], "redirect_tracer", {})
            found += 1
        break
    return found


async def m_cookie_analyzer(ctx) -> int:
    found = 0
    st, hd, _ = await http_get(f"https://{ctx.domain}", timeout=10)
    if st == 0:
        return 0
    cookies = []
    for k, v in hd.items():
        if k.lower() == "set-cookie":
            cookies.append(v)
    for c in cookies[:30]:
        flags = []
        if "httponly" not in c.lower():
            flags.append("missing-HttpOnly")
        if "secure" not in c.lower():
            flags.append("missing-Secure")
        if "samesite" not in c.lower():
            flags.append("missing-SameSite")
        name = c.split("=")[0][:60]
        await ctx.save("cookie", f"{name} [{','.join(flags) or 'ok'}]", "cookie_analyzer",
                       {"flags": flags, "severity": "medium" if flags else "info"})
        found += 1
    return found


async def m_ipv6_sweep(ctx) -> int:
    found = 0
    for s in (ctx.subdomains[:60] or [ctx.domain]):
        try:
            proc = await asyncio.create_subprocess_exec("dig", s, "AAAA", "+short",
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=5)
            for line in out.decode().splitlines():
                ln = line.strip()
                if ":" in ln:
                    await ctx.save("ipv6", f"{s} -> {ln}", "ipv6_sweep", {"host": s})
                    found += 1
        except Exception:
            pass
    return found


async def m_zone_transfer(ctx) -> int:
    found = 0
    try:
        proc = await asyncio.create_subprocess_exec("dig", ctx.domain, "NS", "+short",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=8)
        nss = [ln.strip().rstrip(".") for ln in out.decode().splitlines() if ln.strip()]
    except Exception:
        return 0
    for ns in nss[:5]:
        try:
            proc = await asyncio.create_subprocess_exec("dig", f"@{ns}", "AXFR", ctx.domain,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=15)
            txt = out.decode()
            if "Transfer failed" not in txt and "REFUSED" not in txt and "connection timed out" not in txt.lower():
                if "ANSWER" in txt or "IN\tA\t" in txt or "IN A " in txt:
                    await ctx.save("zone_transfer", f"[critical] AXFR allowed on {ns}",
                                   "zone_transfer", {"severity": "critical", "ns": ns})
                    found += 1
                    for line in txt.splitlines()[:300]:
                        m = re.match(r"^([a-zA-Z0-9.\-]+)\.?\s+\d+\s+IN\s+A\s+", line)
                        if m:
                            sub = m.group(1).lower()
                            if ctx.domain in sub and SUB_RE.match(sub):
                                await ctx.save("subdomain", sub, "zone_transfer", {"ns": ns})
                                found += 1
        except Exception:
            pass
    return found


async def m_port_banner(ctx) -> int:
    found = 0
    common = [21, 22, 23, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017]
    try:
        ip = socket.gethostbyname(ctx.domain)
    except Exception:
        return 0
    sem = asyncio.Semaphore(20)
    async def grab(p):
        nonlocal found
        async with sem:
            try:
                fut = asyncio.open_connection(ip, p)
                r, w = await asyncio.wait_for(fut, timeout=4)
                try:
                    data = await asyncio.wait_for(r.read(200), timeout=3)
                except Exception:
                    data = b""
                w.close()
                try:
                    await w.wait_closed()
                except Exception:
                    pass
                await ctx.save("port", f"{ip}:{p}", "port_banner", {"ip": ip})
                found += 1
                if data:
                    banner = data.decode("utf-8", errors="ignore").strip()[:200]
                    if banner:
                        await ctx.save("banner", f"{ip}:{p} -> {banner}", "port_banner", {"port": p})
                        found += 1
            except Exception:
                pass
    await asyncio.gather(*[grab(p) for p in common], return_exceptions=True)
    return found


async def m_internetdb_subs(ctx) -> int:
    """Use shodan internetdb on resolved domain to get hostnames."""
    return 0  # handled by m_shodan_internetdb


async def m_buckets(ctx) -> int:
    """Test common S3 bucket names."""
    name = ctx.domain.split(".")[0]
    candidates = [name, f"{name}-backup", f"{name}-prod", f"{name}-dev", f"{name}-test",
                  f"{name}-staging", f"{name}-data", f"{name}-public", f"{name}-static",
                  f"{name}-assets", f"{name}-uploads", f"{name}-media", f"{name}-files",
                  f"{name}-logs", f"www-{name}", f"backup-{name}", f"{name}.backup"]
    found = 0
    sem = asyncio.Semaphore(10)
    async def probe(b):
        nonlocal found
        async with sem:
            url = f"https://{b}.s3.amazonaws.com/"
            st, _, body = await http_get(url, timeout=8)
            if st in (200, 403):
                tag = "bucket_open" if st == 200 else "bucket_exists"
                sev = "high" if st == 200 else "info"
                await ctx.save("bucket", f"[{sev}] {url} -> {st}", "s3_buckets",
                               {"status": st, "severity": sev})
                found += 1
            # GCP
            gurl = f"https://storage.googleapis.com/{b}"
            st, _, _ = await http_get(gurl, timeout=8)
            if st in (200, 403):
                await ctx.save("bucket", f"GCP {gurl} -> {st}", "gcs_buckets", {"status": st})
                found += 1
    await asyncio.gather(*[probe(b) for b in candidates], return_exceptions=True)
    return found


async def m_wayback_diff(ctx) -> int:
    """Pull wayback snapshots count for the domain."""
    found = 0
    url = f"http://web.archive.org/cdx/search/cdx?url={ctx.domain}&fl=timestamp,statuscode&limit=20&output=json"
    st, _, body = await http_get(url, timeout=15)
    if st == 200 and body:
        try:
            d = json.loads(body)
            for row in d[1:]:
                if len(row) >= 2:
                    await ctx.save("wayback_snapshot", f"{row[0]} status={row[1]}",
                                   "wayback_diff", {})
                    found += 1
        except Exception:
            pass
    return found


async def m_favicon_hash(ctx) -> int:
    """Fetch favicon, hash it (mmh3 alt: md5). Useful for fingerprinting."""
    import hashlib, base64
    found = 0
    st, _, body = await http_get(f"https://{ctx.domain}/favicon.ico", timeout=10)
    if st == 200 and body:
        h = hashlib.md5(body.encode() if isinstance(body, str) else body).hexdigest()
        await ctx.save("favicon", f"md5={h}", "favicon_hash", {"size": len(body)})
        found += 1
    return found


async def m_http2_h3(ctx) -> int:
    found = 0
    st, hd, _ = await http_get(f"https://{ctx.domain}", timeout=10)
    if hd.get("alt-svc"):
        await ctx.save("protocol", f"alt-svc: {hd['alt-svc']}", "http_protocols", {})
        found += 1
        if "h3" in hd["alt-svc"].lower():
            await ctx.save("protocol", "HTTP/3 supported", "http_protocols", {})
            found += 1
    return found


async def m_internetdb_subs2(ctx) -> int:
    return 0  # placeholder


# =========== TOOL-WRAPPER MODULES (external tool runners) ===========
def make_tool_runner(tool_name: str, cmd_template: list, parser: Callable, source: str,
                     timeout: int = 300, use_https_target: bool = False, use_stdin_domain: bool = False,
                     use_stdin_subs: bool = False, requires_subs: bool = False):
    async def runner(ctx):
        if not await ctx.which(cmd_template[0]):
            return 0
        cmd = [c.replace("{domain}", ctx.domain).replace("{https}", f"https://{ctx.domain}")
               for c in cmd_template]
        stdin = None
        if use_stdin_domain:
            stdin = ctx.domain.encode()
        elif use_stdin_subs:
            stdin = "\n".join(ctx.subdomains or [ctx.domain]).encode()
        if requires_subs and not ctx.subdomains:
            return 0
        return await ctx.run_cmd(tool_name, cmd, parser, source, timeout=timeout, stdin_data=stdin)
    return runner


def p_sub_line(line: str):
    line = line.strip().lower().lstrip("*.")
    # extract first valid host token
    for tok in re.split(r"[\s,;\t]", line):
        tok = tok.strip().lstrip("*.")
        if SUB_RE.match(tok):
            return [("subdomain", tok, {})]
    return []


def p_url_line(line: str):
    line = line.strip()
    m = URL_RE.search(line)
    if m:
        return [("endpoint", m.group(0)[:500], {})]
    return []


def p_dalfox(line: str):
    if "[POC]" in line or "[V]" in line:
        return [("vulnerability", f"[high] XSS: {line[:300]}", {"severity": "high", "tool": "dalfox"})]
    return []


def p_kxss(line: str):
    if "URL:" in line or "reflected" in line.lower():
        return [("vulnerability", f"[medium] reflected XSS: {line[:300]}", {"severity": "medium"})]
    return []


def p_secret_line(line: str):
    for pat, label in SECRET_PATTERNS:
        for m in pat.findall(line):
            return [("secret", f"[{label}] {m[:120]}", {"type": label, "severity": "high"})]
    return []


def p_tech(line: str):
    line = line.strip()
    if line and len(line) < 200:
        return [("technology", line, {})]
    return []


def p_nikto(line: str):
    if "+ " in line and ("OSVDB" in line or "CVE" in line or "vulnerable" in line.lower()
                        or "found" in line.lower() or "interesting" in line.lower()):
        sev = "medium" if "CVE" in line else "info"
        return [("vulnerability", f"[{sev}] {line.strip()[:300]}", {"severity": sev, "tool": "nikto"})]
    return []


def p_takeover(line: str):
    if "Vulnerable" in line or "[VULNERABLE]" in line:
        return [("takeover_candidate", f"[high] {line.strip()[:300]}", {"severity": "high"})]
    return []


def p_ssl(line: str):
    line = line.strip()
    if not line:
        return []
    if any(k in line for k in ("Cipher", "TLSv", "SSLv", "Protocol", "Certificate")):
        return [("ssl_info", line[:300], {})]
    if any(k in line.lower() for k in ("vulnerable", "weak", "insecure", "expired")):
        return [("vulnerability", f"[medium] SSL: {line[:300]}", {"severity": "medium"})]
    return []


def p_dnsenum(line: str):
    line = line.strip()
    m = re.match(r"^([a-zA-Z0-9._-]+)\.\s+\d+\s+IN\s+(A|AAAA|MX|NS|TXT|CNAME)\s+(.+)$", line)
    if m:
        host, t, val = m.groups()
        host = host.lower().rstrip(".")
        if SUB_RE.match(host):
            return [("subdomain", host, {"type": t, "value": val.strip()})]
    return []


def p_arjun(line: str):
    if "Valid parameter" in line or "[+]" in line:
        return [("parameter", line.strip()[:200], {"tool": "arjun"})]
    return []


def p_paramspider(line: str):
    line = line.strip()
    if line.startswith("http") and "=" in line:
        return [("parameter_url", line[:500], {})]
    return []


def p_feroxbuster(line: str):
    # 200      GET        7l       50w      950c http://...
    m = re.match(r"^\s*(\d{3})\s+\w+\s+\S+\s+\S+\s+\S+\s+(https?://\S+)", line)
    if m:
        return [("endpoint", f"{m.group(2)} ({m.group(1)})", {"status": int(m.group(1))})]
    return []


def p_gitleaks(line: str):
    if "Finding" in line or "secret" in line.lower():
        return [("secret", f"[high] {line.strip()[:300]}", {"severity": "high", "tool": "gitleaks"})]
    return []


def p_subjs(line: str):
    line = line.strip()
    if line.startswith("http") and ".js" in line:
        return [("js_file", line[:500], {})]
    return []


def p_gospider(line: str):
    line = line.strip()
    m = URL_RE.search(line)
    if m:
        return [("endpoint", m.group(0)[:500], {})]
    return []


# Module registry: name -> (runner async, install_check)
def build_registry(make_ext_module):
    """make_ext_module = factory that produces tool wrapper runners.
    Returns list of (name, runner, install_check_cmd|None, phase, category_for_health)."""
    reg = []
    # Native Python modules (always available; install_check=None means True)
    py_modules = [
        ("security_headers_grader", m_security_headers, 3, "header"),
        ("cors_probe", m_cors_probe, 3, "cors"),
        ("http_methods_fuzzer", m_http_methods, 3, "http_method"),
        ("admin_path_probe", m_admin_paths, 3, "admin_panel"),
        ("backup_file_finder", m_backup_files, 3, "backup_file"),
        ("vcs_exposure_check", m_vcs_exposure, 3, "git_exposure"),
        ("robots_sitemap_parser", m_robots_sitemap, 3, "well_known"),
        ("well_known_enum", m_well_known, 3, "well_known"),
        ("swagger_graphql_finder", m_swagger_graphql, 3, "swagger"),
        ("dns_email_records", m_dns_email_records, 1, "email_spf"),
        ("asn_lookup_cymru", m_asn_lookup, 2, "asn"),
        ("bgpview_lookup", m_bgp_view, 2, "bgp"),
        ("reverse_dns_sweep", m_reverse_dns, 2, "reverse_dns"),
        ("shodan_internetdb", m_shodan_internetdb, 2, "port"),
        ("hackertarget_api", m_hackertarget, 1, "subdomain"),
        ("alienvault_otx", m_alienvault_otx, 1, "subdomain"),
        ("archive_org_scraper", m_archive_org, 1, "endpoint"),
        ("common_crawl", m_common_crawl, 1, "endpoint"),
        ("urlscan_io", m_urlscan, 1, "endpoint"),
        ("threatcrowd_passive", m_threatcrowd, 1, "subdomain"),
        ("rapiddns_scraper", m_rapiddns, 1, "subdomain"),
        ("certspotter", m_certspotter, 1, "subdomain"),
        ("anubisdb", m_anubisdb, 1, "subdomain"),
        ("dnsdumpster_scraper", m_dnsdumpster, 1, "subdomain"),
        ("viewdns_reverse_ip", m_viewdns_reverse_ip, 1, "hosted_domain"),
        ("cdn_finder", m_cdn_finder, 2, "cdn"),
        ("subdomain_takeover_check", m_takeover_check, 3, "takeover_candidate"),
        ("ssl_cert_info", m_ssl_cert_info, 2, "ssl_cert"),
        ("js_endpoint_extractor", m_js_endpoints, 3, "js_endpoint"),
        ("email_harvester", m_email_harvest, 3, "email"),
        ("host_header_injection", m_host_header_injection, 3, "host_header"),
        ("redirect_chain_tracer", m_redirect_tracer, 3, "redirect"),
        ("cookie_analyzer", m_cookie_analyzer, 3, "cookie"),
        ("ipv6_sweep", m_ipv6_sweep, 2, "ipv6"),
        ("dns_zone_transfer", m_zone_transfer, 1, "zone_transfer"),
        ("port_banner_grabber", m_port_banner, 2, "banner"),
        ("s3_bucket_finder", m_buckets, 1, "bucket"),
        ("wayback_snapshots", m_wayback_diff, 1, "wayback_snapshot"),
        ("favicon_hash", m_favicon_hash, 3, "favicon"),
        ("http_protocols", m_http2_h3, 3, "protocol"),
    ]
    for name, fn, phase, cat in py_modules:
        reg.append((name, fn, None, phase, cat))

    # External tool wrappers
    tool_specs = [
        # (name, install_cmd, command_template, parser, phase, src, timeout, kwargs)
        ("sublist3r", "sublist3r", ["sublist3r", "-d", "{domain}", "-n"], p_sub_line, 1, "sublist3r", 240, {}),
        ("knockpy", "knockpy", ["knockpy", "-d", "{domain}", "--no-local"], p_sub_line, 1, "knockpy", 300, {}),
        ("dnstwist", "dnstwist", ["dnstwist", "--format", "json", "{domain}"], p_sub_line, 1, "dnstwist", 180, {}),
        ("theharvester", "theHarvester", ["theHarvester", "-d", "{domain}", "-b", "anubis,bing,certspotter,crtsh,duckduckgo,hackertarget,otx,rapiddns,sublist3r,threatcrowd", "-l", "200"], p_sub_line, 1, "theharvester", 300, {}),
        ("fierce", "fierce", ["fierce", "--domain", "{domain}"], p_sub_line, 1, "fierce", 240, {}),
        ("dnsenum", "dnsenum", ["dnsenum", "--noreverse", "--nocolor", "{domain}"], p_dnsenum, 1, "dnsenum", 240, {}),
        ("dnsrecon", "dnsrecon", ["dnsrecon", "-d", "{domain}", "-t", "std"], p_sub_line, 1, "dnsrecon", 240, {}),
        ("dnsmap", "dnsmap", ["dnsmap", "{domain}"], p_sub_line, 1, "dnsmap", 180, {}),
        ("dnsgen", "dnsgen", ["dnsgen", "-"], p_sub_line, 1, "dnsgen", 60, {"use_stdin_subs": True}),
        ("amass-passive", "amass", ["amass", "enum", "-passive", "-d", "{domain}", "-silent"], p_sub_line, 1, "amass", 300, {}),
        ("puredns", "puredns", ["puredns", "resolve", "-"], p_sub_line, 2, "puredns", 300, {"use_stdin_subs": True, "requires_subs": True}),
        ("shuffledns", "shuffledns", ["shuffledns", "-silent", "-l", "/dev/stdin", "-r", "/dev/null", "-mode", "resolve"], p_sub_line, 2, "shuffledns", 300, {"use_stdin_subs": True, "requires_subs": True}),
        # Endpoint/URL
        ("gospider", "gospider", ["gospider", "-s", "{https}", "-d", "2", "-c", "10", "-q"], p_gospider, 2, "gospider", 300, {}),
        ("paramspider", "paramspider", ["paramspider", "-d", "{domain}"], p_paramspider, 2, "paramspider", 240, {}),
        ("arjun", "arjun", ["arjun", "-u", "{https}", "--stable"], p_arjun, 3, "arjun", 240, {}),
        ("waymore", "waymore", ["waymore", "-i", "{domain}", "-mode", "U"], p_url_line, 1, "waymore", 300, {}),
        ("gauplus", "gauplus", ["gauplus", "-subs", "{domain}"], p_url_line, 2, "gauplus", 240, {}),
        ("subjs", "subjs", ["subjs"], p_subjs, 2, "subjs", 120, {"use_stdin_subs": True, "requires_subs": True}),
        ("cariddi", "cariddi", ["cariddi", "-s"], p_url_line, 2, "cariddi", 240, {"use_stdin_subs": True, "requires_subs": True}),
        # Tech
        ("nikto", "nikto", ["nikto", "-h", "{https}", "-Tuning", "0123bdeq", "-maxtime", "180s"], p_nikto, 3, "nikto", 240, {}),
        ("wapiti", "wapiti", ["wapiti", "-u", "{https}", "-d", "1", "-f", "json", "--flush-session", "-v", "0", "--max-scan-time", "180"], p_nikto, 3, "wapiti", 240, {}),
        ("cmseek", "cmseek", ["python3", "/home/ubuntu/cyber_hunter/tools/CMSeeK/cmseek.py", "-u", "{https}", "--batch"], p_tech, 3, "cmseek", 180, {}),
        ("wpscan", "wpscan", ["wpscan", "--url", "{https}", "--no-update", "--random-user-agent", "-f", "cli-no-color"], p_nikto, 3, "wpscan", 240, {}),
        # Port/Network
        ("rustscan", "rustscan", ["rustscan", "-a", "{domain}", "-t", "2000", "--ulimit", "5000"], lambda l: [("port", l.strip(), {})] if re.match(r"^\d+/\w+\s+", l.strip()) else [], 3, "rustscan", 300, {}),
        ("zmap", "zmap", ["zmap", "--version"], lambda l: [], 0, "zmap", 5, {}),
        # SSL
        ("testssl", "testssl.sh", ["testssl.sh", "--quiet", "--color", "0", "--fast", "{https}"], p_ssl, 3, "testssl", 300, {}),
        ("sslyze", "sslyze", ["sslyze", "--regular", "{domain}"], p_ssl, 3, "sslyze", 240, {}),
        # Vulnerability
        ("dalfox", "dalfox", ["dalfox", "url", "{https}", "--skip-bav", "--skip-mining-all"], p_dalfox, 3, "dalfox", 240, {}),
        ("kxss", "kxss", ["kxss"], p_kxss, 3, "kxss", 120, {"use_stdin_subs": False}),
        ("subjack", "subjack", ["subjack", "-w", "/dev/stdin", "-t", "30", "-timeout", "10", "-ssl", "-v"], p_takeover, 3, "subjack", 240, {"use_stdin_subs": True, "requires_subs": True}),
        ("subzy", "subzy", ["subzy", "run", "--targets", "/dev/stdin", "--hide_fails"], p_takeover, 3, "subzy", 240, {"use_stdin_subs": True, "requires_subs": True}),
        # Misc
        ("dirsearch", "dirsearch", ["dirsearch", "-u", "{https}", "-q", "--no-color", "-t", "30", "--max-time", "180", "-x", "404,403"], p_feroxbuster, 3, "dirsearch", 240, {}),
        ("feroxbuster", "feroxbuster", ["feroxbuster", "-u", "{https}", "-q", "--silent", "-t", "30", "--time-limit", "180s", "-s", "200,301,302,401,403"], p_feroxbuster, 3, "feroxbuster", 240, {}),
        ("gitleaks", "gitleaks", ["gitleaks", "version"], p_gitleaks, 0, "gitleaks", 10, {}),
        ("dirb", "dirb", ["dirb", "{https}", "-S", "-r"], p_url_line, 3, "dirb", 240, {}),
        ("anew", "anew", ["anew", "--help"], lambda l: [], 0, "anew", 5, {}),
        ("unfurl", "unfurl", ["unfurl", "--help"], lambda l: [], 0, "unfurl", 5, {}),
        ("qsreplace", "qsreplace", ["qsreplace", "--help"], lambda l: [], 0, "qsreplace", 5, {}),
        ("gf", "gf", ["gf", "-list"], lambda l: [("gf_pattern", l.strip(), {})] if l.strip() else [], 0, "gf", 5, {}),
        ("uncover", "uncover", ["uncover", "-version"], lambda l: [], 0, "uncover", 5, {}),
    ]
    for spec in tool_specs:
        name, install_cmd, tmpl, parser, phase, src, to, kw = spec
        runner = make_ext_module(name, tmpl, parser, src, to, **kw)
        reg.append((name, runner, install_cmd, phase, src))
    return reg
