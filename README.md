# 🛡️ Cyber Hunter Master Mind

> **Autonomous reconnaissance & attack-surface intelligence platform — 100% free toolchain, zero API keys, zero logins.**

![License](https://img.shields.io/badge/license-MIT-7fffd4) ![Python](https://img.shields.io/badge/python-3.10+-7fffd4) ![FastAPI](https://img.shields.io/badge/FastAPI-0.115-ff6b3d) ![Status](https://img.shields.io/badge/status-active-7fffd4) ![Tools](https://img.shields.io/badge/recon_tools-100+-ff6b3d)

A blazing-fast, fully autonomous recon dashboard that orchestrates **100+ industry-standard reconnaissance tools** and streams every finding to a beautiful real-time WebSocket dashboard. Built for bug bounty hunters, pentesters, red teamers, and security researchers who want **enterprise-grade attack-surface visibility** without paying a cent or signing up for any service.

```
   ███████╗██╗   ██╗██████╗ ███████╗██████╗     ██╗  ██╗██╗   ██╗███╗   ██╗████████╗███████╗██████╗
   ██╔════╝╚██╗ ██╔╝██╔══██╗██╔════╝██╔══██╗    ██║  ██║██║   ██║████╗  ██║╚══██╔══╝██╔════╝██╔══██╗
   ██║      ╚████╔╝ ██████╔╝█████╗  ██████╔╝    ███████║██║   ██║██╔██╗ ██║   ██║   █████╗  ██████╔╝
   ██║       ╚██╔╝  ██╔══██╗██╔══╝  ██╔══██╗    ██╔══██║██║   ██║██║╚██╗██║   ██║   ██╔══╝  ██╔══██╗
   ╚██████╗   ██║   ██████╔╝███████╗██║  ██║    ██║  ██║╚██████╔╝██║ ╚████║   ██║   ███████╗██║  ██║
    ╚═════╝   ╚═╝   ╚═════╝ ╚══════╝╚═╝  ╚═╝    ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝   ╚═╝   ╚══════╝╚═╝  ╚═╝
                              :: m a s t e r _ m i n d ::
```

---

## ⚡ Demo & Highlights

🎯 **Single scan on `iana.org` discovered 16,660 findings across 41 categories in under 15 minutes — using 121 tool executions.**

✨ Watch the live stream pour in as 100+ tools execute in parallel — **subdomains, endpoints, IPs, DNS records, technologies, ports, vulnerabilities, WAF, CDN, certificates, WHOIS, secrets, takeovers, CORS misconfigs, security headers — all flowing into one unified dashboard.**

---

## 🚀 Why Cyber Hunter Master Mind?

| Feature                       | Cyber Hunter 🦾 | Manual recon 🖐️ | Paid SaaS 💸     |
|-------------------------------|:---------------:|:---------------:|:----------------:|
| 100% free, no API/login       |       ✅        |       ✅        |        ❌        |
| One-click multi-tool fusion   |       ✅        |       ❌        |        ✅        |
| Real-time WebSocket dashboard |       ✅        |       ❌        |   Sometimes      |
| 100+ tools orchestrated       |       ✅        |   manual setup  |   limited set    |
| Self-hosted, your VPS         |       ✅        |       ✅        |        ❌        |
| Dark cyber UI 😎              |       ✅        |       ❌        |   meh            |
| Exports (JSON/CSV/HTML)       |       ✅        |       ❌        |        ✅        |
| Cost                          |    **$0**       |     time 💀     |  $50–$500/mo     |

> If you're tired of pasting `subfinder | httpx | nuclei` in a loop and squinting at terminal output, this is your new best friend. 🙌

---

## 🧠 Features

- 🎯 **100+ recon modules** auto-installed & orchestrated — subfinder, httpx, dnsx, naabu, nuclei, katana, gau, waybackurls, assetfinder, findomain, hakrawler, ffuf, gobuster, nmap, masscan, rustscan, feroxbuster, dirsearch, wafw00f, whatweb, sslscan, testssl, sslyze, whois, dig, crt.sh, sublist3r, knockpy, dnstwist, theHarvester, fierce, dnsenum, dnsrecon, dnsmap, amass, puredns, shuffledns, gospider, paramspider, arjun, waymore, gauplus, subjs, cariddi, dalfox, kxss, subjack, subzy, nikto, wapiti, cmseek, gitleaks — plus **40 builtin Python modules** (CORS probe, security-header grader, host-header injection, admin/backup/.git/swagger/graphql probes, ASN-via-Cymru, BGPview, Shodan InternetDB, HackerTarget, AlienVault OTX, CommonCrawl, urlscan.io, Certspotter, AnubisDB, RapidDNS, takeover fingerprinting, JS endpoint+secret extractor, redirect tracer, cookie audit, zone-transfer, S3 bucket finder, …)
- ⚡ **Real-time WebSocket streaming** — every finding appears the instant it's discovered
- 🗂️ **40+ categorized data types** — subdomain, endpoint, ip, ipv6, port, banner, service, technology, cname, cdn, waf, dns_a/aaaa/mx/ns/txt/soa/caa, email_spf/dmarc/dkim, status_code, title, server, whois, vulnerability, secret, bucket, takeover_candidate, cors, header, header_missing, cookie, http_method, admin_panel, exposed_path, git_exposure, env_exposure, backup_file, well_known, swagger, graphql, robots_path, bgp, asn, reverse_dns, redirect, host_header, js_endpoint, js_file, ssl_cert, ssl_protocol, ssl_cipher, wayback_snapshot, zone_transfer, favicon, protocol …
- 🎚️ **3 intensity modes**: `quick` (passive only) · `balanced` (passive + active probes) · `deep` (full + nuclei + nmap deep port scan)
- 💾 **SQLite-backed** — all scans persisted, queryable, resumable
- 📤 **Export to JSON / CSV / HTML** — instant report generation
- 🔍 **Live regex filter + categorized search** — pinpoint findings across thousands of results
- 🌑 **Cyberpunk dark UI** — JetBrains Mono, aquamarine/burnt-orange palette, grain texture, smooth animations
- 🛠️ **systemd service** — auto-restart, auto-start on boot
- 🔐 **Zero API keys, zero accounts, zero phone-home** — runs entirely on your hardware
- 🔁 **Idempotent dedup** — same finding from 5 tools is recorded once with source tracking

---

## 🏗️ Architecture

```
                                                ┌─────────────────────────┐
                                                │   Dark Cyber Dashboard  │
                                                │   (HTML/CSS/Vanilla JS) │
                                                └────────────┬────────────┘
                                                             │ WebSocket /ws
                                                             │
┌──────────────────┐                          ┌──────────────▼──────────────┐
│ 100+ recon tools │                          │      FastAPI Orchestrator   │
│ subfinder, httpx │ ◄────── asyncio ────────►│   • registry-driven phases  │
│ nuclei, katana,  │       subprocess         │   • dedup engine            │
│ dalfox, gitleaks │       streaming I/O      │   • WS broadcaster          │
│ + 40 builtins    │                          │   • REST API                │
└──────────────────┘                          └──────────────┬──────────────┘
                                                             │
                                                ┌────────────▼────────────┐
                                                │   SQLite (master.db)    │
                                                │   scans / findings /    │
                                                │   tool_runs             │
                                                └─────────────────────────┘
```

**Pipeline (3 phases per scan):**

1. **Passive discovery** — subfinder · assetfinder · findomain · amass · sublist3r · knockpy · dnstwist · theHarvester · fierce · dnsenum · dnsrecon · dnsmap · crt.sh · certspotter · anubisdb · rapiddns · hackertarget · alienvault_otx · archive.org · CommonCrawl · urlscan.io · ThreatCrowd · WHOIS · `dig` · DNS email records (SPF/DMARC/DKIM) · S3 bucket finder · wayback snapshots · zone-transfer probe
2. **Resolution & crawling** — dnsx · httpx · waybackurls · gau · gauplus · gospider · paramspider · waymore · subjs · cariddi · puredns · shuffledns · ASN (Cymru) · BGPview · Shodan InternetDB · reverse-DNS sweep · IPv6 sweep · CDN finder · port banner grabber · SSL cert inspector
3. **Active recon & vuln** — naabu/nmap/rustscan port scan · nuclei vuln templates · dalfox · kxss · subjack · subzy · nikto · wapiti · cmseek · sslyze · testssl · dirsearch · feroxbuster · dirb · katana · hakrawler · wafw00f · whatweb · security-header grader · CORS probe · HTTP method fuzzer · admin path probe · backup-file finder · .git/.svn exposure · robots/sitemap parser · well-known enum · swagger/graphql probe · takeover fingerprinter · JS endpoint & secret extractor · email harvester · host-header injection probe · redirect chain tracer · cookie analyzer · favicon hash · HTTP/2-3 detection · gitleaks

---

## 📦 Quick Start

### 1. Clone & install (one-shot installer)

```bash
git clone https://github.com/vikrant-project/cyber-hunter-master-mind.git
cd cyber-hunter-master-mind
chmod +x install.sh
./install.sh
```

The installer will:
- ✅ Install apt packages (nmap, masscan, rustscan, zmap, whois, dnsutils, nikto, dirb, wapiti, sqlmap, …)
- ✅ Install Go 1.22+ and 27 Go-based recon tools
- ✅ Install Python recon tools via pip (sublist3r, knockpy, dnstwist, sslyze, cmseek, dirhunt, arjun, photon, sherlock, holehe, waymore, paramspider, …)
- ✅ Clone source-only tools (LinkFinder, SecretFinder, CMSeeK, joomscan, dirsearch, testssl.sh, Sublist3r, sqlmap, commix, theHarvester, ParamSpider)
- ✅ Download standalone binaries (feroxbuster, gitleaks, amass, rustscan)
- ✅ Update nuclei-templates (8,000+ vuln checks)
- ✅ Create Python venv and install FastAPI

### 2. Start the service

```bash
# Option A — systemd (recommended for VPS):
sudo cp deploy/cyberhunter.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now cyberhunter

# Option B — direct (for local testing):
source venv/bin/activate
uvicorn backend.app:app --host 0.0.0.0 --port 8975
```

### 3. Open dashboard

Navigate to `http://<your-server-ip>:8975/`

> 💡 **Tip:** Open the relevant firewall/security-group port (8975) on your cloud provider.

### 4. Launch your first scan

Type a domain → pick intensity → hit **▶ INITIATE RECON** → watch the matrix rain. 🌧️

---

## 🧪 Example Output

```
iana.org       →   16,660 findings  ·  41 categories  ·  121 tool runs  ·  balanced scan
hackerone.com  →   25+ categories live (deep scan), thousands of endpoints + subdomains
example.com    →    3,161 subdomains  ·  1,328 endpoints  ·  29 IPs  ·  22 technologies
```

API examples:

```bash
# Discover full tool catalog
curl -s http://localhost:8975/api/health   | jq '.tool_count, .installed_count'
curl -s http://localhost:8975/api/tools    | jq '.tools[] | {name, installed, phase}'

# Trigger a scan
curl -X POST http://localhost:8975/api/scans \
  -H "Content-Type: application/json" \
  -d '{"domain":"target.com","intensity":"balanced"}'

# Get scan status + tool execution
curl http://localhost:8975/api/scans/<scan_id>

# Stream all findings (paginated, filterable)
curl "http://localhost:8975/api/scans/<scan_id>/findings?category=subdomain&limit=500"
curl "http://localhost:8975/api/scans/<scan_id>/findings?q=admin&limit=200"

# Export
curl http://localhost:8975/api/scans/<scan_id>/export.json -o report.json
curl http://localhost:8975/api/scans/<scan_id>/export.csv  -o report.csv
curl http://localhost:8975/api/scans/<scan_id>/export.html -o report.html
```

---

## 🔧 Tech Stack

- **Backend**: Python 3.10 · FastAPI · asyncio · WebSockets · SQLite
- **Frontend**: Vanilla HTML/CSS/JS (no build step, no npm install) · JetBrains Mono + Major Mono Display
- **Orchestration**: native `asyncio.subprocess` with line-buffered stdout streaming + concurrency-capped registry
- **Recon toolchain**: 100+ best-in-class open-source tools (see [TOOLS.md](TOOLS.md))
- **Storage**: SQLite (zero config, file-based) with deduplication unique constraint

---

## 🛡️ Legal & Ethics

⚠️ **Use only on assets you own or have explicit written authorization to test.** Unauthorized scanning of systems you don't own may violate computer-fraud laws in your jurisdiction (CFAA in the US, Computer Misuse Act in the UK, IT Act in India, etc.). The author assumes **zero liability** for misuse. 🙅

This tool is designed for:
- ✅ Bug bounty programs with explicit scope
- ✅ Authorized penetration tests
- ✅ Red-team exercises
- ✅ Your own infrastructure and CTF labs

---

## 🤝 Contributing

Pull requests welcome! Areas where help is appreciated:
- 🔌 More tool integrations (additional CMS scanners, mobile-app recon, cloud-specific modules)
- 📊 Chart.js dashboards for trend analysis
- 📄 PDF report generation
- 🌍 Multi-language UI

---

## 📜 License

MIT — see [LICENSE](LICENSE)

---

## 🌟 Star History

If this tool saved you time, smash that ⭐ button — it helps others discover it too! 💛

---

<p align="center">
  <i>Built with caffeine ☕, dark mode 🌑, and a healthy obsession with attack surfaces.</i>
</p>
