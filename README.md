# 🛡️ Cyber Hunter Master Mind

> **Autonomous reconnaissance & attack-surface intelligence platform — 100% free toolchain, zero API keys, zero logins.**

![License](https://img.shields.io/badge/license-MIT-7fffd4) ![Python](https://img.shields.io/badge/python-3.10+-7fffd4) ![FastAPI](https://img.shields.io/badge/FastAPI-0.115-ff6b3d) ![Status](https://img.shields.io/badge/status-active-7fffd4) ![Tools](https://img.shields.io/badge/recon_tools-20+-ff6b3d)

A blazing-fast, fully autonomous recon dashboard that orchestrates **20+ industry-standard reconnaissance tools** and streams every finding to a beautiful real-time WebSocket dashboard. Built for bug bounty hunters, pentesters, red teamers, and security researchers who want **enterprise-grade attack-surface visibility** without paying a cent or signing up for any service.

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

🎯 **Single scan on `example.com` discovered 3,161 subdomains + 3,181 total findings in under 60 seconds.**

✨ Watch the live stream pour in as 20+ tools execute in parallel — **subdomains, endpoints, IPs, DNS records, technologies, ports, vulnerabilities, WAF, CDN, certificates, WHOIS — all flowing into one unified dashboard.**

---

## 🚀 Why Cyber Hunter Master Mind?

| Feature                       | Cyber Hunter 🦾 | Manual recon 🖐️ | Paid SaaS 💸     |
|-------------------------------|:---------------:|:---------------:|:----------------:|
| 100% free, no API/login       |       ✅        |       ✅        |        ❌        |
| One-click multi-tool fusion   |       ✅        |       ❌        |        ✅        |
| Real-time WebSocket dashboard |       ✅        |       ❌        |   Sometimes      |
| 20+ tools orchestrated        |       ✅        |   manual setup  |   limited set    |
| Self-hosted, your VPS         |       ✅        |       ✅        |        ❌        |
| Dark cyber UI 😎              |       ✅        |       ❌        |   meh            |
| Exports (JSON/CSV/HTML)       |       ✅        |       ❌        |        ✅        |
| Cost                          |    **$0**      |     time 💀     |  $50–$500/mo     |

> If you're tired of pasting `subfinder | httpx | nuclei` in a loop and squinting at terminal output, this is your new best friend. 🙌

---

## 🧠 Features

- 🎯 **20+ recon tools** auto-installed & orchestrated (subfinder, httpx, dnsx, naabu, nuclei, katana, gau, waybackurls, assetfinder, findomain, hakrawler, ffuf, gobuster, nmap, masscan, wafw00f, whatweb, sslscan, whois, dig, crt.sh, and more)
- ⚡ **Real-time WebSocket streaming** — every finding appears the instant it's discovered
- 🗂️ **19+ categorized data types** — subdomains, endpoints, IPs, IPv6, ports, services, technologies, CNAMEs, CDN, WAF, DNS records (A/AAAA/MX/NS/TXT/SOA/CAA), status codes, titles, servers, WHOIS, vulnerabilities
- 🎚️ **3 intensity modes**: `quick` (passive only) · `balanced` (passive + active probes) · `deep` (full + nuclei + nmap)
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
│ Subfinder, httpx │                          │      FastAPI Orchestrator   │
│ dnsx, naabu, ... │ ◄────── asyncio ────────►│   • dedup engine            │
│ nuclei, katana   │       subprocess         │   • WS broadcaster          │
│ + 14 more tools  │                          │   • REST API                │
└──────────────────┘                          └──────────────┬──────────────┘
                                                             │
                                                ┌────────────▼────────────┐
                                                │   SQLite (master.db)    │
                                                │   scans / findings /    │
                                                │   tool_runs             │
                                                └─────────────────────────┘
```

**Pipeline (3 phases per scan):**

1. **Passive subdomain discovery** — subfinder · assetfinder · findomain · amass · crt.sh · WHOIS · `dig` records
2. **Resolution & probing** — dnsx (A/AAAA/CNAME/MX/NS/TXT) · httpx (status/title/tech/cdn/server) · waybackurls · gau
3. **Active recon** *(balanced & deep)* — naabu/nmap port scan · nuclei vuln templates · wafw00f · whatweb · katana · hakrawler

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
- ✅ Install apt packages (nmap, masscan, whois, dnsutils, etc.)
- ✅ Install Go 1.22 and 17 Go-based recon tools
- ✅ Install Python recon tools (wafw00f, sslyze, fierce, arjun, dnsgen, uro)
- ✅ Download findomain binary
- ✅ Download SecLists wordlists
- ✅ Update nuclei templates (8,000+ vuln checks)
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
example.com    →    3,161 subdomains  ·  1,328 endpoints  ·  29 IPs  ·  22 technologies  ·  ~60s
hackerone.com  →    1,642 findings across 19 categories                                  ·  ~90s
```

API examples:

```bash
# Trigger a scan
curl -X POST http://localhost:8975/api/scans \
  -H "Content-Type: application/json" \
  -d '{"domain":"target.com","intensity":"balanced"}'

# Get scan status + tool execution
curl http://localhost:8975/api/scans/<scan_id>

# Stream all findings (paginated)
curl "http://localhost:8975/api/scans/<scan_id>/findings?category=subdomain&limit=500"

# Export
curl http://localhost:8975/api/scans/<scan_id>/export.json -o report.json
curl http://localhost:8975/api/scans/<scan_id>/export.csv  -o report.csv
curl http://localhost:8975/api/scans/<scan_id>/export.html -o report.html
```

---

## 🔧 Tech Stack

- **Backend**: Python 3.10 · FastAPI · asyncio · WebSockets · SQLite
- **Frontend**: Vanilla HTML/CSS/JS (no build step, no npm install) · JetBrains Mono + Major Mono Display
- **Orchestration**: native `asyncio.subprocess` with line-buffered stdout streaming
- **Recon toolchain**: 20+ best-in-class open-source tools (see [TOOLS.md](TOOLS.md))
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
- 🔌 More tool integrations (subjack for takeovers, S3 bucket enum, etc.)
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
