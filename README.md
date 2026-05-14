# Cyber Hunter Master Mind

An autonomous, browser-based reconnaissance dashboard that orchestrates
**102+ free / open-source recon modules** in three concurrent phases — passive
discovery, resolution & crawling, and active probing / vulnerability — and
streams every finding to a live dashboard over WebSocket.

> Dashboard: FastAPI (Python) + SQLite + vanilla JS/HTML.
> No API keys, no logins, no paid services. Everything runs locally on the VPS.

## Highlights

- **102 modules** spanning subdomain enumeration, DNS, OSINT, port scanning,
  TLS analysis, CMS / WAF fingerprinting, vulnerability scanning, secret
  hunting, cloud-bucket discovery, subdomain takeover, JS endpoint mining,
  HTTP misconfiguration probing, and more — see [`TOOLS.md`](TOOLS.md).
- Async orchestrator with phase / concurrency control (`backend/app.py`).
- 40+ self-implemented Python recon modules in `backend/extra_modules.py` for
  scenarios where no public CLI exists (CORS probe, host-header injection,
  redirect tracer, ASN-via-Cymru, BGP-via-bgpview, Shodan InternetDB,
  HackerTarget, AlienVault OTX, RapidDNS, Certspotter, AnubisDB, Common
  Crawl, urlscan.io, security-header grader, cookie audit, …).
- SQLite-backed findings with deduplication; export to JSON / CSV / HTML.
- Live WebSocket stream → dashboard renders every category dynamically.

## Quick start

```bash
git clone https://github.com/vikrant-project/cyber-hunter-master-mind.git
cd cyber-hunter-master-mind
bash install.sh                              # installs Go tools, Python deps, binaries
sudo systemctl restart cyberhunter           # (after copying systemd unit)
# Then visit: http://YOUR-VPS:8975/
```

## API

| Method | Endpoint | Purpose |
|--------|----------|---------|
| `GET`  | `/api/health` | Returns `{tool_count, installed_count, tools:{...}}` — currently 102 modules |
| `GET`  | `/api/tools`  | Full catalog (name, phase, category, installed) |
| `POST` | `/api/scans`  | Body `{domain, intensity: quick|balanced|deep}` |
| `GET`  | `/api/scans`  | Recent scans |
| `GET`  | `/api/scans/{id}` | Per-scan tool status + category stats |
| `GET`  | `/api/scans/{id}/findings?category=&q=` | Filterable findings |
| `GET`  | `/api/scans/{id}/export.json|.csv|.html` | Artifact export |
| `WS`   | `/ws` | Live stream (`finding`, `tool_status`, `scan_status` events) |

## Architecture

```
┌────────────────────────────────────────────────────────────┐
│ /api/scans  ──►  asyncio.create_task(run_scan)             │
│                              │                             │
│  Phase 1 (passive)  ◄────────┘                             │
│   • 22 legacy tools  (subfinder, findomain, crtsh, …)      │
│   • Phase-1 registry (theharvester, certspotter, …)        │
│                                                            │
│  Phase 2 (resolution & crawl)                              │
│   • dnsx, httpx, gau, waybackurls                          │
│   • Registry: subjs, gospider, cariddi, gauplus,           │
│     bgpview, shodan-internetdb, ssl_cert_info, …           │
│                                                            │
│  Phase 3 (active recon & vuln)                             │
│   • naabu / nmap / rustscan / nuclei / dalfox / kxss /     │
│     subjack / subzy / katana / hakrawler / wapiti / nikto  │
│   • Registry: 40 custom builtins (CORS, headers, backup,   │
│     git exposure, swagger, takeover, host-header, ...)     │
│                                                            │
│  All output → SQLite (findings, tool_runs) → WS broadcast  │
│  Frontend renders categorized findings live.               │
└────────────────────────────────────────────────────────────┘
```

## Local development

```bash
cd backend
../venv/bin/uvicorn app:app --reload --host 0.0.0.0 --port 8975
```

## Verification

```bash
curl -s http://127.0.0.1:8975/api/health | jq '.tool_count, .installed_count'
# → 102, 101
```

A balanced scan on `iana.org` typically produces **> 7000 findings** across
**30+ categories**. A deep scan on a sizeable target produces > 10000.

## Roadmap

- Wire `gf` patterns to filter URL findings into XSSi/SSRF/Open-Redirect buckets.
- Periodic scheduled re-scans + diff reporting.
- Per-finding severity scoring + CSV export with severity column.
- Integration with a static-site generator to render historical reports.

## License

MIT — see `LICENSE`.
