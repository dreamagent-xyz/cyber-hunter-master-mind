# 🧰 Toolchain Reference

Complete list of reconnaissance tools orchestrated by Cyber Hunter Master Mind. **All are free, open-source, and require zero API keys or authentication.**

## Subdomain Enumeration

| Tool          | Source                                                    | Purpose                                |
|---------------|-----------------------------------------------------------|----------------------------------------|
| subfinder     | github.com/projectdiscovery/subfinder                     | Passive multi-source enumeration       |
| assetfinder   | github.com/tomnomnom/assetfinder                          | Fast passive enum                      |
| findomain     | github.com/Findomain/Findomain                            | Cross-platform binary, multi-source    |
| amass         | github.com/owasp-amass/amass                              | In-depth passive (optional)            |
| crt.sh        | https://crt.sh (Certificate Transparency)                 | CT log mining via direct JSON API      |

## Resolution & HTTP Probing

| Tool         | Purpose                                                |
|--------------|--------------------------------------------------------|
| dnsx         | A/AAAA/CNAME/MX/NS/TXT/PTR/SOA resolution             |
| httpx        | Status code, title, tech, IP, CDN, server detection   |
| dig          | DNS lookups for primary records                       |
| whois        | Domain registration & registrar info                  |

## Endpoint / URL Discovery

| Tool         | Purpose                                |
|--------------|----------------------------------------|
| waybackurls  | Archive.org URL extraction             |
| gau          | Multi-source URL enumeration           |
| katana       | Modern crawler with JS parsing         |
| hakrawler    | Fast classic crawler                   |
| gospider     | Concurrent crawler (optional pipeline) |

## Port & Service Scanning

| Tool        | Purpose                                |
|-------------|----------------------------------------|
| nmap        | Service detection, version probing     |
| masscan     | Ultra-fast TCP port scanner            |
| naabu       | Fast TCP/UDP port discovery            |

## Vulnerability Scanning

| Tool   | Purpose                                                              |
|--------|----------------------------------------------------------------------|
| nuclei | 8,000+ community-maintained templates (CVEs, misconfigs, exposures) |
| nikto  | Classic web-server scanner                                          |

## Technology Detection

| Tool     | Purpose                                |
|----------|----------------------------------------|
| whatweb  | Fingerprinting plugins                 |
| wafw00f  | WAF identification                     |

## SSL / TLS Analysis

| Tool     | Purpose                                |
|----------|----------------------------------------|
| sslscan  | SSL/TLS cipher inspection              |
| sslyze   | TLS configuration analyzer             |

## Directory & Parameter Discovery

| Tool        | Purpose                            |
|-------------|------------------------------------|
| ffuf        | Modern fuzzer                      |
| gobuster    | Directory bruteforce               |
| dirb        | Classic content discovery          |
| arjun       | Parameter discovery                |

## DNS Recon

| Tool       | Purpose                             |
|------------|-------------------------------------|
| dnsenum    | DNS enumeration                     |
| dnsrecon   | DNS reconnaissance                  |
| fierce     | DNS scanner                         |
| dnsgen     | Subdomain permutation generation    |

## Utilities

| Tool       | Purpose                                |
|------------|----------------------------------------|
| unfurl     | URL parsing                            |
| qsreplace  | Query-string manipulation              |
| uro        | URL filtering / deduplication          |
| subjs      | JS file discovery                      |
| exiftool   | Metadata extraction                    |
| traceroute | Network path                           |
| mtr        | Network diagnostic                     |

---

> Don't see your favorite tool? Open a PR — the orchestrator makes adding new modules a 10-line change in `backend/app.py`.
