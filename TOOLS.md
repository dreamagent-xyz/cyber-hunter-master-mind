# Cyber Hunter Master Mind — Tool Catalog

This dashboard orchestrates **102 reconnaissance modules** across three phases.
All modules are **free / open-source / no-API-key**. Each is run automatically by
the FastAPI backend (`backend/app.py` + `backend/extra_modules.py`) and findings
stream to the dashboard over WebSocket.

Status of every tool can be queried live at `GET /api/health` and the full
catalog (with phase + category) at `GET /api/tools`.

---

## Phase 1 — Passive Discovery (subdomains, DNS, OSINT, CT logs)

| # | Tool | Type | Purpose |
|---|------|------|---------|
| 1 | subfinder | external | Passive subdomain enumeration (ProjectDiscovery) |
| 2 | assetfinder | external | Passive subdomain enumeration (Tomnomnom) |
| 3 | findomain | external | Fast passive subdomain finder |
| 4 | amass | external | OWASP Amass passive enum |
| 5 | amass-passive | external | Amass passive-only mode |
| 6 | sublist3r | external | Search-engine based subdomain enum |
| 7 | knockpy | external | Subdomain brute-force / discovery |
| 8 | dnstwist | external | Typo-squat / IDN homograph generator |
| 9 | theharvester | external | OSINT email / sub / IP gathering |
| 10 | fierce | external | DNS reconnaissance & zone walking |
| 11 | dnsenum | external | DNS records + brute force |
| 12 | dnsrecon | external | DNS enumeration via standard records |
| 13 | dnsmap | external | DNS subdomain brute force |
| 14 | dnsgen | external | Permutation-based subdomain generator |
| 15 | crtsh | builtin | crt.sh certificate-transparency scraper |
| 16 | whois | external | WHOIS record extractor |
| 17 | dig | external | A/AAAA/MX/NS/TXT/SOA/CNAME/CAA records |
| 18 | dns_email_records | builtin | SPF/DMARC/DKIM/CAA inspector |
| 19 | hackertarget_api | builtin | HackerTarget free recon endpoints |
| 20 | alienvault_otx | builtin | AlienVault OTX passive DNS / URLs |
| 21 | archive_org_scraper | builtin | Wayback Machine CDX API URL dump |
| 22 | common_crawl | builtin | CommonCrawl URL index search |
| 23 | urlscan_io | builtin | urlscan.io free domain search |
| 24 | threatcrowd_passive | builtin | ThreatCrowd domain report |
| 25 | rapiddns_scraper | builtin | RapidDNS subdomain scraper |
| 26 | certspotter | builtin | SSLMate Certspotter issuances |
| 27 | anubisdb | builtin | Anubis-DB free subdomain feed |
| 28 | dnsdumpster_scraper | builtin | DNSdumpster HTML scrape |
| 29 | viewdns_reverse_ip | builtin | ViewDNS reverse-IP scraper |
| 30 | dns_zone_transfer | builtin | AXFR attempt on each NS |
| 31 | wayback_snapshots | builtin | Wayback snapshot enumeration |
| 32 | s3_bucket_finder | builtin | Common-name S3 + GCS bucket probe |

## Phase 2 — Resolution, Crawling, Network Mapping

| # | Tool | Type | Purpose |
|---|------|------|---------|
| 33 | dnsx | external | DNS resolver (A/AAAA/MX/NS/TXT/CNAME) |
| 34 | httpx | external | HTTP probing + tech-detect + status |
| 35 | waybackurls | external | Wayback URL extractor |
| 36 | gau | external | getallurls aggregator |
| 37 | gauplus | external | Faster gau fork |
| 38 | gospider | external | Fast Go web spider |
| 39 | paramspider | external | URL parameter discovery |
| 40 | waymore | external | Multi-source archive URL extractor |
| 41 | subjs | external | JS file URL extractor from subdomain list |
| 42 | cariddi | external | Endpoint, secret, info scraper |
| 43 | puredns | external | Fast subdomain resolver |
| 44 | shuffledns | external | DNS resolution via massdns wrapper |
| 45 | asn_lookup_cymru | builtin | ASN via Team Cymru DNS service |
| 46 | bgpview_lookup | builtin | BGP prefix via bgpview.io API |
| 47 | reverse_dns_sweep | builtin | PTR sweep across resolved IPs |
| 48 | shodan_internetdb | builtin | Free Shodan InternetDB API |
| 49 | cdn_finder | builtin | Detect CDN provider from CNAME chain |
| 50 | ssl_cert_info | builtin | TLS handshake → cert/SAN/protocol/cipher |
| 51 | ipv6_sweep | builtin | AAAA enumeration of all subdomains |
| 52 | port_banner_grabber | builtin | Common-port TCP banner grab |

## Phase 3 — Active Probing, Vulnerability, Misconfig

| # | Tool | Type | Purpose |
|---|------|------|---------|
| 53 | naabu | external | Fast port scanner |
| 54 | nmap | external | Service version detection |
| 55 | masscan | external | High-rate port scanner |
| 56 | rustscan | external | Modern Rust port scanner |
| 57 | zmap | external | Internet-wide scanner |
| 58 | gobuster | external | Directory / DNS brute force |
| 59 | ffuf | external | Fast web fuzzer |
| 60 | feroxbuster | external | Recursive content discovery |
| 61 | dirsearch | external | Path / file discovery |
| 62 | dirb | external | Web content scanner |
| 63 | nuclei | external | Template-based vulnerability scanner |
| 64 | nikto | external | Web server scanner |
| 65 | wapiti | external | Web application vuln scanner |
| 66 | wpscan | external | WordPress security scanner |
| 67 | cmseek | external | CMS detection & vuln scanner |
| 68 | dalfox | external | XSS scanner |
| 69 | kxss | external | Quick reflected-XSS finder |
| 70 | arjun | external | HTTP parameter mining |
| 71 | subjack | external | Subdomain takeover scanner |
| 72 | subzy | external | Subdomain takeover (modern) |
| 73 | sslscan | external | SSL/TLS cipher scan |
| 74 | testssl | external | testssl.sh — comprehensive SSL audit |
| 75 | sslyze | external | SSL/TLS analyzer |
| 76 | wafw00f | external | WAF fingerprinting |
| 77 | whatweb | external | Web tech fingerprinting |
| 78 | katana | external | Headless web crawler |
| 79 | hakrawler | external | Fast web crawler |
| 80 | security_headers_grader | builtin | HTTP security headers audit |
| 81 | cors_probe | builtin | CORS misconfiguration probe |
| 82 | http_methods_fuzzer | builtin | Dangerous HTTP method detector |
| 83 | admin_path_probe | builtin | 80+ common admin/sensitive path probe |
| 84 | backup_file_finder | builtin | .bak/.old/.swp/.zip/.sql exposure |
| 85 | vcs_exposure_check | builtin | .git/.svn/.hg/.bzr/.DS_Store leaks |
| 86 | robots_sitemap_parser | builtin | robots.txt / sitemap parser + extract |
| 87 | well_known_enum | builtin | .well-known/* enumeration |
| 88 | swagger_graphql_finder | builtin | Swagger / OpenAPI / GraphQL introspection |
| 89 | subdomain_takeover_check | builtin | CNAME fingerprint takeover detector |
| 90 | js_endpoint_extractor | builtin | JS endpoint + secret regex extractor |
| 91 | email_harvester | builtin | Email harvest from contact/about pages |
| 92 | host_header_injection | builtin | Host / X-Forwarded-Host injection probe |
| 93 | redirect_chain_tracer | builtin | Multi-hop redirect chain analyzer |
| 94 | cookie_analyzer | builtin | HttpOnly/Secure/SameSite cookie audit |
| 95 | favicon_hash | builtin | favicon MD5 fingerprint |
| 96 | http_protocols | builtin | HTTP/2, HTTP/3 + alt-svc detection |
| 97 | gitleaks | external | Filesystem secret scanner |

## Helper / Pipeline tools (auto-detected in /api/health)

| # | Tool | Purpose |
|---|------|---------|
| 98 | anew | append unique lines |
| 99 | unfurl | URL part extractor |
| 100 | qsreplace | query-string replacer |
| 101 | gf | grep-friendly pattern matcher |
| 102 | uncover | API-driven host discovery |

---

### Categories produced (32+ during a balanced iana.org scan)

`subdomain` `endpoint` `ip` `ipv6` `cname` `dns_a` `dns_aaaa` `dns_mx` `dns_ns`
`dns_txt` `dns_soa` `dns_caa` `dns_record` `email_spf` `email_dmarc` `email_dkim`
`email_mx` `email_caa` `port` `banner` `service` `technology` `title` `server`
`cdn` `cookie` `header` `header_missing` `cors` `http_method` `http_methods`
`admin_panel` `exposed_path` `git_exposure` `env_exposure` `backup_file`
`well_known` `swagger` `graphql` `robots_path` `bgp` `asn` `reverse_dns`
`reverse_ip` `bucket` `vulnerability` `takeover_candidate` `secret`
`js_endpoint` `js_file` `parameter` `parameter_url` `whois` `email`
`favicon` `protocol` `redirect` `ssl_info` `ssl_cert` `ssl_protocol`
`ssl_cipher` `wayback_snapshot` `zone_transfer` `host_header`
`tag` `hosted_domain` `gf_pattern`
