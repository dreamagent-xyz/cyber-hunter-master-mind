"""
Cyber Hunter Master Mind — FastAPI Backend (v2 — expanded to 100+ tools/modules)
"""
import asyncio
import json
import os
import re
import sqlite3
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

ROOT = Path("/home/ubuntu/cyber_hunter")
RESULTS = ROOT / "results"
SCANS = ROOT / "scans"
LOGS = ROOT / "logs"
DB_PATH = ROOT / "master_database.sqlite"
DASHBOARD = ROOT / "dashboard"
for p in (RESULTS, SCANS, LOGS, DASHBOARD):
    p.mkdir(parents=True, exist_ok=True)

PATH_EXTRA = "/home/ubuntu/go/bin:/home/ubuntu/cyber_hunter/bin:/home/ubuntu/cyber_hunter/tools/bin:/home/ubuntu/.local/bin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
os.environ["PATH"] = PATH_EXTRA + ":" + os.environ.get("PATH", "")

# --- DB ---
def get_db():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS scans (id TEXT PRIMARY KEY, domain TEXT, status TEXT,
        started_at TEXT, finished_at TEXT, stats TEXT);
    CREATE TABLE IF NOT EXISTS findings (id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id TEXT, category TEXT, value TEXT, meta TEXT, source TEXT, ts TEXT,
        UNIQUE(scan_id, category, value));
    CREATE INDEX IF NOT EXISTS idx_find_scan ON findings(scan_id);
    CREATE INDEX IF NOT EXISTS idx_find_cat ON findings(category);
    CREATE TABLE IF NOT EXISTS tool_runs (id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id TEXT, tool TEXT, status TEXT, started_at TEXT, finished_at TEXT,
        output_file TEXT, items_found INTEGER DEFAULT 0, error TEXT);
    """)
    conn.commit()
    conn.close()
init_db()

# --- WS ---
class WSManager:
    def __init__(self):
        self.connections: list[WebSocket] = []
        self.lock = asyncio.Lock()
    async def connect(self, ws):
        await ws.accept()
        async with self.lock:
            self.connections.append(ws)
    async def disconnect(self, ws):
        async with self.lock:
            if ws in self.connections:
                self.connections.remove(ws)
    async def broadcast(self, message):
        data = json.dumps(message, default=str)
        dead = []
        for ws in list(self.connections):
            try:
                await ws.send_text(data)
            except Exception:
                dead.append(ws)
        for ws in dead:
            await self.disconnect(ws)
ws_manager = WSManager()

class ScanRequest(BaseModel):
    domain: str
    intensity: Optional[str] = "balanced"

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$")

def now_iso():
    return datetime.now(timezone.utc).isoformat()

def safe_domain(d: str) -> str:
    d = d.strip().lower()
    d = re.sub(r"^https?://", "", d)
    d = d.split("/")[0]
    if not DOMAIN_RE.match(d):
        raise HTTPException(400, f"Invalid domain: {d}")
    return d

async def save_finding(scan_id, category, value, source="", meta=None):
    value = (value or "").strip()
    if not value:
        return False
    conn = get_db()
    try:
        conn.execute("INSERT OR IGNORE INTO findings (scan_id, category, value, meta, source, ts) VALUES (?,?,?,?,?,?)",
                     (scan_id, category, value[:2000], json.dumps(meta or {}), source, now_iso()))
        changed = conn.total_changes
        conn.commit()
    finally:
        conn.close()
    if changed:
        await ws_manager.broadcast({"type": "finding", "scan_id": scan_id, "category": category,
                                    "value": value, "source": source, "meta": meta or {}, "ts": now_iso()})
        return True
    return False

async def update_tool(scan_id, tool, **fields):
    conn = get_db()
    try:
        if "started_at" in fields and "id" not in fields:
            cur = conn.execute("INSERT INTO tool_runs (scan_id, tool, status, started_at) VALUES (?,?,?,?)",
                               (scan_id, tool, fields.get("status", "running"), fields["started_at"]))
            tool_id = cur.lastrowid
            conn.commit()
            return tool_id
        else:
            sets = ", ".join(f"{k}=?" for k in fields if k != "id")
            vals = [fields[k] for k in fields if k != "id"]
            vals.append(fields["id"])
            conn.execute(f"UPDATE tool_runs SET {sets} WHERE id=?", vals)
            conn.commit()
    finally:
        conn.close()

async def which(tool: str) -> bool:
    try:
        proc = await asyncio.create_subprocess_exec("which", tool,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        out, _ = await proc.communicate()
        return bool(out.strip())
    except Exception:
        return False

async def run_cmd(scan_id, tool, cmd, parser, source, category_map=None,
                  timeout=600, stdin_data=None):
    started = now_iso()
    tool_id = await update_tool(scan_id, tool, status="running", started_at=started)
    await ws_manager.broadcast({"type": "tool_status", "scan_id": scan_id, "tool": tool, "status": "running"})
    out_file = SCANS / scan_id / f"{tool}.out"
    out_file.parent.mkdir(parents=True, exist_ok=True)
    found = 0
    error_msg = None
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            stdin=asyncio.subprocess.PIPE if stdin_data is not None else None)
        if stdin_data is not None and proc.stdin:
            try:
                proc.stdin.write(stdin_data)
                proc.stdin.close()
            except Exception:
                pass
        with open(out_file, "wb") as f_out:
            async def reader():
                nonlocal found
                assert proc.stdout
                while True:
                    line = await proc.stdout.readline()
                    if not line:
                        break
                    f_out.write(line)
                    txt = line.decode("utf-8", errors="ignore").rstrip("\n")
                    try:
                        items = parser(txt) or []
                    except Exception:
                        items = []
                    for cat, val, meta in items:
                        if await save_finding(scan_id, cat, val, source=source, meta=meta):
                            found += 1
            try:
                await asyncio.wait_for(reader(), timeout=timeout)
            except asyncio.TimeoutError:
                error_msg = "timeout"
                try:
                    proc.kill()
                except Exception:
                    pass
        await proc.wait()
        status = "done" if proc.returncode == 0 and not error_msg else ("timeout" if error_msg else "error")
    except FileNotFoundError:
        status = "missing"
        error_msg = f"tool not installed: {cmd[0]}"
    except Exception as e:
        status = "error"
        error_msg = str(e)[:500]
    await update_tool(scan_id, tool, id=tool_id, status=status, finished_at=now_iso(),
                      output_file=str(out_file), items_found=found, error=error_msg or "")
    await ws_manager.broadcast({"type": "tool_status", "scan_id": scan_id, "tool": tool,
                                "status": status, "items_found": found, "error": error_msg or ""})
    return found

# --- Parsers (original) ---
SUB_RE = re.compile(r"^[a-zA-Z0-9._-]+\.[a-zA-Z]{2,}$")
def p_subdomain(line):
    line = line.strip().lower().lstrip("*.")
    if SUB_RE.match(line):
        return [("subdomain", line, {})]
    return []
def p_httpx(line):
    try: d = json.loads(line)
    except Exception: return []
    out = []
    url = d.get("url") or d.get("input")
    if url: out.append(("endpoint", url, {"status": d.get("status_code"), "title": d.get("title")}))
    if d.get("host"): out.append(("ip", d["host"], {"source_url": url}))
    for t in d.get("tech", []) or []: out.append(("technology", t, {"url": url}))
    sc = d.get("status_code")
    if sc: out.append(("status_code", f"{url} -> {sc}", {"status": sc, "url": url}))
    title = d.get("title")
    if title: out.append(("title", title, {"url": url}))
    server = d.get("webserver")
    if server: out.append(("server", server, {"url": url}))
    for c in (d.get("cname") or []) if isinstance(d.get("cname"), list) else ([d.get("cname")] if d.get("cname") else []):
        out.append(("cname", c, {"url": url}))
    cdn = d.get("cdn_name") or d.get("cdn")
    if cdn: out.append(("cdn", str(cdn), {"url": url}))
    return out
def p_dnsx(line):
    try: d = json.loads(line)
    except Exception: return []
    out, host = [], d.get("host")
    for a in d.get("a", []) or []:
        out += [("ip", a, {"host": host}), ("dns_a", f"{host} -> {a}", {"host": host})]
    for a in d.get("aaaa", []) or []: out.append(("ipv6", a, {"host": host}))
    for c in d.get("cname", []) or []: out.append(("cname", c, {"host": host}))
    for m in d.get("mx", []) or []: out.append(("dns_mx", str(m), {"host": host}))
    for n in d.get("ns", []) or []: out.append(("dns_ns", str(n), {"host": host}))
    for t in d.get("txt", []) or []: out.append(("dns_txt", str(t)[:300], {"host": host}))
    return out
def p_nuclei(line):
    try: d = json.loads(line)
    except Exception: return []
    info = d.get("info", {}) or {}
    sev = info.get("severity", "info")
    name = info.get("name") or d.get("template-id", "")
    host = d.get("host") or d.get("matched-at", "")
    return [("vulnerability", f"[{sev}] {name} @ {host}", {"severity": sev, "host": host, "template": d.get("template-id")})]
def p_naabu(line):
    if ":" in line: return [("port", line.strip(), {})]
    return []
def p_url(line):
    line = line.strip()
    if line.startswith("http"): return [("endpoint", line, {})]
    return []
def p_whatweb(line):
    out = []
    if not line.strip(): return out
    for name, val in re.findall(r"([A-Z][A-Za-z0-9_-]+)(?:\[([^\]]+)\])?", line):
        if name in ("HTTPServer", "X-Powered-By", "WebServer", "JQuery", "Bootstrap", "PHP",
                    "WordPress", "Apache", "Nginx", "IIS", "ASP-NET", "Cloudflare", "Drupal", "Joomla"):
            out.append(("technology", f"{name}{':' + val if val else ''}", {}))
    return out
def p_wafw00f(line):
    m = re.search(r"is behind (.+) WAF", line)
    if m: return [("waf", m.group(1).strip(), {})]
    m2 = re.search(r"identified as (.+) ", line)
    if m2 and "WAF" in line: return [("waf", m2.group(1).strip(), {})]
    return []
def p_nmap(line):
    m = re.match(r"^(\d+)/(tcp|udp)\s+open\s+(\S+)(?:\s+(.*))?", line.strip())
    if m:
        port, proto, svc, ver = m.groups()
        return [("port", f"{port}/{proto}", {"service": svc, "version": ver or ""}),
                ("service", f"{svc} ({port}/{proto})", {"version": ver or ""})]
    return []

# --- Phase 1 passive ---
async def crtsh_passive(scan_id, domain):
    import urllib.request, ssl
    started = now_iso()
    tool_id = await update_tool(scan_id, "crtsh", status="running", started_at=started)
    await ws_manager.broadcast({"type": "tool_status", "scan_id": scan_id, "tool": "crtsh", "status": "running"})
    found, err, data = 0, "", None
    ctx_ = ssl.create_default_context()
    for attempt in range(4):
        try:
            url = f"https://crt.sh/?q=%25.{domain}&output=json"
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 CyberHunter/2.0", "Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=90, context=ctx_) as r:
                body = r.read()
            if not body.strip():
                err = "empty_response"; await asyncio.sleep(2 + attempt*3); continue
            data = json.loads(body.decode("utf-8", errors="ignore"))
            err = ""; break
        except Exception as e:
            err = str(e)[:300]; await asyncio.sleep(2 + attempt*3)
    if data:
        seen = set()
        for entry in data:
            for nv in (entry.get("name_value") or "").split("\n"):
                sub = nv.strip().lower().lstrip("*.")
                if sub.endswith(domain) and sub not in seen and SUB_RE.match(sub):
                    seen.add(sub)
                    if await save_finding(scan_id, "subdomain", sub, source="crtsh"):
                        found += 1
    await update_tool(scan_id, "crtsh", id=tool_id, status="done" if data else "error",
                      finished_at=now_iso(), items_found=found, error=err)
    await ws_manager.broadcast({"type": "tool_status", "scan_id": scan_id, "tool": "crtsh",
                                "status": "done" if data else "error", "items_found": found, "error": err})

async def whois_lookup(scan_id, domain):
    tool_id = await update_tool(scan_id, "whois", status="running", started_at=now_iso())
    await ws_manager.broadcast({"type": "tool_status", "scan_id": scan_id, "tool": "whois", "status": "running"})
    found = 0
    try:
        proc = await asyncio.create_subprocess_exec("whois", domain,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=30)
        text = out.decode("utf-8", errors="ignore")
        keys = ["Registrar:", "Registrant", "Creation Date:", "Updated Date:", "Registry Expiry Date:",
                "Name Server:", "Domain Status:", "Registrant Country:", "Registrant Organization:"]
        for line in text.splitlines():
            for k in keys:
                if k.lower() in line.lower():
                    if await save_finding(scan_id, "whois", line.strip(), source="whois"):
                        found += 1
                    break
    except Exception: pass
    await update_tool(scan_id, "whois", id=tool_id, status="done", finished_at=now_iso(), items_found=found)
    await ws_manager.broadcast({"type": "tool_status", "scan_id": scan_id, "tool": "whois", "status": "done", "items_found": found})

async def dig_records(scan_id, domain):
    tool_id = await update_tool(scan_id, "dig", status="running", started_at=now_iso())
    found = 0
    for rtype in ["A","AAAA","MX","NS","TXT","SOA","CNAME","CAA"]:
        try:
            proc = await asyncio.create_subprocess_exec("dig", domain, rtype, "+short",
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=15)
            for line in out.decode().splitlines():
                v = line.strip()
                if v:
                    if await save_finding(scan_id, f"dns_{rtype.lower()}", v, source="dig"):
                        found += 1
        except Exception: pass
    await update_tool(scan_id, "dig", id=tool_id, status="done", finished_at=now_iso(), items_found=found)
    await ws_manager.broadcast({"type": "tool_status", "scan_id": scan_id, "tool": "dig", "status": "done", "items_found": found})

async def list_subdomains(scan_id):
    conn = get_db()
    rows = conn.execute("SELECT value FROM findings WHERE scan_id=? AND category='subdomain'", (scan_id,)).fetchall()
    conn.close()
    return sorted({r["value"] for r in rows})

# --- New module integration ---
from backend import extra_modules as XM

class ModuleCtx:
    """Context object passed to extra modules."""
    def __init__(self, scan_id, domain, intensity):
        self.scan_id = scan_id
        self.domain = domain
        self.intensity = intensity
        self.subdomains: list[str] = []
        self.http_urls: list[str] = []
    async def save(self, category, value, source, meta=None):
        return await save_finding(self.scan_id, category, value, source=source, meta=meta)
    async def run_cmd(self, tool, cmd, parser, source, timeout=300, stdin_data=None):
        return await run_cmd(self.scan_id, tool, cmd, parser, source, timeout=timeout, stdin_data=stdin_data)
    async def which(self, tool):
        return await which(tool)

# Build registry once
REGISTRY = XM.build_registry(XM.make_tool_runner)

async def run_module_safely(ctx: ModuleCtx, name, runner):
    """Wrap each module call with broadcast status & tool_runs entry."""
    started = now_iso()
    tool_id = await update_tool(ctx.scan_id, name, status="running", started_at=started)
    await ws_manager.broadcast({"type": "tool_status", "scan_id": ctx.scan_id, "tool": name, "status": "running"})
    found = 0
    err = ""
    status = "done"
    try:
        found = await asyncio.wait_for(runner(ctx), timeout=400)
    except asyncio.TimeoutError:
        err = "timeout"; status = "timeout"
    except FileNotFoundError as e:
        err = f"missing: {e}"; status = "missing"
    except Exception as e:
        err = str(e)[:300]; status = "error"
    await update_tool(ctx.scan_id, name, id=tool_id, status=status, finished_at=now_iso(),
                      items_found=found, error=err)
    await ws_manager.broadcast({"type": "tool_status", "scan_id": ctx.scan_id, "tool": name,
                                "status": status, "items_found": found, "error": err})

async def run_phase(ctx: ModuleCtx, phase: int, concurrency: int = 8):
    """Run all registry entries for a given phase, capped concurrency."""
    tasks = []
    sem = asyncio.Semaphore(concurrency)
    async def gated(name, runner):
        async with sem:
            await run_module_safely(ctx, name, runner)
    for name, runner, install_cmd, p, cat in REGISTRY:
        if p != phase:
            continue
        # Skip uninstalled external tool wrappers silently to avoid bloating tool_runs
        if install_cmd is not None:
            if not await which(install_cmd):
                # Still emit a missing status quickly so dashboard sees it
                tool_id = await update_tool(ctx.scan_id, name, status="missing", started_at=now_iso(),
                                            finished_at=now_iso(), error=f"not installed: {install_cmd}")
                await ws_manager.broadcast({"type": "tool_status", "scan_id": ctx.scan_id, "tool": name,
                                            "status": "missing", "items_found": 0, "error": f"not installed: {install_cmd}"})
                continue
        tasks.append(gated(name, runner))
    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)

# --- Main orchestrator ---
async def run_scan(scan_id, domain, intensity):
    conn = get_db()
    conn.execute("UPDATE scans SET status=? WHERE id=?", ("running", scan_id))
    conn.commit(); conn.close()
    await ws_manager.broadcast({"type": "scan_status", "scan_id": scan_id, "status": "running", "domain": domain})

    ctx = ModuleCtx(scan_id, domain, intensity)

    # Phase 1: passive
    p1 = []
    if await which("subfinder"):
        p1.append(run_cmd(scan_id, "subfinder", ["subfinder", "-d", domain, "-all", "-silent"],
                          p_subdomain, "subfinder", timeout=300))
    if await which("assetfinder"):
        p1.append(run_cmd(scan_id, "assetfinder", ["assetfinder", "--subs-only", domain],
                          p_subdomain, "assetfinder", timeout=120))
    if await which("findomain"):
        p1.append(run_cmd(scan_id, "findomain", ["findomain", "-t", domain, "--quiet"],
                          p_subdomain, "findomain", timeout=180))
    if await which("amass"):
        p1.append(run_cmd(scan_id, "amass", ["amass", "enum", "-passive", "-d", domain, "-silent"],
                          p_subdomain, "amass", timeout=240))
    p1.append(crtsh_passive(scan_id, domain))
    p1.append(whois_lookup(scan_id, domain))
    p1.append(dig_records(scan_id, domain))
    await asyncio.gather(*p1, return_exceptions=True)
    await run_phase(ctx, 1, concurrency=8)

    # Phase 2: resolve + crawl
    ctx.subdomains = await list_subdomains(scan_id)
    if not ctx.subdomains:
        ctx.subdomains = [domain]
    subs_input = "\n".join(ctx.subdomains).encode()

    p2 = []
    if await which("dnsx"):
        p2.append(run_cmd(scan_id, "dnsx",
            ["dnsx", "-silent", "-resp", "-a", "-aaaa", "-cname", "-mx", "-ns", "-txt", "-json"],
            p_dnsx, "dnsx", timeout=600, stdin_data=subs_input))
    if await which("httpx"):
        p2.append(run_cmd(scan_id, "httpx",
            ["httpx", "-silent", "-json", "-title", "-tech-detect", "-status-code", "-ip",
             "-cname", "-cdn", "-server", "-ports", "80,443,8080,8443,8000,8888"],
            p_httpx, "httpx", timeout=900, stdin_data=subs_input))
    if await which("waybackurls"):
        p2.append(run_cmd(scan_id, "waybackurls", ["waybackurls"], p_url, "waybackurls",
                          timeout=300, stdin_data=domain.encode()))
    if await which("gau"):
        p2.append(run_cmd(scan_id, "gau", ["gau", "--subs", domain], p_url, "gau", timeout=600))
    await asyncio.gather(*p2, return_exceptions=True)
    await run_phase(ctx, 2, concurrency=6)

    # refresh subs after phase2
    ctx.subdomains = await list_subdomains(scan_id) or ctx.subdomains

    # Phase 3: active recon & vuln
    p3 = []
    if intensity in ("balanced", "deep") and await which("naabu"):
        p3.append(run_cmd(scan_id, "naabu",
            ["naabu", "-silent", "-tp", "100", "-host", domain], p_naabu, "naabu", timeout=600))
    if intensity == "deep" and await which("nuclei"):
        nuclei_targets = ctx.subdomains[:50]
        nuclei_stdin = "\n".join(f"https://{s}" if not s.startswith("http") else s for s in nuclei_targets).encode()
        p3.append(run_cmd(scan_id, "nuclei",
            ["nuclei", "-silent", "-jsonl", "-severity", "low,medium,high,critical",
             "-rate-limit", "150", "-c", "25", "-timeout", "8", "-disable-update-check"],
            p_nuclei, "nuclei", timeout=1800, stdin_data=nuclei_stdin))
    if await which("wafw00f"):
        p3.append(run_cmd(scan_id, "wafw00f", ["wafw00f", f"https://{domain}"], p_wafw00f, "wafw00f", timeout=120))
    if await which("whatweb"):
        p3.append(run_cmd(scan_id, "whatweb",
            ["whatweb", "--color=never", "--no-errors", f"https://{domain}"], p_whatweb, "whatweb", timeout=120))
    if intensity == "deep" and await which("nmap"):
        p3.append(run_cmd(scan_id, "nmap",
            ["nmap", "-sV", "-T4", "--top-ports", "1000", "--open", domain], p_nmap, "nmap", timeout=900))
    if await which("katana"):
        p3.append(run_cmd(scan_id, "katana",
            ["katana", "-silent", "-u", f"https://{domain}", "-d", "2", "-jc"], p_url, "katana", timeout=600))
    if await which("hakrawler"):
        p3.append(run_cmd(scan_id, "hakrawler", ["hakrawler", "-d", "2"], p_url, "hakrawler",
                          timeout=300, stdin_data=f"https://{domain}".encode()))
    await asyncio.gather(*p3, return_exceptions=True)
    await run_phase(ctx, 3, concurrency=6)

    stats = await scan_stats(scan_id)
    conn = get_db()
    conn.execute("UPDATE scans SET status=?, finished_at=?, stats=? WHERE id=?",
                 ("completed", now_iso(), json.dumps(stats), scan_id))
    conn.commit(); conn.close()
    await write_artifacts(scan_id, domain)
    await ws_manager.broadcast({"type": "scan_status", "scan_id": scan_id, "status": "completed",
                                "domain": domain, "stats": stats})

async def scan_stats(scan_id):
    conn = get_db()
    rows = conn.execute("SELECT category, COUNT(*) c FROM findings WHERE scan_id=? GROUP BY category", (scan_id,)).fetchall()
    conn.close()
    return {r["category"]: r["c"] for r in rows}

async def write_artifacts(scan_id, domain):
    out_dir = RESULTS / scan_id
    out_dir.mkdir(parents=True, exist_ok=True)
    conn = get_db()
    rows = conn.execute("SELECT category, value, meta, source, ts FROM findings WHERE scan_id=?", (scan_id,)).fetchall()
    by_cat = {}
    for r in rows:
        by_cat.setdefault(r["category"], []).append({
            "value": r["value"], "source": r["source"],
            "meta": json.loads(r["meta"] or "{}"), "ts": r["ts"]})
    conn.close()
    (out_dir / "comprehensive_report.json").write_text(json.dumps({
        "scan_id": scan_id, "domain": domain, "generated_at": now_iso(),
        "categories": {k: len(v) for k, v in by_cat.items()}, "data": by_cat
    }, indent=2, default=str))
    for cat in ("subdomain", "endpoint", "ip", "port", "technology", "vulnerability"):
        items = sorted({i["value"] for i in by_cat.get(cat, [])})
        (out_dir / f"all_{cat}s.txt").write_text("\n".join(items))
    import csv
    with open(out_dir / "findings.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["category", "value", "source", "ts"])
        for cat, items in by_cat.items():
            for i in items:
                w.writerow([cat, i["value"], i["source"], i["ts"]])

# --- Health tools list ---
LEGACY_TOOLS = [
    ("subfinder", "subfinder"), ("httpx", "httpx"), ("nuclei", "nuclei"), ("dnsx", "dnsx"),
    ("naabu", "naabu"), ("katana", "katana"), ("hakrawler", "hakrawler"), ("amass", "amass"),
    ("assetfinder", "assetfinder"), ("findomain", "findomain"), ("waybackurls", "waybackurls"),
    ("gau", "gau"), ("nmap", "nmap"), ("masscan", "masscan"), ("whois", "whois"),
    ("dig", "dig"), ("whatweb", "whatweb"), ("wafw00f", "wafw00f"), ("gobuster", "gobuster"),
    ("ffuf", "ffuf"), ("sslscan", "sslscan"), ("crtsh", None),  # crtsh = builtin, no install check
]

@asynccontextmanager
async def lifespan(app: FastAPI):
    yield

app = FastAPI(title="Cyber Hunter Master Mind", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

@app.get("/api/health")
async def health():
    """Return rich health: full list of tools with installed status + categorized counts."""
    tools = {}
    # legacy + crtsh
    for name, install_cmd in LEGACY_TOOLS:
        tools[name] = True if install_cmd is None else await which(install_cmd)
    # registry
    for name, runner, install_cmd, phase, cat in REGISTRY:
        if install_cmd is None:
            tools[name] = True  # builtin python module
        else:
            tools[name] = await which(install_cmd)
    total = len(tools)
    installed = sum(1 for v in tools.values() if v)
    return {"status": "ok", "tools": tools, "tool_count": total,
            "installed_count": installed, "ts": now_iso()}

@app.get("/api/tools")
async def tools_detail():
    """Full tool catalog with phase + category info."""
    out = []
    for name, install_cmd in LEGACY_TOOLS:
        out.append({"name": name, "type": "legacy",
                    "installed": True if install_cmd is None else await which(install_cmd),
                    "phase": 1, "install_cmd": install_cmd or "builtin"})
    for name, runner, install_cmd, phase, cat in REGISTRY:
        out.append({"name": name, "type": "builtin" if install_cmd is None else "external",
                    "installed": True if install_cmd is None else await which(install_cmd),
                    "phase": phase, "category": cat, "install_cmd": install_cmd or "builtin"})
    return {"count": len(out), "tools": out}

@app.post("/api/scans")
async def create_scan(req: ScanRequest):
    domain = safe_domain(req.domain)
    scan_id = uuid.uuid4().hex[:12]
    conn = get_db()
    conn.execute("INSERT INTO scans (id, domain, status, started_at, stats) VALUES (?,?,?,?,?)",
                 (scan_id, domain, "queued", now_iso(), "{}"))
    conn.commit(); conn.close()
    asyncio.create_task(run_scan(scan_id, domain, req.intensity or "balanced"))
    await ws_manager.broadcast({"type": "scan_status", "scan_id": scan_id, "status": "queued", "domain": domain})
    return {"scan_id": scan_id, "domain": domain, "status": "queued"}

@app.get("/api/scans")
async def list_scans():
    conn = get_db()
    rows = conn.execute("SELECT * FROM scans ORDER BY started_at DESC LIMIT 50").fetchall()
    conn.close()
    return [dict(r) for r in rows]

@app.get("/api/scans/{scan_id}")
async def get_scan(scan_id):
    conn = get_db()
    s = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    if not s:
        conn.close(); raise HTTPException(404, "Scan not found")
    tools = conn.execute("SELECT * FROM tool_runs WHERE scan_id=? ORDER BY id", (scan_id,)).fetchall()
    stats_rows = conn.execute("SELECT category, COUNT(*) c FROM findings WHERE scan_id=? GROUP BY category", (scan_id,)).fetchall()
    conn.close()
    return {"scan": dict(s), "tools": [dict(t) for t in tools],
            "stats": {r["category"]: r["c"] for r in stats_rows}}

@app.get("/api/scans/{scan_id}/findings")
async def get_findings(scan_id, category: Optional[str] = None, q: Optional[str] = None, limit: int = 2000):
    conn = get_db()
    sql = "SELECT category, value, source, meta, ts FROM findings WHERE scan_id=?"
    args = [scan_id]
    if category: sql += " AND category=?"; args.append(category)
    if q: sql += " AND value LIKE ?"; args.append(f"%{q}%")
    sql += " ORDER BY id DESC LIMIT ?"; args.append(limit)
    rows = conn.execute(sql, args).fetchall()
    conn.close()
    return [{"category": r["category"], "value": r["value"], "source": r["source"],
             "meta": json.loads(r["meta"] or "{}"), "ts": r["ts"]} for r in rows]

@app.get("/api/scans/{scan_id}/export.json")
async def export_json(scan_id):
    f = RESULTS / scan_id / "comprehensive_report.json"
    if not f.exists(): await write_artifacts(scan_id, "")
    if not f.exists(): raise HTTPException(404, "Not ready")
    return FileResponse(str(f), media_type="application/json", filename=f"cyber_hunter_{scan_id}.json")

@app.get("/api/scans/{scan_id}/export.csv")
async def export_csv(scan_id):
    f = RESULTS / scan_id / "findings.csv"
    if not f.exists(): await write_artifacts(scan_id, "")
    return FileResponse(str(f), media_type="text/csv", filename=f"cyber_hunter_{scan_id}.csv")

@app.get("/api/scans/{scan_id}/export.html")
async def export_html(scan_id):
    conn = get_db()
    s = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    rows = conn.execute("SELECT category, value, source FROM findings WHERE scan_id=? ORDER BY category, value", (scan_id,)).fetchall()
    conn.close()
    if not s: raise HTTPException(404)
    by = {}
    for r in rows:
        by.setdefault(r["category"], []).append((r["value"], r["source"]))
    html = ["<html><head><meta charset='utf-8'><title>Cyber Hunter Report</title>",
            "<style>body{font-family:ui-monospace,monospace;background:#0a0e1a;color:#d4e0f5;padding:24px}",
            "h1{color:#7fffd4}h2{color:#ff7a59;border-bottom:1px solid #2a3550;padding-bottom:8px;margin-top:32px}",
            ".item{font-size:12px;padding:2px 0;border-bottom:1px solid #1a2238}.src{color:#5a78a8;float:right}</style></head><body>",
            f"<h1>Cyber Hunter Report — {s['domain']}</h1>",
            f"<p>Scan ID: <b>{scan_id}</b> · Status: {s['status']} · Started: {s['started_at']}</p>"]
    for cat in sorted(by.keys()):
        html.append(f"<h2>{cat} ({len(by[cat])})</h2>")
        for v, src in by[cat][:5000]:
            html.append(f"<div class='item'>{v}<span class='src'>{src}</span></div>")
    html.append("</body></html>")
    return PlainTextResponse("\n".join(html), media_type="text/html")

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await ws_manager.connect(websocket)
    try:
        await websocket.send_text(json.dumps({"type": "hello", "ts": now_iso()}))
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        await ws_manager.disconnect(websocket)
    except Exception:
        await ws_manager.disconnect(websocket)

app.mount("/", StaticFiles(directory=str(DASHBOARD), html=True), name="dashboard")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8975, log_level="info")
