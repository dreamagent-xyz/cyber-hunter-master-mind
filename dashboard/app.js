// Cyber Hunter Master Mind - dashboard client
const API = "";
let ws = null;
let currentScan = null;
let counters = { subdomain:0, endpoint:0, ip:0, technology:0, port:0, vulnerability:0, total:0 };
let categories = {};   // category -> Set of values
let filterRe = null;
let catSearch = "";

const $ = (id) => document.getElementById(id);
const stream = $("stream");
const toolsBox = $("tools");
const catGrid = $("cat-grid");

function fmtTime(d=new Date()){return d.toTimeString().slice(0,8);}
function tick(){$("clock").textContent = fmtTime();}
setInterval(tick,1000); tick();

function connectWS(){
  const proto = location.protocol === "https:" ? "wss" : "ws";
  ws = new WebSocket(`${proto}://${location.host}/ws`);
  ws.onopen = ()=>{ $("ws-led").classList.add("on"); $("ws-led").classList.remove("bad"); $("ws-status").textContent = "connected"; };
  ws.onclose = ()=>{ $("ws-led").classList.add("bad"); $("ws-led").classList.remove("on"); $("ws-status").textContent = "disconnected"; setTimeout(connectWS, 2000); };
  ws.onerror = ()=>{ $("ws-led").classList.add("bad"); };
  ws.onmessage = (e)=>{
    let m; try { m = JSON.parse(e.data); } catch { return; }
    handleEvent(m);
  };
}

function handleEvent(m){
  if(m.type === "finding"){
    if(!currentScan || m.scan_id === currentScan) addFinding(m);
  } else if(m.type === "tool_status"){
    if(!currentScan || m.scan_id === currentScan) updateTool(m);
  } else if(m.type === "scan_status"){
    if(m.scan_id === currentScan || !currentScan){
      currentScan = m.scan_id;
      $("m-scan").textContent = m.scan_id || "—";
      $("m-domain").textContent = m.domain || "—";
      $("m-status").textContent = m.status || "—";
      if(m.status === "queued") $("m-started").textContent = fmtTime();
      if(m.status === "completed"){
        ["export-json-btn","export-csv-btn","export-html-btn"].forEach(id=>$(id).disabled=false);
        $("start-scan-btn").disabled = false;
      }
    }
  }
}

function addFinding(m){
  // counters
  counters.total++;
  if(counters[m.category] !== undefined) counters[m.category]++;
  updateCounters();

  // dedup category storage
  categories[m.category] = categories[m.category] || new Set();
  categories[m.category].add(m.value);
  renderCategories();

  // stream filter
  if(filterRe && !filterRe.test(m.value) && !filterRe.test(m.category)) return;
  const div = document.createElement("div");
  div.className = `stream-line cat-${m.category}`;
  const t = (m.ts || new Date().toISOString()).slice(11,19);
  div.innerHTML = `<span class="t">${t}</span><span class="cat">${escapeHtml(m.category)}</span><span class="val" title="${escapeHtml(m.value)}">${escapeHtml(m.value)}</span><span class="src">${escapeHtml(m.source||"")}</span>`;
  stream.prepend(div);
  // keep stream size manageable
  while(stream.children.length > 600) stream.removeChild(stream.lastChild);
}

function updateCounters(){
  for(const k of Object.keys(counters)){
    const el = $("c-"+k); if(el) el.textContent = counters[k].toLocaleString();
  }
}

function updateTool(m){
  let el = document.querySelector(`[data-tool="${m.tool}"]`);
  if(!el){
    el = document.createElement("div");
    el.className = "tool-item";
    el.dataset.tool = m.tool;
    el.innerHTML = `<span class="name">${escapeHtml(m.tool)}</span><span class="count">0</span><span class="pill running">running</span>`;
    toolsBox.appendChild(el);
  }
  if(m.items_found !== undefined) el.querySelector(".count").textContent = m.items_found;
  const pill = el.querySelector(".pill");
  pill.className = "pill " + m.status;
  pill.textContent = m.status;
  if(m.error) el.title = m.error;
}

function renderCategories(){
  // throttle
  if(renderCategories._t) return;
  renderCategories._t = setTimeout(()=>{
    renderCategories._t = null; doRenderCats();
  }, 400);
}
function doRenderCats(){
  const cats = Object.keys(categories).sort();
  catGrid.innerHTML = "";
  for(const c of cats){
    const items = Array.from(categories[c]);
    if(catSearch){
      const re = new RegExp(catSearch, "i");
      const filtered = items.filter(x => re.test(x));
      if(!filtered.length) continue;
    }
    const card = document.createElement("div");
    card.className = "cat-card";
    card.dataset.testid = `cat-${c}`;
    const list = (catSearch ? items.filter(x=> new RegExp(catSearch,"i").test(x)) : items).slice(0,200);
    card.innerHTML = `<h3>${escapeHtml(c)}<span>${items.length}</span></h3><ul>${list.map(v=>`<li title="${escapeHtml(v)}">${escapeHtml(v)}</li>`).join("")}</ul>`;
    catGrid.appendChild(card);
  }
}

function escapeHtml(s){return String(s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"}[c]));}

async function startScan(){
  const d = $("domain-input").value.trim();
  const intensity = $("intensity-select").value;
  $("domain-hint").textContent = "";
  $("domain-hint").classList.remove("err");
  if(!/^([a-z0-9-]+\.)+[a-z]{2,}$/i.test(d.replace(/^https?:\/\//,"").split("/")[0])){
    $("domain-hint").textContent = "invalid domain format";
    $("domain-hint").classList.add("err");
    return;
  }
  $("start-scan-btn").disabled = true;
  resetState();
  try{
    const r = await fetch(`${API}/api/scans`, {method:"POST", headers:{"Content-Type":"application/json"},
      body: JSON.stringify({domain:d, intensity})});
    if(!r.ok){ throw new Error(await r.text()); }
    const data = await r.json();
    currentScan = data.scan_id;
    $("m-scan").textContent = data.scan_id;
    $("m-domain").textContent = data.domain;
    $("m-status").textContent = data.status;
    $("m-started").textContent = fmtTime();
    $("domain-hint").textContent = `scan ${data.scan_id} initiated for ${data.domain}`;
  }catch(e){
    $("domain-hint").textContent = "failed: " + e.message;
    $("domain-hint").classList.add("err");
    $("start-scan-btn").disabled = false;
  }
}

function resetState(){
  counters = { subdomain:0, endpoint:0, ip:0, technology:0, port:0, vulnerability:0, total:0 };
  categories = {};
  updateCounters();
  stream.innerHTML = "";
  toolsBox.innerHTML = "";
  catGrid.innerHTML = "";
  ["export-json-btn","export-csv-btn","export-html-btn"].forEach(id=>$(id).disabled=true);
}

$("start-scan-btn").addEventListener("click", startScan);
$("domain-input").addEventListener("keydown", e=>{ if(e.key==="Enter") startScan(); });
$("clear-stream-btn").addEventListener("click", ()=>{ stream.innerHTML = ""; });
$("filter-input").addEventListener("input", e=>{
  const v = e.target.value.trim();
  filterRe = v ? new RegExp(v, "i") : null;
});
$("cat-search").addEventListener("input", e=>{ catSearch = e.target.value.trim(); doRenderCats(); });

$("export-json-btn").addEventListener("click", ()=> currentScan && window.open(`/api/scans/${currentScan}/export.json`));
$("export-csv-btn").addEventListener("click", ()=> currentScan && window.open(`/api/scans/${currentScan}/export.csv`));
$("export-html-btn").addEventListener("click", ()=> currentScan && window.open(`/api/scans/${currentScan}/export.html`));

connectWS();
