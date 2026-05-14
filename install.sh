#!/bin/bash
# Cyber Hunter Master Mind — install dependencies for 100+ tools
# Idempotent: re-running is safe.
set +e
export DEBIAN_FRONTEND=noninteractive
export PATH=/usr/local/go/bin:$HOME/go/bin:$HOME/cyber_hunter/bin:$HOME/.local/bin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

echo "[*] apt packages"
sudo apt-get update -y >/dev/null 2>&1
sudo apt-get install -y -q \
    git curl wget jq unzip build-essential python3-pip python3-venv \
    whois dnsutils nmap masscan rustscan zmap unicornscan ncat tcpdump \
    nikto dirb whatweb wafw00f ffuf gobuster sslscan \
    fierce dnsenum dnsrecon dnsmap sqlmap ruby ruby-dev \
    wapiti python3-dnspython >/dev/null 2>&1

echo "[*] Python pip packages"
pip3 install --user --quiet \
    sublist3r knockpy dnstwist sslyze cmseek dirhunt arjun \
    photon sherlock holehe waymore wapiti3 paramspider \
    s3scanner cloud_enum droopescan 2>/dev/null

echo "[*] Go installs"
GO_TOOLS=(
    "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
    "github.com/projectdiscovery/httpx/cmd/httpx@latest"
    "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
    "github.com/projectdiscovery/dnsx/cmd/dnsx@latest"
    "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"
    "github.com/projectdiscovery/katana/cmd/katana@latest"
    "github.com/hakluke/hakrawler@latest"
    "github.com/tomnomnom/assetfinder@latest"
    "github.com/tomnomnom/waybackurls@latest"
    "github.com/lc/gau/v2/cmd/gau@latest"
    "github.com/jaeles-project/gospider@latest"
    "github.com/hahwul/dalfox/v2@latest"
    "github.com/Emoe/kxss@latest"
    "github.com/KathanP19/Gxss@latest"
    "github.com/lc/subjs@latest"
    "github.com/tomnomnom/anew@latest"
    "github.com/tomnomnom/unfurl@latest"
    "github.com/tomnomnom/qsreplace@latest"
    "github.com/tomnomnom/gf@latest"
    "github.com/d3mondev/puredns/v2@latest"
    "github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest"
    "github.com/gwen001/github-subdomains@latest"
    "github.com/haccer/subjack@latest"
    "github.com/PentestPad/subzy@latest"
    "github.com/bp0lr/gauplus@latest"
    "github.com/edoardottt/cariddi/cmd/cariddi@latest"
    "github.com/projectdiscovery/uncover/cmd/uncover@latest"
)
for t in "${GO_TOOLS[@]}"; do
    go install -v "$t" 2>&1 | tail -1
done

echo "[*] Git clones for tools that lack package distributions"
mkdir -p "$HOME/cyber_hunter/tools" "$HOME/cyber_hunter/bin"
cd "$HOME/cyber_hunter/tools"
REPOS=(
    "https://github.com/GerbenJavado/LinkFinder.git"
    "https://github.com/m4ll0k/SecretFinder.git"
    "https://github.com/Tuhinshubhra/CMSeeK.git"
    "https://github.com/OWASP/joomscan.git"
    "https://github.com/maurosoria/dirsearch.git"
    "https://github.com/1ndianl33t/Gf-Patterns gf-patterns"
    "https://github.com/drwetter/testssl.sh.git"
    "https://github.com/aboul3la/Sublist3r.git"
    "https://github.com/sqlmapproject/sqlmap.git"
    "https://github.com/commixproject/commix.git"
    "https://github.com/projectdiscovery/nuclei-templates.git"
    "https://github.com/laramies/theHarvester.git"
    "https://github.com/devanshbatham/ParamSpider.git paramspider"
)
for r in "${REPOS[@]}"; do
    repo=$(echo "$r" | awk '{print $1}')
    dir=$(echo "$r" | awk '{print $2}')
    [ -z "$dir" ] && dir=$(basename "$repo" .git)
    [ ! -d "$dir" ] && git clone --depth 1 "$repo" "$dir" 2>&1 | tail -1
done

echo "[*] Wrapper scripts"
cat > "$HOME/cyber_hunter/bin/sublist3r" << 'EOF'
#!/bin/bash
exec python3 "$HOME/cyber_hunter/tools/Sublist3r/sublist3r.py" "$@"
EOF
cat > "$HOME/cyber_hunter/bin/cmseek" << 'EOF'
#!/bin/bash
cd "$HOME/cyber_hunter/tools/CMSeeK" && exec python3 cmseek.py "$@"
EOF
cat > "$HOME/cyber_hunter/bin/theHarvester" << 'EOF'
#!/bin/bash
cd "$HOME/cyber_hunter/tools/theHarvester" && exec python3 theHarvester.py "$@"
EOF
cat > "$HOME/cyber_hunter/bin/paramspider" << 'EOF'
#!/bin/bash
cd "$HOME/cyber_hunter/tools/paramspider" && exec python3 paramspider.py "$@" 2>/dev/null || python3 -m paramspider "$@"
EOF
chmod +x "$HOME/cyber_hunter/bin/"*

echo "[*] Binary downloads (no-apt)"
if ! command -v feroxbuster >/dev/null; then
    cd /tmp && wget -q https://github.com/epi052/feroxbuster/releases/latest/download/x86_64-linux-feroxbuster.tar.gz -O fx.tgz && tar -xzf fx.tgz && sudo mv feroxbuster /usr/local/bin/
fi
if ! command -v gitleaks >/dev/null; then
    cd /tmp && wget -q https://github.com/gitleaks/gitleaks/releases/download/v8.18.4/gitleaks_8.18.4_linux_x64.tar.gz -O gl.tgz && tar -xzf gl.tgz && sudo mv gitleaks /usr/local/bin/
fi
if ! command -v amass >/dev/null && [ ! -f "$HOME/cyber_hunter/bin/amass" ]; then
    cd /tmp && wget -q https://github.com/owasp-amass/amass/releases/download/v4.2.0/amass_Linux_amd64.zip -O amass.zip && unzip -o -q amass.zip && cp amass_Linux_amd64/amass "$HOME/cyber_hunter/bin/"
fi
ln -sf "$HOME/cyber_hunter/bin/amass" "$HOME/cyber_hunter/bin/amass-passive" 2>/dev/null

echo "[*] Python venv for backend"
if [ ! -d "$HOME/cyber_hunter/venv" ]; then
    python3 -m venv "$HOME/cyber_hunter/venv"
fi
"$HOME/cyber_hunter/venv/bin/pip" install --quiet --upgrade pip
"$HOME/cyber_hunter/venv/bin/pip" install --quiet fastapi uvicorn pydantic websockets

echo "[*] Done. Verify: curl -s http://127.0.0.1:8975/api/health | jq '.installed_count'"
