#!/usr/bin/env bash
# Cyber Hunter Master Mind — one-shot installer
# Tested on Ubuntu 22.04 LTS
set -e

CH_DIR="${CH_DIR:-$HOME/cyber_hunter}"
mkdir -p "$CH_DIR"/{tools,wordlists,results,logs,scans,bin}

echo "════════════════════════════════════════"
echo "  Cyber Hunter Master Mind — Installer"
echo "════════════════════════════════════════"
echo "Target dir: $CH_DIR"
echo

# 1. APT packages
echo "[1/6] Installing system packages..."
export DEBIAN_FRONTEND=noninteractive
sudo apt-get update -y
sudo apt-get install -y nmap masscan whois dnsutils dnsenum dnsrecon sslscan nikto \
  whatweb libimage-exiftool-perl traceroute mtr-tiny netcat-openbsd dirb jq git curl wget \
  build-essential python3-pip python3-venv python3-dev libssl-dev libffi-dev unzip parallel

# 2. Go 1.22
if ! command -v go >/dev/null || [[ "$(go version | awk '{print $3}')" < "go1.21" ]]; then
  echo "[2/6] Installing Go 1.22..."
  cd /tmp
  wget -q https://go.dev/dl/go1.22.5.linux-amd64.tar.gz
  sudo rm -rf /usr/local/go
  sudo tar -C /usr/local -xzf go1.22.5.linux-amd64.tar.gz
  rm -f go1.22.5.linux-amd64.tar.gz
fi
export PATH=/usr/local/go/bin:$HOME/go/bin:$CH_DIR/bin:$PATH
export GOPATH=$HOME/go
mkdir -p "$GOPATH/bin"

# 3. Go-based recon tools
echo "[3/6] Installing Go recon tools (this takes ~5 min)..."
GO_TOOLS=(
  github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
  github.com/projectdiscovery/httpx/cmd/httpx@latest
  github.com/projectdiscovery/dnsx/cmd/dnsx@latest
  github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
  github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
  github.com/projectdiscovery/katana/cmd/katana@latest
  github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest
  github.com/tomnomnom/assetfinder@latest
  github.com/tomnomnom/waybackurls@latest
  github.com/tomnomnom/unfurl@latest
  github.com/tomnomnom/qsreplace@latest
  github.com/lc/gau/v2/cmd/gau@latest
  github.com/lc/subjs@latest
  github.com/hakluke/hakrawler@latest
  github.com/jaeles-project/gospider@latest
  github.com/ffuf/ffuf/v2@latest
  github.com/OJ/gobuster/v3@latest
)
for t in "${GO_TOOLS[@]}"; do
  echo "  -> $t"
  go install -v "$t" 2>/dev/null || echo "     (failed: $t)"
done

# 4. findomain binary
echo "[4/6] Installing findomain..."
cd "$CH_DIR/bin"
if [ ! -x findomain ]; then
  curl -sL -o findomain.zip https://github.com/Findomain/Findomain/releases/latest/download/findomain-linux.zip
  unzip -o findomain.zip >/dev/null && chmod +x findomain && rm -f findomain.zip
fi

# 5. Python venv + recon tools
echo "[5/6] Creating Python venv + installing dependencies..."
cd "$CH_DIR"
python3 -m venv venv
source venv/bin/activate
pip install --quiet --upgrade pip
pip install --quiet -r "$(dirname "$0")/backend/requirements.txt"
pip install --quiet wafw00f sslyze fierce arjun dnsgen uro
for t in wafw00f sslyze fierce arjun dnsgen uro; do
  ln -sf "$CH_DIR/venv/bin/$t" "$CH_DIR/bin/$t"
done
deactivate

# 6. Wordlists + nuclei templates
echo "[6/6] Downloading wordlists + nuclei templates..."
cd "$CH_DIR/wordlists"
[ -f subdomains-top1million-5000.txt ] || wget -q https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/DNS/subdomains-top1million-5000.txt
[ -f common.txt ] || wget -q https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/common.txt
[ -f raft-medium-directories.txt ] || wget -q https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/raft-medium-directories.txt
[ -f resolvers.txt ] || wget -q https://raw.githubusercontent.com/trickest/resolvers/main/resolvers.txt

"$HOME/go/bin/nuclei" -update-templates 2>/dev/null || true

# Copy project files into install dir
SRC_DIR="$(cd "$(dirname "$0")" && pwd)"
cp -r "$SRC_DIR/backend" "$CH_DIR/"
cp -r "$SRC_DIR/dashboard" "$CH_DIR/"

echo
echo "✓ Installation complete."
echo
echo "Start the service:"
echo "  sudo cp $SRC_DIR/deploy/cyberhunter.service /etc/systemd/system/"
echo "  sudo systemctl daemon-reload && sudo systemctl enable --now cyberhunter"
echo
echo "Or run directly:"
echo "  cd $CH_DIR && source venv/bin/activate"
echo "  uvicorn backend.app:app --host 0.0.0.0 --port 8975"
echo
echo "Then open: http://<your-host>:8975"
