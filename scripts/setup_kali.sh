#!/usr/bin/env bash
set -euo pipefail

echo "[1/4] Installing Kali baseline packages..."
sudo apt update
sudo apt install -y git python3 python3-venv python3-pip curl nmap whatweb sslscan

echo "[2/4] Creating Python virtual environment..."
python3 -m venv .venv
source .venv/bin/activate

echo "[3/4] Installing Python dependencies..."
pip install --upgrade pip
pip install -r requirements.txt

echo "[4/4] Creating .env if missing..."
if [ ! -f .env ]; then
  cp .env.example .env
  echo "Created .env from .env.example. Edit it before enabling GLM/DeepSeek/Kali tools."
fi

cat <<'EOF'
Done.
Optional tools:
  sudo apt install -y nikto
  source .venv/bin/activate && pip install bandit pip-audit

Important: this project is only for personal practice, course demonstration, and authorized defensive security auditing.
Do not use it for unauthorized scanning, exploitation, bypass, or illegal activity.
EOF
