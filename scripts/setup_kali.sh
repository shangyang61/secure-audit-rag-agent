#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

sudo apt update
sudo apt install -y python3 python3-venv python3-pip git curl

python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt

if [ ! -f .env ]; then
  cp .env.example .env
  echo "Created .env from .env.example. Edit .env to add DEEPSEEK_API_KEY or GLM_API_KEY."
fi

echo "Kali setup finished. Start with: ./scripts/run_kali.sh"
