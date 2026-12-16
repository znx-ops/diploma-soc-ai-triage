#!/usr/bin/env bash
# One-time host setup for the SOC beta + lab, on Arch Linux.
# Run as your normal user (not root); it calls sudo where needed.
set -euo pipefail

PKGS=(docker docker-compose ollama-cuda jq qemu-base libarchive openssh openssl python curl)
echo "==> installing packages: ${PKGS[*]}"
sudo pacman -S --needed "${PKGS[@]}"

echo "==> enabling Docker and Ollama (now and at boot)"
sudo systemctl enable --now docker ollama

echo "==> adding $USER to the docker group (takes effect after re-login)"
sudo usermod -aG docker "$USER"

echo "==> pulling the triage model qwen3:8b (~5 GB)"
ollama pull qwen3:8b

cat <<'EOF'

Setup done. Log out and back in once so the docker group applies, then:

  cd beta && ./beta.sh start          # Elasticsearch, Kibana, Cassandra, TheHive, AI triage
  cd ../lab && python3 run_dataset.py # generate the labelled dataset and score the model

Notes:
- No NVIDIA GPU (e.g. a plain VPS)? Replace 'ollama-cuda' with 'ollama' above; triage will
  run on CPU and be much slower. The lab VMs need KVM (/dev/kvm) — on a VPS that means a
  provider offering nested virtualisation.
EOF
