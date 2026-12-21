#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="${HOME}/.local/bin"
SYSTEMD_DIR="${HOME}/.config/systemd/user"
INSTALL_SERVICE=0
INSTALL_PROXY=0

for arg in "$@"; do
  case "$arg" in
    --with-service) INSTALL_SERVICE=1 ;;
    --with-proxy) INSTALL_PROXY=1 ;;
    --all) INSTALL_SERVICE=1; INSTALL_PROXY=1 ;;
    -h|--help)
      echo "Usage: ./install.sh [--with-service] [--with-proxy] [--all]"
      echo "  Symlinks netpath-monitor & warp-auto into ~/.local/bin and creates default config."
      echo "  --with-service   Install & enable systemd --user background monitor daemon."
      echo "  --with-proxy     Install & enable systemd --user smart HTTP proxy on 127.0.0.1:40001."
      echo "  --all            Enable both background services."
      exit 0
      ;;
  esac
done

chmod +x "${ROOT_DIR}/bin/netpath-monitor" "${ROOT_DIR}/bin/warp-auto"
mkdir -p "${BIN_DIR}"
ln -sf "${ROOT_DIR}/bin/netpath-monitor" "${BIN_DIR}/netpath-monitor"
ln -sf "${ROOT_DIR}/bin/warp-auto" "${BIN_DIR}/warp-auto"
echo "Linked ${BIN_DIR}/netpath-monitor and ${BIN_DIR}/warp-auto"

"${BIN_DIR}/netpath-monitor" init-config

if [[ "${INSTALL_SERVICE}" -eq 1 || "${INSTALL_PROXY}" -eq 1 ]]; then
  mkdir -p "${SYSTEMD_DIR}"
fi

if [[ "${INSTALL_SERVICE}" -eq 1 ]]; then
  cp "${ROOT_DIR}/systemd/netpath-monitor.service" "${SYSTEMD_DIR}/netpath-monitor.service"
  systemctl --user daemon-reload
  systemctl --user enable --now netpath-monitor.service
  echo "Enabled and started systemd --user service: netpath-monitor.service"
fi

if [[ "${INSTALL_PROXY}" -eq 1 ]]; then
  cp "${ROOT_DIR}/systemd/netpath-proxy.service" "${SYSTEMD_DIR}/netpath-proxy.service"
  systemctl --user daemon-reload
  systemctl --user enable --now netpath-proxy.service
  echo "Enabled and started systemd --user service: netpath-proxy.service (http://127.0.0.1:40001)"
fi

if [[ "${INSTALL_SERVICE}" -eq 0 && "${INSTALL_PROXY}" -eq 0 ]]; then
  echo "Tip: Run './install.sh --all' to also enable the background daemon and smart HTTP proxy on :40001."
fi
