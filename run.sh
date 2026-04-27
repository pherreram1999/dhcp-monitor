#!/usr/bin/env bash
# Wrapper para arrancar dhcp_monitor con privilegios (journalctl + sniffer scapy).
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec sudo -E python3 "${DIR}/dhcp_monitor.py" "$@"
