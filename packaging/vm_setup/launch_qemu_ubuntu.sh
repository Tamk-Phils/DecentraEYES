#!/usr/bin/env bash
set -euo pipefail

DISK="${1:-$HOME/vms/ubuntu-24.04.qcow2}"
ISO="${2:-}"

CMD=(qemu-system-x86_64 -enable-kvm -m 4096 -smp 2 -hda "$DISK" -net nic -net user,hostfwd=tcp::2222-:22)
if [[ -n "$ISO" ]]; then
  CMD+=(-cdrom "$ISO" -boot d)
fi

echo "Starting Ubuntu VM (host backend reachable from guest at http://10.0.2.2:8000)..."
exec "${CMD[@]}"
