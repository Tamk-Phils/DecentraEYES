#!/usr/bin/env bash
set -euo pipefail

DISK="${1:-$HOME/vms/windows-11.qcow2}"
ISO="${2:-}"

CMD=(qemu-system-x86_64 -enable-kvm -m 6144 -smp 4 -cpu host -hda "$DISK" -net nic,model=e1000 -net user,hostfwd=tcp::33890-:3389)
if [[ -n "$ISO" ]]; then
  CMD+=(-cdrom "$ISO" -boot d)
fi

echo "Starting Windows VM (host backend reachable from guest at http://10.0.2.2:8000)..."
exec "${CMD[@]}"
