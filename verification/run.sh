#!/usr/bin/env bash
# Boot the CTF VM headless with QEMU user-mode networking + hostfwd.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="${CTF_BUILD_DIR:-$SCRIPT_DIR/.build}"
RUN_DIR="${CTF_RUN_DIR:-$SCRIPT_DIR/.run}"
SMB_PORT="${SMB_PORT:-1445}"
GUEST_IP="${GUEST_IP:-10.0.2.15}"

[[ -f "$BUILD_DIR/vmlinuz-virt" && -f "$BUILD_DIR/initramfs.cpio.gz" ]] || "$SCRIPT_DIR/build.sh"

need() { command -v "$1" >/dev/null 2>&1 || { echo "missing required tool: $1" >&2; exit 1; }; }
need qemu-system-x86_64

mkdir -p "$RUN_DIR"
PIDFILE="$RUN_DIR/qemu.pid"
if [[ -f "$PIDFILE" ]] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
    echo "QEMU already running (pid $(cat "$PIDFILE")); run $SCRIPT_DIR/stop.sh first" >&2
    exit 1
fi
rm -f "$PIDFILE" "$RUN_DIR/serial.sock"

qemu-system-x86_64 -daemonize -pidfile "$PIDFILE" \
    -m 512 -smp 1 \
    -kernel "$BUILD_DIR/vmlinuz-virt" \
    -initrd "$BUILD_DIR/initramfs.cpio.gz" \
    -append "console=ttyS0" \
    -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:${SMB_PORT}-${GUEST_IP}:445" \
    -device virtio-net-pci,netdev=n0 \
    -display none -monitor none \
    -chardev "socket,id=ser,path=$RUN_DIR/serial.sock,server=on,wait=off,logfile=$RUN_DIR/serial.log" \
    -serial chardev:ser

echo "QEMU started (pid $(cat "$PIDFILE"))"
echo "  SMB (guest :445) -> 127.0.0.1:${SMB_PORT}"
echo "  serial console   -> $RUN_DIR/serial.sock"
echo "  try: smbclient //127.0.0.1/public -p ${SMB_PORT} -N -m SMB3_11 -c 'ls'"
echo "  stop: $SCRIPT_DIR/stop.sh"
