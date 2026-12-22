#!/usr/bin/env bash
# Build the lightweight CTF VM image: Alpine virt kernel + static busybox +
# statically linked rust-smbd from this repo, packed into an initramfs.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
CACHE_DIR="${CTF_CACHE_DIR:-$SCRIPT_DIR/.cache}"
BUILD_DIR="${CTF_BUILD_DIR:-$SCRIPT_DIR/.build}"

ALPINE_RELEASE="${ALPINE_RELEASE:-3.20}"
ALPINE_MIRROR="${ALPINE_MIRROR:-https://dl-cdn.alpinelinux.org/alpine}"
BUSYBOX_APK="${BUSYBOX_APK:-busybox-static-1.36.1-r31.apk}"
FLAG="${FLAG:-FLAG{smb3_gu3st_p0licy_1s_n0t_a_fl4g}}"
TARGET="x86_64-unknown-linux-musl"

need() { command -v "$1" >/dev/null 2>&1 || { echo "missing required tool: $1" >&2; exit 1; }; }
for t in cargo rustup curl tar cpio gzip unsquashfs; do need "$t"; done

mkdir -p "$CACHE_DIR" "$BUILD_DIR"

fetch() {
    local url="$1" dest="$2"
    if [[ -s "$dest" ]]; then return; fi
    echo "[build] downloading $url"
    curl -fsSL --retry 3 -o "$dest.tmp" "$url"
    mv "$dest.tmp" "$dest"
}

# --- kernel + NIC modules from Alpine netboot ---
NB_URL="$ALPINE_MIRROR/v$ALPINE_RELEASE/releases/x86_64/netboot"
fetch "$NB_URL/vmlinuz-virt" "$CACHE_DIR/vmlinuz-virt"
fetch "$NB_URL/modloop-virt" "$CACHE_DIR/modloop-virt"
fetch "$ALPINE_MIRROR/v$ALPINE_RELEASE/main/x86_64/$BUSYBOX_APK" "$CACHE_DIR/$BUSYBOX_APK"

# --- statically linked rust-smbd ---
if ! rustup target list --installed | grep -qx "$TARGET"; then
    echo "[build] adding rust target $TARGET"
    rustup target add "$TARGET"
fi
echo "[build] building rust-smbd ($TARGET)"
cargo build --manifest-path "$REPO_ROOT/Cargo.toml" --release --target "$TARGET"
SMBD_BIN="$REPO_ROOT/target/$TARGET/release/rust-smbd"
[[ -x "$SMBD_BIN" ]] || { echo "missing built binary: $SMBD_BIN" >&2; exit 1; }

# --- extract busybox ---
TMP_BB="$(mktemp -d)"
trap 'rm -rf "$TMP_BB"' EXIT
tar -xzf "$CACHE_DIR/$BUSYBOX_APK" -C "$TMP_BB" 2>/dev/null || true
BUSYBOX_BIN="$(find "$TMP_BB" -type f -name 'busybox*' | head -1)"
[[ -n "$BUSYBOX_BIN" ]] || { echo "failed to extract busybox from $BUSYBOX_APK" >&2; exit 1; }

# --- extract the three virtio-net modules ---
TMP_MODS="$(mktemp -d)"
trap 'rm -rf "$TMP_BB" "$TMP_MODS"' EXIT
echo "[build] extracting virtio-net modules"
unsquashfs -q -d "$TMP_MODS" "$CACHE_DIR/modloop-virt" >/dev/null
FAILOVER="$(find "$TMP_MODS/modules" -type f -path '*/kernel/net/core/failover.ko' | head -1)"
[[ -n "$FAILOVER" ]] || { echo "failed to find module tree in modloop" >&2; exit 1; }
MODROOT="${FAILOVER%/kernel/net/core/failover.ko}"

# --- assemble initramfs ---
STAGE="$BUILD_DIR/initramfs"
rm -rf "$STAGE"
mkdir -p "$STAGE"/{bin,lib/modules,root,srv/public,etc,proc,sys,dev,tmp,var}
cp "$BUSYBOX_BIN" "$STAGE/bin/busybox"
cp "$SMBD_BIN" "$STAGE/rust-smbd"
strip "$STAGE/rust-smbd" 2>/dev/null || true
cp "$SCRIPT_DIR/files/init" "$STAGE/init"
cp "$SCRIPT_DIR/files/smbd.toml" "$STAGE/smbd.toml"
cp "$SCRIPT_DIR/files/readme.txt" "$STAGE/srv/public/readme.txt"
printf '%s\n' "$FLAG" > "$STAGE/root/flag.txt"
chmod +x "$STAGE/init"

cp "$MODROOT/kernel/net/core/failover.ko" "$STAGE/lib/modules/"
cp "$MODROOT/kernel/drivers/net/net_failover.ko" "$STAGE/lib/modules/"
cp "$MODROOT/kernel/drivers/net/virtio_net.ko" "$STAGE/lib/modules/"

cp "$CACHE_DIR/vmlinuz-virt" "$BUILD_DIR/vmlinuz-virt"
( cd "$STAGE" && find . -print0 | cpio --null -o -H newc --owner=0:0 2>/dev/null | gzip -1 > "$BUILD_DIR/initramfs.cpio.gz" )

echo "[build] done:"
echo "  kernel:    $BUILD_DIR/vmlinuz-virt"
echo "  initramfs: $BUILD_DIR/initramfs.cpio.gz"
echo "  flag:      $FLAG"
