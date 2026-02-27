#!/bin/bash
#
# setup_guest.sh - Download a minimal Linux cloud image and prepare it for the lab.
# This creates a small QEMU guest we can use for fault testing.
#

set -euo pipefail

LAB_DIR="$(cd "$(dirname "$0")/.." && pwd)"
IMG_DIR="$LAB_DIR/images"
GUEST_DIR="$LAB_DIR/guest"

mkdir -p "$IMG_DIR"

echo "============================================"
echo "  Stage-2 Fault Lab - Guest Setup"
echo "============================================"
echo ""

# --- Option 1: Use Alpine Linux (tiny, ~50MB) ---
ALPINE_URL="https://dl-cdn.alpinelinux.org/alpine/v3.21/releases/x86_64/alpine-virt-3.21.3-x86_64.iso"
ALPINE_IMG="$IMG_DIR/alpine-virt.iso"

if [ ! -f "$ALPINE_IMG" ]; then
    echo "[*] Downloading Alpine Linux virtual ISO (~60MB)..."
    wget -O "$ALPINE_IMG" "$ALPINE_URL" || {
        echo "[!] Download failed. You can manually place an ISO at:"
        echo "    $ALPINE_IMG"
        echo ""
        echo "    Or use any Linux ISO/cloud image you have."
        exit 1
    }
    echo "[+] Downloaded: $ALPINE_IMG"
else
    echo "[+] Alpine ISO already exists: $ALPINE_IMG"
fi

# --- Create a disk for the guest ---
DISK="$IMG_DIR/guest-disk.qcow2"
if [ ! -f "$DISK" ]; then
    echo "[*] Creating 2GB guest disk..."
    qemu-img create -f qcow2 "$DISK" 2G
    echo "[+] Created: $DISK"
else
    echo "[+] Guest disk already exists: $DISK"
fi

# --- Create a seed ISO with our fault trigger code ---
# This lets us inject our test code into the guest without network
SEED_DIR="$IMG_DIR/seed"
mkdir -p "$SEED_DIR"
cp "$GUEST_DIR/fault_trigger_user.c" "$SEED_DIR/" 2>/dev/null || true
cp "$GUEST_DIR/Makefile.user" "$SEED_DIR/" 2>/dev/null || true

# Create a simple setup script for inside the guest
cat > "$SEED_DIR/run_lab.sh" << 'GUEST_SCRIPT'
#!/bin/sh
# Run this inside the guest VM after booting
echo "=== Setting up Fault Lab inside guest ==="

# Install build tools if on Alpine
if command -v apk >/dev/null 2>&1; then
    apk add gcc musl-dev linux-headers make
fi

# Build the fault trigger
if [ -f /media/cdrom/fault_trigger_user.c ] 2>/dev/null; then
    cp /media/cdrom/fault_trigger_user.c /tmp/
    cp /media/cdrom/Makefile.user /tmp/ 2>/dev/null
    cd /tmp
    gcc -Wall -O2 -o fault_trigger_user fault_trigger_user.c
    echo ""
    echo "=== Running fault trigger ==="
    ./fault_trigger_user
elif [ -f /mnt/fault_trigger_user.c ]; then
    cp /mnt/fault_trigger_user.c /tmp/
    cd /tmp
    gcc -Wall -O2 -o fault_trigger_user fault_trigger_user.c
    echo ""
    echo "=== Running fault trigger ==="
    ./fault_trigger_user
else
    echo "Cannot find fault_trigger_user.c!"
    echo "Try mounting the seed ISO: mount /dev/cdrom /mnt"
fi
GUEST_SCRIPT
chmod +x "$SEED_DIR/run_lab.sh"

# Try to create a seed ISO (needs genisoimage or mkisofs)
SEED_ISO="$IMG_DIR/seed.iso"
if command -v genisoimage >/dev/null 2>&1; then
    genisoimage -o "$SEED_ISO" -R -J "$SEED_DIR/" 2>/dev/null
    echo "[+] Created seed ISO with test code: $SEED_ISO"
elif command -v mkisofs >/dev/null 2>&1; then
    mkisofs -o "$SEED_ISO" -R -J "$SEED_DIR/" 2>/dev/null
    echo "[+] Created seed ISO with test code: $SEED_ISO"
else
    echo "[!] No ISO tool found. Install: sudo apt install genisoimage"
    echo "    The guest will boot but you'll need to manually copy test code in."
fi

echo ""
echo "============================================"
echo "  Setup complete! Now run:"
echo "    ./scripts/run_x86_guest.sh"
echo "============================================"
