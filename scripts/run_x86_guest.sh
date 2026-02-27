#!/bin/bash
#
# run_x86_guest.sh - Launch an x86 KVM guest with fault tracing enabled.
#

set -euo pipefail

LAB_DIR="$(cd "$(dirname "$0")/.." && pwd)"
IMG_DIR="$LAB_DIR/images"
LOG_DIR="$LAB_DIR/logs"
GUEST_DIR="$LAB_DIR/guest"
mkdir -p "$LOG_DIR"

ALPINE_IMG="$IMG_DIR/alpine-virt.iso"
DISK="$IMG_DIR/guest-disk.qcow2"
QEMU_LOG="$LOG_DIR/qemu_x86.log"
TRACE_LOG="$LOG_DIR/qemu_trace_x86.log"

echo "============================================"
echo "  Stage-2 Fault Lab - x86 KVM Guest"
echo "============================================"

if [ ! -f "$ALPINE_IMG" ]; then
    echo "[!] No guest image found. Run: ./scripts/setup_guest.sh"
    exit 1
fi

# --- Create a FAT image with pre-compiled binary (no compiler needed in guest) ---
FAT_IMG="$IMG_DIR/testcode.img"
echo "[*] Packing pre-compiled test binary into FAT image..."
dd if=/dev/zero of="$FAT_IMG" bs=1M count=8 2>/dev/null
mkfs.vfat "$FAT_IMG" >/dev/null 2>&1

# Build static binary on host (runs on any x86_64 Linux guest)
if [ ! -f "$GUEST_DIR/fault_trigger_user" ] || \
   [ "$GUEST_DIR/fault_trigger_user.c" -nt "$GUEST_DIR/fault_trigger_user" ]; then
    echo "[*] Compiling static binary on host..."
    gcc -static -Wall -O2 -o "$GUEST_DIR/fault_trigger_user" "$GUEST_DIR/fault_trigger_user.c"
fi

MOUNT_TMP=$(mktemp -d)
sudo mount -o loop "$FAT_IMG" "$MOUNT_TMP"
sudo cp "$GUEST_DIR/fault_trigger_user" "$MOUNT_TMP/"
sudo cp "$GUEST_DIR/fault_trigger_user.c" "$MOUNT_TMP/" 2>/dev/null || true

# Create run script — just runs the pre-compiled binary, no compiler needed
sudo tee "$MOUNT_TMP/run_lab.sh" > /dev/null << 'GUEST_SCRIPT'
#!/bin/sh
# Find the drive we're on
DIR="$(cd "$(dirname "$0")" && pwd)"
echo "=== Stage-2 Fault Lab ==="
echo "Running pre-compiled fault trigger..."
echo ""
chmod +x "$DIR/fault_trigger_user"
"$DIR/fault_trigger_user"
GUEST_SCRIPT
sudo chmod +x "$MOUNT_TMP/run_lab.sh"
sudo umount "$MOUNT_TMP"
rmdir "$MOUNT_TMP"
echo "[+] Test binary packed into $FAT_IMG"

# --- Enable KVM tracing on the host ---
echo ""
echo "[*] Attempting to enable KVM tracing on host..."

KVM_TRACE_ENABLED=false
TRACE_DIR="/sys/kernel/debug/tracing"
if [ -d "$TRACE_DIR" ]; then
    if sudo sh -c "
        echo 0 > $TRACE_DIR/tracing_on
        echo > $TRACE_DIR/trace

        # Enable key KVM events
        for evt in kvm_exit kvm_entry kvm_mmio kvm_page_fault kvm_msr kvm_pio; do
            if [ -d $TRACE_DIR/events/kvm/\$evt ]; then
                echo 1 > $TRACE_DIR/events/kvm/\$evt/enable
            fi
        done

        echo 8192 > $TRACE_DIR/buffer_size_kb
        echo 1 > $TRACE_DIR/tracing_on
    " 2>/dev/null; then
        KVM_TRACE_ENABLED=true
        echo "[+] KVM tracing enabled!"
    else
        echo "[!] Could not enable tracing. Will rely on dmesg/QEMU logs."
    fi
fi

# --- Capture host dmesg before starting ---
HOST_DMESG_BEFORE="$LOG_DIR/host_dmesg_before.log"
dmesg > "$HOST_DMESG_BEFORE" 2>/dev/null || sudo dmesg > "$HOST_DMESG_BEFORE"
echo "[+] Host dmesg snapshot saved"

# --- Clear QEMU log ---
> "$QEMU_LOG"

echo ""
echo "[*] Starting QEMU with KVM..."
echo "    RAM:     256 MB"
echo "    Machine: q35"
echo "    Logs:    $QEMU_LOG"
echo ""
echo "============================================"
echo "  INSIDE THE GUEST, DO:"
echo "    1. Log in as root (no password)"
echo "    2. mkdir -p /mnt2 && mount /dev/vdb /mnt2"
echo "    3. /mnt2/fault_trigger_user   (or: sh /mnt2/run_lab.sh)"
echo ""
echo "  To exit QEMU: press Ctrl-A then X"
echo "============================================"
echo ""

# --- Run QEMU with console logging ---
# Use 'script' to capture all console output (including guest fault trigger results)
# while keeping the terminal interactive
CONSOLE_LOG="$LOG_DIR/guest_console.log"
echo "[+] Guest console will be logged to: $CONSOLE_LOG"
echo ""

script -q -c "qemu-system-x86_64 \
    -enable-kvm \
    -m 256 \
    -smp 1 \
    -cpu host \
    -machine q35 \
    -cdrom '$ALPINE_IMG' \
    -drive 'file=$DISK,format=qcow2,if=virtio' \
    -drive 'file=$FAT_IMG,format=raw,if=virtio,readonly=on' \
    -boot d \
    -nographic \
    -serial mon:stdio \
    -d guest_errors,unimp \
    -D '$QEMU_LOG'" "$CONSOLE_LOG" || true

# --- Capture post-run data ---
echo ""
echo "[*] Guest exited. Collecting fault data..."

HOST_DMESG_AFTER="$LOG_DIR/host_dmesg_after.log"
dmesg > "$HOST_DMESG_AFTER" 2>/dev/null || sudo dmesg > "$HOST_DMESG_AFTER"

KVM_LOG="$LOG_DIR/host_kvm_events.log"
diff "$HOST_DMESG_BEFORE" "$HOST_DMESG_AFTER" | grep "^>" | sed 's/^> //' > "$KVM_LOG" 2>/dev/null || true
echo "[+] New host dmesg entries saved to: $KVM_LOG"

if [ "$KVM_TRACE_ENABLED" = true ]; then
    sudo cat "$TRACE_DIR/trace" > "$TRACE_LOG" 2>/dev/null || true
    echo "[+] KVM trace saved to: $TRACE_LOG"
    sudo sh -c "echo 0 > $TRACE_DIR/tracing_on" 2>/dev/null || true
fi

KVM_STATS="$LOG_DIR/kvm_stats.log"
if [ -d /sys/kernel/debug/kvm ]; then
    echo "=== KVM Statistics ===" > "$KVM_STATS"
    while IFS= read -r f; do
        if [ -f "$f" ]; then
            echo "$(basename "$f"): $(cat "$f" 2>/dev/null)" >> "$KVM_STATS" 2>/dev/null || true
        fi
    done < <(find /sys/kernel/debug/kvm -maxdepth 2 -type f 2>/dev/null)
    echo "[+] KVM stats saved to: $KVM_STATS"
fi

echo ""
echo "============================================"
echo "  Logs collected! Now run the parser:"
echo "    python3 parser/fault_parser.py"
echo "============================================"
