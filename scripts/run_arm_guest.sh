#!/bin/bash
#
# run_arm_guest.sh - Launch an ARM aarch64 guest (emulated, no KVM)
# to study ARM-specific Stage-2 translation concepts.
#
# Since we're on x86, this runs in full emulation mode (slower but
# lets us study ARM's EL2/Stage-2 concepts).
#

set -euo pipefail

LAB_DIR="$(cd "$(dirname "$0")/.." && pwd)"
IMG_DIR="$LAB_DIR/images"
LOG_DIR="$LAB_DIR/logs"
mkdir -p "$LOG_DIR" "$IMG_DIR"

QEMU_LOG="$LOG_DIR/qemu_arm.log"

echo "============================================"
echo "  Stage-2 Fault Lab - ARM Emulated Guest"
echo "============================================"
echo ""
echo "  NOTE: This runs in emulation (no KVM on x86)."
echo "  It's slower but lets us study ARM concepts."
echo ""

# --- Download ARM Alpine if needed ---
ARM_IMG="$IMG_DIR/alpine-virt-aarch64.iso"
ARM_URL="https://dl-cdn.alpinelinux.org/alpine/v3.21/releases/aarch64/alpine-virt-3.21.3-aarch64.iso"

if [ ! -f "$ARM_IMG" ]; then
    echo "[*] Downloading Alpine Linux ARM64 ISO..."
    wget -O "$ARM_IMG" "$ARM_URL" || {
        echo "[!] Download failed."
        exit 1
    }
fi

# Need UEFI firmware for ARM
EFI_CODE="/usr/share/AAVMF/AAVMF_CODE.fd"
EFI_CODE_ALT="/usr/share/qemu-efi-aarch64/QEMU_EFI.fd"

if [ -f "$EFI_CODE" ]; then
    BIOS_ARG="-bios $EFI_CODE"
elif [ -f "$EFI_CODE_ALT" ]; then
    BIOS_ARG="-bios $EFI_CODE_ALT"
else
    echo "[!] No AARCH64 EFI firmware found."
    echo "    Install: sudo apt install qemu-efi-aarch64"
    exit 1
fi

# Create ARM guest disk
ARM_DISK="$IMG_DIR/arm-guest-disk.qcow2"
if [ ! -f "$ARM_DISK" ]; then
    qemu-img create -f qcow2 "$ARM_DISK" 2G
fi

echo "[*] Starting ARM64 emulated guest..."
echo "    Machine: virt (ARM virtual platform)"
echo "    CPU:     cortex-a72 (emulated)"
echo "    RAM:     256 MB"
echo ""
echo "============================================"
echo "  ARM Memory Map (for reference):"
echo "    0x00000000 - 0x03FFFFFF : Flash"
echo "    0x08000000 - 0x0800FFFF : GIC (interrupt controller)"
echo "    0x09000000 - 0x09000FFF : UART (PL011)"
echo "    0x0A000000 - 0x0A000FFF : RTC"
echo "    0x10000000 - 0x3EFFFFFF : PCI MMIO"
echo "    0x40000000+             : RAM"
echo ""
echo "  Stage-2 on ARM:"
echo "    VTTBR_EL2 : Base register for Stage-2 page tables"
echo "    HPFAR_EL2 : Holds the faulting IPA (GPA) on abort"
echo "    ESR_EL2   : Tells you what kind of fault happened"
echo "============================================"
echo ""
echo "  To exit QEMU: press Ctrl-A then X"
echo ""

qemu-system-aarch64 \
    -machine virt \
    -cpu cortex-a72 \
    -m 256 \
    -smp 1 \
    $BIOS_ARG \
    -cdrom "$ARM_IMG" \
    -drive "file=$ARM_DISK,format=qcow2,if=virtio" \
    -boot d \
    -nographic \
    -serial mon:stdio \
    -d guest_errors,unimp,int \
    -D "$QEMU_LOG" \
    2>&1 | tee -a "$QEMU_LOG" || true

echo ""
echo "[+] ARM guest log saved to: $QEMU_LOG"
echo "    Run: python3 parser/fault_parser.py --log $QEMU_LOG"
