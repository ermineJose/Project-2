#!/bin/bash
#
# monitor_host.sh - Run this in a separate terminal WHILE the guest is running.
# It monitors KVM events on the host in real-time.
#

set -euo pipefail

LAB_DIR="$(cd "$(dirname "$0")/.." && pwd)"
LOG_DIR="$LAB_DIR/logs"
mkdir -p "$LOG_DIR"

MONITOR_LOG="$LOG_DIR/host_monitor.log"

echo "============================================"
echo "  Stage-2 Fault Lab - Host Monitor"
echo "  Run this WHILE the guest VM is running!"
echo "============================================"
echo ""
echo "Press Ctrl-C to stop monitoring."
echo "Logging to: $MONITOR_LOG"
echo ""

# Tee everything to log
exec > >(tee -a "$MONITOR_LOG") 2>&1

echo "=== $(date) - Monitoring started ==="
echo ""

# --- Section 1: KVM module info ---
echo "--- KVM Module Info ---"
lsmod | grep kvm || echo "  KVM not loaded!"
echo ""

# --- Section 2: Current KVM stats ---
echo "--- KVM Global Statistics ---"
if [ -d /sys/kernel/debug/kvm ]; then
    for f in /sys/kernel/debug/kvm/*; do
        if [ -f "$f" ]; then
            val=$(cat "$f" 2>/dev/null || echo "N/A")
            if [ "$val" != "0" ] && [ "$val" != "N/A" ]; then
                printf "  %-30s = %s\n" "$(basename "$f")" "$val"
            fi
        fi
    done
else
    echo "  /sys/kernel/debug/kvm not available (need: sudo mount -t debugfs none /sys/kernel/debug)"
fi
echo ""

# --- Section 3: Per-VCPU stats ---
echo "--- Per-VM KVM Statistics ---"
for vm_dir in /sys/kernel/debug/kvm/*/; do
    if [ -d "$vm_dir" ]; then
        vm_name=$(basename "$vm_dir")
        echo "  VM: $vm_name"
        for f in "${vm_dir}"*; do
            if [ -f "$f" ]; then
                val=$(cat "$f" 2>/dev/null || echo "N/A")
                name=$(basename "$f")
                if [ "$val" != "0" ] && [ "$val" != "N/A" ]; then
                    printf "    %-28s = %s\n" "$name" "$val"
                fi
            fi
        done
    fi
done
echo ""

# --- Section 4: Watch for new KVM-related dmesg entries ---
echo "--- Watching dmesg for KVM events (live) ---"
echo "  (Run the fault trigger in the guest now!)"
echo ""

# Use dmesg --follow if available, otherwise poll
if dmesg --follow --help >/dev/null 2>&1; then
    sudo dmesg --follow -H 2>/dev/null | grep -i -E "kvm|vmexit|ept|mmio|fault" &
    DMESG_PID=$!
else
    # Poll mode
    LAST_LINE=$(dmesg | tail -1)
    while true; do
        NEW_LINES=$(dmesg | sed -n "/$LAST_LINE/,\$p" | tail -n +2 | grep -i -E "kvm|vmexit|ept|mmio|fault" || true)
        if [ -n "$NEW_LINES" ]; then
            echo "$NEW_LINES"
            LAST_LINE=$(dmesg | tail -1)
        fi
        sleep 1
    done &
    DMESG_PID=$!
fi

# --- Section 5: Poll KVM exit stats ---
echo "--- KVM Exit Statistics (updating every 5s) ---"
echo ""

PREV_EXITS=0
while true; do
    sleep 5

    # Read current exit count
    CURR_EXITS=0
    if [ -d /sys/kernel/debug/kvm ]; then
        while IFS= read -r f; do
            if [ -f "$f" ]; then
                val=$(cat "$f" 2>/dev/null || echo 0)
                CURR_EXITS=$((CURR_EXITS + val))
            fi
        done < <(find /sys/kernel/debug/kvm -name exits -type f 2>/dev/null)
    fi

    DELTA=$((CURR_EXITS - PREV_EXITS))
    if [ $DELTA -gt 0 ]; then
        printf "[%s] VM Exits: %d total (+%d in last 5s)\n" \
            "$(date +%H:%M:%S)" "$CURR_EXITS" "$DELTA"
    fi
    PREV_EXITS=$CURR_EXITS
done

# Cleanup
kill $DMESG_PID 2>/dev/null || true
