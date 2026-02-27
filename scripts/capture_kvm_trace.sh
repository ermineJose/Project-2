#!/bin/bash
#
# capture_kvm_trace.sh - Enable KVM tracing before running the guest.
# RUN THIS WITH SUDO: sudo ./scripts/capture_kvm_trace.sh
#
# This script:
#   1. Enables ftrace KVM events
#   2. Captures KVM stats before/after
#   3. Waits for you to run the guest in another terminal
#   4. Saves all trace data when you press Enter
#

set -euo pipefail

LAB_DIR="$(cd "$(dirname "$0")/.." && pwd)"
LOG_DIR="$LAB_DIR/logs"
mkdir -p "$LOG_DIR"

if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: This script needs root. Run:"
    echo "  sudo $0"
    exit 1
fi

TRACE_DIR="/sys/kernel/debug/tracing"
TRACE_LOG="$LOG_DIR/kvm_ftrace.log"
KVM_STATS_BEFORE="$LOG_DIR/kvm_stats_before.log"
KVM_STATS_AFTER="$LOG_DIR/kvm_stats_after.log"
KVM_STATS_DIFF="$LOG_DIR/kvm_stats.log"

echo "============================================"
echo "  KVM Trace Capture (run as root)"
echo "============================================"
echo ""

# --- Step 1: Reset and enable ftrace ---
echo "[*] Enabling KVM ftrace events..."
echo 0 > "$TRACE_DIR/tracing_on"
echo > "$TRACE_DIR/trace"
echo 16384 > "$TRACE_DIR/buffer_size_kb"

# Enable all available KVM events
ENABLED=0
for evt_dir in "$TRACE_DIR"/events/kvm/*/; do
    if [ -d "$evt_dir" ]; then
        echo 1 > "${evt_dir}enable" 2>/dev/null && ENABLED=$((ENABLED + 1))
    fi
done
echo "[+] Enabled $ENABLED KVM trace events"

# List what we're tracing
echo "    Events:"
for evt_dir in "$TRACE_DIR"/events/kvm/*/; do
    if [ -f "${evt_dir}enable" ] && [ "$(cat "${evt_dir}enable")" = "1" ]; then
        echo "      - $(basename "$evt_dir")"
    fi
done

# --- Step 2: Capture KVM stats before ---
echo ""
echo "[*] Capturing KVM stats (before)..."
echo "=== KVM Stats BEFORE ===" > "$KVM_STATS_BEFORE"
if [ -d /sys/kernel/debug/kvm ]; then
    for f in /sys/kernel/debug/kvm/*; do
        if [ -f "$f" ]; then
            echo "$(basename "$f"): $(cat "$f" 2>/dev/null || echo N/A)" >> "$KVM_STATS_BEFORE"
        fi
    done
fi

# --- Step 3: Start tracing ---
echo 1 > "$TRACE_DIR/tracing_on"
echo "[+] Tracing is ON"
echo ""
echo "============================================"
echo "  NOW: Open another terminal and run:"
echo "    cd ~/stage2-fault-lab"
echo "    ./scripts/run_x86_guest.sh"
echo ""
echo "  Run the fault trigger inside the guest,"
echo "  then exit the guest (Ctrl-A X)."
echo ""
echo "  Come back here and press ENTER to stop."
echo "============================================"
echo ""
read -r -p "Press ENTER when the guest has exited... "

# --- Step 4: Stop tracing and capture ---
echo ""
echo "[*] Stopping trace and saving data..."
echo 0 > "$TRACE_DIR/tracing_on"

# Save trace
cat "$TRACE_DIR/trace" > "$TRACE_LOG"
TRACE_LINES=$(wc -l < "$TRACE_LOG")
echo "[+] ftrace saved: $TRACE_LOG ($TRACE_LINES lines)"

# --- Step 5: Capture KVM stats after ---
echo "=== KVM Stats AFTER ===" > "$KVM_STATS_AFTER"
if [ -d /sys/kernel/debug/kvm ]; then
    for f in /sys/kernel/debug/kvm/*; do
        if [ -f "$f" ]; then
            echo "$(basename "$f"): $(cat "$f" 2>/dev/null || echo N/A)" >> "$KVM_STATS_AFTER"
        fi
    done
fi

# --- Step 6: Compute the diff (what changed during the guest run) ---
echo "=== KVM Statistics (changes during VM run) ===" > "$KVM_STATS_DIFF"
echo "" >> "$KVM_STATS_DIFF"

# Parse before/after and diff
while IFS=': ' read -r key val_after; do
    val_before=$(grep "^${key}:" "$KVM_STATS_BEFORE" | cut -d':' -f2 | tr -d ' ' || echo 0)
    val_after=$(echo "$val_after" | tr -d ' ')
    if [[ "$val_after" =~ ^[0-9]+$ ]] && [[ "$val_before" =~ ^[0-9]+$ ]]; then
        delta=$((val_after - val_before))
        if [ "$delta" -gt 0 ]; then
            printf "%-30s %12d  (+%d)\n" "$key" "$val_after" "$delta" >> "$KVM_STATS_DIFF"
        fi
    fi
done < <(grep -v "^===" "$KVM_STATS_AFTER")

echo "[+] KVM stats diff saved: $KVM_STATS_DIFF"
echo ""
cat "$KVM_STATS_DIFF"

# --- Step 7: Quick summary of trace ---
echo ""
echo "=== Trace Summary ==="
echo "Top KVM events captured:"
grep -oP 'kvm_\w+' "$TRACE_LOG" 2>/dev/null | sort | uniq -c | sort -rn | head -15 || echo "  (no events)"

# Disable events
for evt_dir in "$TRACE_DIR"/events/kvm/*/; do
    echo 0 > "${evt_dir}enable" 2>/dev/null || true
done

# Fix permissions so the regular user can read logs
chmod 644 "$TRACE_LOG" "$KVM_STATS_BEFORE" "$KVM_STATS_AFTER" "$KVM_STATS_DIFF"

echo ""
echo "============================================"
echo "  Done! Now run the parser:"
echo "    python3 parser/fault_parser.py"
echo "============================================"
