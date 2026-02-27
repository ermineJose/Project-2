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
