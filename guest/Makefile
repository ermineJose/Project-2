# Makefile for fault_trigger kernel module
# Must be built inside the guest VM (or cross-compiled with guest headers)

obj-m += fault_trigger.o

KDIR ?= /lib/modules/$(shell uname -r)/build

all:
	make -C $(KDIR) M=$(PWD) modules

clean:
	make -C $(KDIR) M=$(PWD) clean

# For cross-compiling for ARM guest (run on host):
# make ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- KDIR=/path/to/arm-kernel/build
