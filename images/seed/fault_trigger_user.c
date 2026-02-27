/*
 * fault_trigger_user.c - Userspace memory violation generator
 *
 * This is the "easy mode" version that doesn't require building a
 * kernel module. It uses /dev/mem to poke at physical addresses directly.
 * Must run as root inside the guest VM.
 *
 * Each test shows a different type of fault the hypervisor must handle.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <stdint.h>
#include <signal.h>
#include <setjmp.h>
#include <errno.h>

static sigjmp_buf jump_buf;
static volatile int got_signal = 0;

static void fault_handler(int sig)
{
    got_signal = sig;
    siglongjmp(jump_buf, 1);
}

static void setup_signal_handler(void)
{
    struct sigaction sa;
    sa.sa_handler = fault_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
}

/* Helper: try to mmap and read a physical address via /dev/mem */
static int probe_physical_addr(int fd, uint64_t phys_addr, const char *label)
{
    void *map;
    volatile uint32_t val;
    size_t page_size = sysconf(_SC_PAGESIZE);
    uint64_t page_base = phys_addr & ~(page_size - 1);
    uint64_t offset = phys_addr - page_base;

    printf("  Probing GPA 0x%lx (%s)...\n", phys_addr, label);

    map = mmap(NULL, page_size, PROT_READ, MAP_SHARED, fd, page_base);
    if (map == MAP_FAILED) {
        printf("  -> mmap FAILED: %s\n", strerror(errno));
        printf("     (Kernel or hypervisor blocked access to this region)\n");
        return -1;
    }

    /* Try reading - this may cause a Stage-2 fault / VMEXIT */
    if (sigsetjmp(jump_buf, 1) == 0) {
        got_signal = 0;
        val = *((volatile uint32_t *)((char *)map + offset));
        printf("  -> Read OK: 0x%08x\n", val);
        printf("     (Hypervisor allowed or emulated this access)\n");
    } else {
        printf("  -> FAULT! Signal %d (%s)\n", got_signal,
               got_signal == SIGSEGV ? "SIGSEGV" : "SIGBUS");
        printf("     (Access trapped to hypervisor, returned error to guest)\n");
    }

    munmap(map, page_size);
    return 0;
}

/* Test 1: Read normal RAM (should succeed - Stage-2 has valid mapping) */
static void test_normal_ram(int fd)
{
    printf("\n=== Test 1: Read Normal Guest RAM (GPA 0x1000) ===\n");
    printf("  This address is within guest RAM.\n");
    printf("  Stage-1: VA -> GPA 0x1000  (guest page table)\n");
    printf("  Stage-2: GPA 0x1000 -> HPA (hypervisor maps this to real RAM)\n");
    printf("  Expected: SUCCESS - both stages have valid mappings.\n\n");
    probe_physical_addr(fd, 0x1000, "low RAM");
}

/* Test 2: Read MMIO region (Stage-2 intercepts, QEMU emulates) */
static void test_mmio(int fd)
{
    printf("\n=== Test 2: Read MMIO Region ===\n");
#if defined(__x86_64__)
    printf("  x86: Reading HPET at GPA 0xFED00000\n");
    printf("  Stage-2 (EPT) marks this as MMIO -> causes VMEXIT.\n");
    printf("  KVM/QEMU emulates the HPET and returns a value.\n\n");
    probe_physical_addr(fd, 0xFED00000, "HPET MMIO");

    printf("\n  Also trying LAPIC at GPA 0xFEE00000...\n");
    probe_physical_addr(fd, 0xFEE00000, "LAPIC MMIO");
#elif defined(__aarch64__)
    printf("  ARM: Reading UART at GPA 0x09000000\n");
    printf("  Stage-2 has no RAM mapping here -> traps to EL2.\n");
    printf("  QEMU's virt machine emulates a PL011 UART here.\n\n");
    probe_physical_addr(fd, 0x09000000, "PL011 UART");
#endif
}

/* Test 3: Access beyond guest RAM (no Stage-2 mapping at all) */
static void test_beyond_ram(int fd)
{
    /* For a guest with 256MB RAM, 0x40000000 (1GB) should be unmapped */
    uint64_t beyond = 0x40000000ULL;

    printf("\n=== Test 3: Access Beyond Guest RAM (GPA 0x%lx) ===\n", beyond);
    printf("  The guest has limited RAM (e.g., 256MB).\n");
    printf("  GPA 0x%lx is beyond what the hypervisor allocated.\n", beyond);
    printf("  Stage-2 has NO mapping -> fault traps to hypervisor.\n");
    printf("  Hypervisor may: inject fault back, return 0xFF, or ignore.\n\n");
    probe_physical_addr(fd, beyond, "beyond RAM");
}

/* Test 4: Access the firmware/BIOS ROM region */
static void test_firmware_rom(int fd)
{
    printf("\n=== Test 4: Access Firmware ROM Region ===\n");
#if defined(__x86_64__)
    printf("  x86 BIOS ROM lives at GPA 0xF0000-0xFFFFF.\n");
    printf("  This is mapped read-only in Stage-2.\n");
    printf("  Reading should work; writing would cause a fault.\n\n");
    probe_physical_addr(fd, 0xF0000, "BIOS ROM");
#elif defined(__aarch64__)
    printf("  ARM firmware (DTB) typically at GPA 0x40000000.\n");
    probe_physical_addr(fd, 0x40000000, "DTB region");
#endif
}

/* Test 5: Access the "MMIO hole" - PCI config space */
static void test_pci_hole(int fd)
{
    printf("\n=== Test 5: Access PCI MMIO Hole ===\n");
#if defined(__x86_64__)
    uint64_t pci_ecam = 0xB0000000ULL; /* Typical ECAM base for QEMU q35 */
    printf("  PCI Express config space (ECAM) at GPA 0x%lx\n", pci_ecam);
    printf("  Stage-2 intercepts this -> KVM exits -> QEMU emulates PCI.\n\n");
    probe_physical_addr(fd, pci_ecam, "PCI ECAM");
#elif defined(__aarch64__)
    uint64_t pci_ecam = 0x3F000000ULL;
    printf("  ARM virt machine ECAM at GPA 0x%lx\n", pci_ecam);
    probe_physical_addr(fd, pci_ecam, "PCI ECAM");
#endif
}

/* Test 6: Trigger a write to a read-only page */
static void test_write_readonly(void)
{
    printf("\n=== Test 6: Write to Read-Only Memory (mprotect) ===\n");
    printf("  Allocate memory, mark read-only, then write.\n");
    printf("  Stage-1 fault: guest kernel handles this (SIGSEGV).\n");
    printf("  This does NOT reach Stage-2 - it's a guest-internal fault.\n");
    printf("  LESSON: Not all faults involve the hypervisor!\n\n");

    void *page = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        perror("  mmap");
        return;
    }

    /* Write normally first */
    *(volatile int *)page = 42;
    printf("  Write succeeded while page is RW.\n");

    /* Make read-only */
    mprotect(page, 4096, PROT_READ);
    printf("  Page marked read-only via mprotect.\n");

    /* Try to write - should SIGSEGV */
    if (sigsetjmp(jump_buf, 1) == 0) {
        got_signal = 0;
        printf("  Attempting write to read-only page...\n");
        *(volatile int *)page = 99;
        printf("  -> Write succeeded?! (unexpected)\n");
    } else {
        printf("  -> FAULT! Signal %d - Stage-1 caught it (guest kernel).\n", got_signal);
        printf("     Hypervisor was NOT involved. Guest handled it.\n");
    }

    munmap(page, 4096);
}

int main(void)
{
    int fd;

    printf("=============================================\n");
    printf("  Stage-2 Translation Fault Lab (Userspace)\n");
    printf("  Run this as root inside a QEMU/KVM guest\n");
    printf("=============================================\n");

    setup_signal_handler();

    /* Open /dev/mem for physical address probing */
    fd = open("/dev/mem", O_RDONLY | O_SYNC);
    if (fd < 0) {
        printf("\nWARNING: Cannot open /dev/mem: %s\n", strerror(errno));
        printf("  This is normal if CONFIG_STRICT_DEVMEM=y in guest kernel.\n");
        printf("  Boot guest with: iomem=relaxed  or use nopat\n");
        printf("  Or use the kernel module version instead.\n");
        printf("\n  Running tests that don't need /dev/mem...\n");
        test_write_readonly();
        return 1;
    }

    printf("\n/dev/mem opened successfully.\n");
    printf("Guest architecture: %s\n",
#if defined(__x86_64__)
           "x86_64"
#elif defined(__aarch64__)
           "aarch64"
#else
           "unknown"
#endif
    );

    test_normal_ram(fd);
    test_mmio(fd);
    test_beyond_ram(fd);
    test_firmware_rom(fd);
    test_pci_hole(fd);
    test_write_readonly();

    close(fd);

    printf("\n=============================================\n");
    printf("  All tests done! Now check the HOST:\n");
    printf("    host$ dmesg | grep -i kvm\n");
    printf("    host$ cat /sys/kernel/debug/kvm/*/vcpu0/stat*\n");
    printf("    host$ perf stat -e 'kvm:*' -a sleep 1\n");
    printf("=============================================\n");

    return 0;
}
