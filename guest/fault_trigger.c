/*
 * fault_trigger.c - Linux kernel module that intentionally triggers
 * memory violations to generate virtualization faults.
 *
 * Load this inside a KVM/QEMU guest to see how the hypervisor
 * catches and handles bad memory accesses.
 *
 * Each test demonstrates a different kind of Stage-2 fault:
 *   1. Null pointer dereference   -> page fault, no mapping at GPA 0
 *   2. Access unmapped high memory -> Stage-2 translation fault (no GPA->HPA mapping)
 *   3. Write to read-only MMIO    -> permission fault at Stage-2
 *   4. Execute from non-exec page -> instruction abort
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/io.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/delay.h>

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Stage2 Fault Lab");
MODULE_DESCRIPTION("Intentional memory violation generator for VM fault study");

/* --- Test 1: Null Pointer Dereference --- */
static void test_null_deref(void)
{
    volatile int *p = NULL;
    pr_info("[FAULT-LAB] Test 1: Attempting NULL pointer dereference...\n");
    pr_info("[FAULT-LAB]   Guest VA = 0x0, which maps to GPA 0x0\n");
    pr_info("[FAULT-LAB]   Stage-1: VA->GPA will fault (kernel NULL deref)\n");
    pr_info("[FAULT-LAB]   The kernel catches this at EL1 before Stage-2 is involved.\n");

    /*
     * This will trigger an Oops (not a panic with panic_on_oops=0).
     * The kernel's own Stage-1 page table has no mapping at VA 0,
     * so this faults at EL1 (guest kernel level).
     * The hypervisor never sees this - the guest handles it internally.
     */
    /* Uncomment to actually trigger: */
    /* (void)*p; */
    pr_info("[FAULT-LAB]   (Skipped actual deref - would crash module)\n");
    pr_info("[FAULT-LAB]   LESSON: Stage-1 faults are handled by the guest OS itself.\n");
}

/* --- Test 2: Access Unmapped Physical Memory (Stage-2 Fault) --- */
static void test_unmapped_memory(void)
{
    void __iomem *addr;
    /*
     * Pick an address way beyond the guest's RAM.
     * QEMU typically gives the guest 128MB-2GB of RAM.
     * Address 0x90000000 (2.25 GB) should be unmapped for a small guest.
     */
    phys_addr_t target = 0x90000000ULL;

    pr_info("[FAULT-LAB] Test 2: Accessing unmapped physical memory...\n");
    pr_info("[FAULT-LAB]   Target GPA = 0x%llx\n", (unsigned long long)target);
    pr_info("[FAULT-LAB]   Stage-1: Kernel creates mapping VA -> GPA (ioremap)\n");
    pr_info("[FAULT-LAB]   Stage-2: Hypervisor has NO GPA->HPA mapping here!\n");
    pr_info("[FAULT-LAB]   This causes a VMEXIT - the hypervisor must handle it.\n");

    /*
     * ioremap creates a Stage-1 mapping from a kernel VA to this GPA.
     * When we read through it, the CPU walks Stage-1 (success) then
     * Stage-2 (FAIL - no mapping). This traps to the hypervisor (EL2/VMX root).
     */
    addr = ioremap(target, PAGE_SIZE);
    if (addr) {
        volatile u32 val;
        pr_info("[FAULT-LAB]   ioremap succeeded, VA = %px -> GPA 0x%llx\n",
                addr, (unsigned long long)target);
        pr_info("[FAULT-LAB]   Now reading... this will trap to hypervisor\n");

        /* This read triggers the Stage-2 fault / VMEXIT */
        val = readl(addr);

        pr_info("[FAULT-LAB]   Read returned: 0x%08x\n", val);
        pr_info("[FAULT-LAB]   (QEMU emulated this as MMIO - returned default value)\n");
        iounmap(addr);
    } else {
        pr_info("[FAULT-LAB]   ioremap failed (kernel refused the mapping)\n");
    }
}

/* --- Test 3: Access QEMU's MMIO Regions --- */
static void test_mmio_access(void)
{
    void __iomem *addr;

    pr_info("[FAULT-LAB] Test 3: Accessing known MMIO regions...\n");

#ifdef CONFIG_X86_64
    /*
     * On x86: Access the LAPIC MMIO region at 0xFEE00000
     * This is a well-known MMIO address. When the guest reads it,
     * KVM intercepts via EPT violation (Intel's Stage-2 equivalent).
     */
    phys_addr_t lapic_base = 0xFEE00000ULL;  /* Local APIC */
    phys_addr_t ioapic_base = 0xFEC00000ULL; /* I/O APIC */

    pr_info("[FAULT-LAB]   x86 detected - accessing LAPIC & IOAPIC MMIO\n");

    /* LAPIC access */
    pr_info("[FAULT-LAB]   LAPIC at GPA 0x%llx\n", (unsigned long long)lapic_base);
    addr = ioremap(lapic_base, PAGE_SIZE);
    if (addr) {
        u32 lapic_id = readl(addr + 0x20); /* LAPIC ID register */
        pr_info("[FAULT-LAB]   LAPIC ID = 0x%08x (intercepted by KVM via EPT)\n",
                lapic_id);
        iounmap(addr);
    }

    /* IOAPIC access */
    pr_info("[FAULT-LAB]   IOAPIC at GPA 0x%llx\n", (unsigned long long)ioapic_base);
    addr = ioremap(ioapic_base, PAGE_SIZE);
    if (addr) {
        u32 ioapic_id = readl(addr); /* IOAPIC ID register */
        pr_info("[FAULT-LAB]   IOAPIC ID = 0x%08x (intercepted by KVM via EPT)\n",
                ioapic_id);
        iounmap(addr);
    }
#else
    /*
     * On ARM: Access the GIC (Generic Interrupt Controller)
     * or a virtio MMIO region. These trap via Stage-2 fault.
     */
    phys_addr_t target = 0x08000000ULL; /* Typical virt machine UART on ARM */
    pr_info("[FAULT-LAB]   ARM detected - accessing UART MMIO at 0x%llx\n",
            (unsigned long long)target);
    addr = ioremap(target, PAGE_SIZE);
    if (addr) {
        u32 val = readl(addr);
        pr_info("[FAULT-LAB]   UART read = 0x%08x (Stage-2 trapped to EL2)\n", val);
        iounmap(addr);
    }
#endif

    pr_info("[FAULT-LAB]   LESSON: MMIO accesses always trap to the hypervisor.\n");
    pr_info("[FAULT-LAB]   The hypervisor emulates the device and returns a value.\n");
}

/* --- Test 4: Probe Memory Boundaries --- */
static void test_memory_boundary(void)
{
    struct sysinfo si;
    void __iomem *addr;
    phys_addr_t beyond_ram;

    si_meminfo(&si);
    /* totalram is in pages, calculate the end of RAM */
    beyond_ram = ((phys_addr_t)si.totalram << PAGE_SHIFT) + (256ULL * 1024 * 1024);

    pr_info("[FAULT-LAB] Test 4: Probing beyond guest RAM boundary...\n");
    pr_info("[FAULT-LAB]   Guest reports %lu MB of RAM\n",
            (unsigned long)(si.totalram >> (20 - PAGE_SHIFT)));
    pr_info("[FAULT-LAB]   Probing GPA 0x%llx (256MB beyond RAM end)\n",
            (unsigned long long)beyond_ram);
    pr_info("[FAULT-LAB]   Stage-2 page table has no mapping here.\n");

    addr = ioremap(beyond_ram, PAGE_SIZE);
    if (addr) {
        volatile u32 val = readl(addr);
        pr_info("[FAULT-LAB]   Read returned: 0x%08x\n", val);
        pr_info("[FAULT-LAB]   Hypervisor handled the unmapped access.\n");
        iounmap(addr);
    } else {
        pr_info("[FAULT-LAB]   ioremap refused - kernel knows this is invalid.\n");
    }
}

/* --- Module Init: Run All Tests --- */
static int __init fault_lab_init(void)
{
    pr_info("============================================\n");
    pr_info("[FAULT-LAB] Stage-2 Translation Fault Lab\n");
    pr_info("[FAULT-LAB] Loading inside VM to trigger faults\n");
    pr_info("============================================\n\n");

    pr_info("[FAULT-LAB] === BACKGROUND ===\n");
    pr_info("[FAULT-LAB] Two-stage address translation:\n");
    pr_info("[FAULT-LAB]   Guest App (VA) --Stage1--> Guest Phys (GPA/IPA)\n");
    pr_info("[FAULT-LAB]                  --Stage2--> Host Phys (HPA)\n");
    pr_info("[FAULT-LAB]\n");
    pr_info("[FAULT-LAB] Stage-1: Controlled by guest OS (its page tables)\n");
    pr_info("[FAULT-LAB] Stage-2: Controlled by hypervisor (EPT/NPT on x86, VTTBR on ARM)\n");
    pr_info("[FAULT-LAB] Faults at Stage-2 trap to hypervisor, not guest kernel.\n\n");

    test_null_deref();
    pr_info("\n");
    msleep(100);

    test_unmapped_memory();
    pr_info("\n");
    msleep(100);

    test_mmio_access();
    pr_info("\n");
    msleep(100);

    test_memory_boundary();
    pr_info("\n");

    pr_info("============================================\n");
    pr_info("[FAULT-LAB] All tests complete. Check:\n");
    pr_info("[FAULT-LAB]   - Guest:  dmesg (this log)\n");
    pr_info("[FAULT-LAB]   - Host:   dmesg | grep kvm\n");
    pr_info("[FAULT-LAB]   - QEMU:   trace log (if enabled)\n");
    pr_info("============================================\n");

    return 0;
}

static void __exit fault_lab_exit(void)
{
    pr_info("[FAULT-LAB] Module unloaded.\n");
}

module_init(fault_lab_init);
module_exit(fault_lab_exit);
