# Stage-2 Translation & Fault Lab - Concept Guide

## The Big Picture: Why Virtualization Needs Two Stages

Without virtualization, address translation is simple:

```
  App (Virtual Address) ──── Page Table ────> Physical Address (RAM)
         0x7FFE1000     ──── Stage-1 ────>     0x3A001000
```

The OS kernel controls the page table. Each process gets its own
virtual address space. Done.

**But what happens when you run a VM?**

The guest OS *thinks* it controls physical memory. It builds page
tables mapping guest virtual addresses to what it believes are
physical addresses. But those "physical" addresses are FAKE -
they're just another layer of virtual addresses called
**Guest Physical Addresses (GPAs)** or **Intermediate Physical
Addresses (IPAs)** on ARM.

The hypervisor must secretly translate GPAs to real physical memory:

```
  Guest App    ── Guest Page Table ──>  Guest "Physical"  ── Hypervisor Table ──>  Real Physical
  (Guest VA)      (Stage-1)              (GPA / IPA)          (Stage-2)             (HPA)
  0x7FFE1000  ──────────────────────>   0x8000000        ──────────────────────>  0x3A001000
```

**Two stages of translation. Hence "Stage-2 translation."**


## Stage-1 vs Stage-2: Who Controls What

| Aspect       | Stage-1                    | Stage-2                        |
|-------------|----------------------------|--------------------------------|
| Who sets it | Guest OS kernel            | Hypervisor (KVM)               |
| Purpose     | Process isolation          | VM isolation                   |
| Maps        | Guest VA → GPA             | GPA → HPA (real memory)        |
| Faults go to| Guest kernel (EL1)         | Hypervisor (EL2 / VMX root)    |
| x86 name    | Regular page tables        | EPT (Intel) / NPT (AMD)       |
| ARM name    | TTBR0/TTBR1_EL1 tables    | VTTBR_EL2 tables               |
| Controlled by| CR3 (x86) / TTBR (ARM)   | EPTP (x86) / VTTBR_EL2 (ARM)  |


## ARM Exception Levels (EL0-EL3)

ARM has a clear hierarchy of privilege levels:

```
  ┌────────────────────────────────┐
  │  EL3 - Secure Monitor          │  Firmware (ATF/TF-A)
  │  Switches between Secure/Normal│  Runs SMC calls
  ├────────────────────────────────┤
  │  EL2 - Hypervisor              │  KVM lives here
  │  Controls Stage-2 translation  │  Sees all VM faults
  │  Has VTTBR_EL2, HCR_EL2       │
  ├────────────────────────────────┤
  │  EL1 - Guest OS Kernel         │  Linux kernel (in VM)
  │  Controls Stage-1 translation  │  Manages processes
  │  Has TTBR0_EL1, TTBR1_EL1     │
  ├────────────────────────────────┤
  │  EL0 - Guest User Apps         │  Normal programs
  │  No translation control        │  malloc, etc.
  └────────────────────────────────┘
```

**Key idea:** EL2 can see and control everything the guest does,
but the guest (EL1/EL0) cannot see EL2 at all. This is how
isolation works.


## x86 Equivalent: VMX Root vs Non-Root

x86 doesn't use numbered levels like ARM. Instead:

```
  ┌─────────────────────────────────┐
  │  VMX Root Mode                   │  KVM/Hypervisor
  │  (Ring 0 in root)                │  Controls EPT
  │  Sees all VMEXITs                │
  ├─────────────────────────────────┤
  │  VMX Non-Root Mode               │  Guest VM
  │  (Ring 0 = guest kernel)         │  Controls own page tables
  │  (Ring 3 = guest userspace)      │  Stage-1 only
  └─────────────────────────────────┘
```

Transition from guest → hypervisor: **VMEXIT**
Transition from hypervisor → guest: **VMENTRY**

On AMD, it's called SVM with VMRUN/VMEXIT (#VMEXIT).


## What Triggers a Stage-2 Fault?

### 1. MMIO Access (Most Common)
When the guest reads/writes a device register:
- Guest thinks: "I'm reading address 0xFEE00020 (LAPIC)"
- Stage-1: VA → GPA 0xFEE00020 ✓
- Stage-2: GPA 0xFEE00020 → **NO MAPPING!** (it's not RAM)
- VMEXIT → KVM → QEMU emulates the LAPIC → returns value

### 2. Demand Paging (Lazy Allocation)
First access to a RAM page:
- Guest writes to GPA 0x7F4000 for the first time
- Stage-2 has no entry yet (KVM doesn't pre-map all RAM)
- EPT violation → KVM allocates a host page, creates mapping
- Guest retries → now succeeds

### 3. Access Beyond Guest RAM
Guest tries to access memory it doesn't own:
- Guest with 256MB RAM accesses GPA 0x90000000 (2.25GB)
- Stage-2 has NO mapping (that memory was never allocated)
- KVM catches it → injects fault back to guest (or terminates)

### 4. Permission Violation
Guest tries to write to read-only memory or execute non-exec:
- Stage-2 entry exists but permissions don't allow the access
- e.g., trying to write to ROM, or execute from MMIO region


## How KVM Handles a Stage-2 Fault (Step by Step)

```
  Guest accesses memory
       │
       ▼
  ┌─────────────┐     ┌──────────────┐
  │ Stage-1      │────>│ Stage-2       │
  │ VA → GPA     │     │ GPA → HPA    │
  │ (guest table)│     │ (EPT/VTTBR)  │
  └─────────────┘     └──────┬───────┘
                              │
                    ┌─────────┴─────────┐
                    │ Stage-2 Fault!     │
                    │ (EPT violation /   │
                    │  Stage-2 abort)    │
                    └─────────┬─────────┘
                              │
                      ┌───────▼───────┐
                      │   VMEXIT /     │
                      │   Trap to EL2  │
                      └───────┬───────┘
                              │
                    ┌─────────▼─────────────┐
                    │ KVM examines fault:     │
                    │ - What GPA?             │
                    │ - Read/Write/Execute?   │
                    │ - Is it RAM or MMIO?    │
                    └─────────┬─────────────┘
                              │
              ┌───────────────┼───────────────┐
              │               │               │
        ┌─────▼─────┐  ┌─────▼─────┐  ┌──────▼──────┐
        │ It's RAM   │  │ It's MMIO  │  │ Invalid     │
        │ (demand    │  │ (device)   │  │ (no mapping │
        │  paging)   │  │            │  │  possible)  │
        └─────┬─────┘  └─────┬─────┘  └──────┬──────┘
              │               │               │
        ┌─────▼─────┐  ┌─────▼─────┐  ┌──────▼──────┐
        │ Allocate   │  │ Forward to │  │ Inject fault│
        │ host page  │  │ QEMU for   │  │ back into   │
        │ Update EPT │  │ emulation  │  │ guest       │
        └─────┬─────┘  └─────┬─────┘  └──────┬──────┘
              │               │               │
              └───────────────┼───────────────┘
                              │
                      ┌───────▼───────┐
                      │ Resume guest   │
                      │ (VMENTRY)      │
                      └───────────────┘
```


## ARM-Specific Registers for Stage-2

When a Stage-2 fault happens on ARM, the hypervisor (EL2) reads:

| Register    | What it tells you                                        |
|------------|----------------------------------------------------------|
| ESR_EL2    | Exception Syndrome - what kind of fault (read/write/etc) |
| FAR_EL2    | Faulting Address Register - the VA that caused it        |
| HPFAR_EL2  | Hypervisor IPA Fault Address - the GPA/IPA that faulted |
| HCR_EL2    | Hypervisor Configuration - controls what traps to EL2   |
| VTTBR_EL2  | Stage-2 page table base (like CR3 for Stage-2)          |

ESR_EL2 breakdown:
```
  Bits [31:26] = EC (Exception Class)
    0x24 = Data Abort from lower EL (most Stage-2 faults)
    0x20 = Instruction Abort from lower EL
    0x15 = HVC instruction (hypercall)

  Bits [24:0] = ISS (Instruction-Specific Syndrome)
    For data aborts:
      Bit [6] = S1PTW (fault during Stage-1 page table walk!)
      Bits [5:0] = DFSC (Data Fault Status Code)
        0b000111 = Translation fault, level 3
        0b001111 = Permission fault, level 3
```

**The S1PTW bit is special:** If set, it means the fault happened
while the CPU was walking the *Stage-1* page tables! The Stage-1
table itself lives in guest memory, which needs Stage-2 translation
to reach. So a Stage-2 fault can occur during a Stage-1 walk.


## Intel EPT (Extended Page Tables) Structure

```
  EPT Pointer (EPTP)
       │
       ▼
  ┌──────────┐     ┌──────────┐     ┌──────────┐     ┌──────────┐
  │ PML4E    │────>│ PDPTE    │────>│ PDE      │────>│ PTE      │──> HPA
  │ (512 GB  │     │ (1 GB    │     │ (2 MB    │     │ (4 KB    │
  │  chunks) │     │  chunks) │     │  chunks) │     │  pages)  │
  └──────────┘     └──────────┘     └──────────┘     └──────────┘

  Each entry has permission bits:
    Bit 0: Read allowed
    Bit 1: Write allowed
    Bit 2: Execute allowed
    (No mapping = all zeros = EPT VIOLATION on any access)
```


## Fault Triage: How to Debug VM Faults

When you see a fault in the logs, ask these questions:

1. **Which stage faulted?**
   - Stage-1 fault → guest's own bug (null pointer, bad mapping)
   - Stage-2 fault → hypervisor issue (missing EPT entry, MMIO)

2. **What was the address?**
   - In guest RAM range? → likely demand paging
   - In MMIO range? → device emulation
   - Beyond all ranges? → invalid access

3. **What was the access type?**
   - Read → probing or device register read
   - Write → device register write or memory corruption
   - Execute → code execution from bad location

4. **Was it during a page table walk?**
   - ARM: Check S1PTW bit in ESR_EL2
   - x86: Check info1 in EPT violation details
   - If yes: the Stage-1 page tables themselves live in unmapped memory

5. **How did the hypervisor respond?**
   - Created mapping → demand paging, one-time cost
   - Emulated → MMIO device access
   - Injected fault → guest did something truly wrong
   - Terminated VM → unrecoverable error


## Lab Exercises

1. Run the x86 guest and observe EPT violations in trace logs
2. Run the ARM guest and study QEMU's Stage-2 emulation output
3. Use the parser to categorize all faults
4. Compare the fault counts: most will be demand paging + MMIO
5. Try giving the guest more RAM and see if demand paging faults decrease
